Go smtpd v2 [![Go Reference](https://pkg.go.dev/badge/github.com/chrj/smtpd/v2.svg)](https://pkg.go.dev/github.com/chrj/smtpd/v2)
========

Package `smtpd` implements an SMTP server in Go.

Versions
--------

| Version | Status | Branch | Tag | Docs |
|---------|--------|--------|-----|------|
| v1 | stable | [`v1`](https://github.com/chrj/smtpd/tree/v1) | [`v1.0.1`](https://github.com/chrj/smtpd/releases/tag/v1.0.1) | [godoc](https://pkg.go.dev/github.com/chrj/smtpd) |
| v2 | stable | [`main`](https://github.com/chrj/smtpd/tree/main) | [`v2.12.1`](https://github.com/chrj/smtpd/releases/tag/v2.12.1) | [godoc](https://pkg.go.dev/github.com/chrj/smtpd/v2) |

v1 is the original battle-tested API.

```go
import "github.com/chrj/smtpd"
```

v2 is a ground-up rewrite of the v1 API. It keeps the same wire behavior but
restructures the programming model around `context.Context`, a streaming
`Envelope`, structured logging, and composable middleware.

```go
import "github.com/chrj/smtpd/v2"
```

> [!NOTE]
> This README covers the v2 API only. [Click here for the v1 README](https://github.com/chrj/smtpd/tree/v1#go-smtpd--)

Features
--------

* STARTTLS and implicit TLS
* PLAIN/LOGIN authentication (after STARTTLS), with a limit on the failed
  attempts of a connection ([RFC 4954](https://www.rfc-editor.org/rfc/rfc4954))
* Enhanced status codes ([RFC 3463](https://www.rfc-editor.org/rfc/rfc3463))
* `CHUNKING` with `BDAT`, and `BINARYMIME`
  ([RFC 3030](https://www.rfc-editor.org/rfc/rfc3030))
* DSN parameters ([RFC 3461](https://www.rfc-editor.org/rfc/rfc3461)), off by
  default
* `SMTPUTF8` for addresses of Unicode
  ([RFC 6531](https://www.rfc-editor.org/rfc/rfc6531)), off by default
* [XCLIENT](http://www.postfix.org/XCLIENT_README.html) and the
  [PROXY protocol](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt),
  version 1 and version 2, from trusted proxies alone
* `VRFY` ([RFC 5321](https://www.rfc-editor.org/rfc/rfc5321)), through a
  middleware hook
* LMTP ([RFC 2033](https://www.rfc-editor.org/rfc/rfc2033)), with one reply
  for every recipient of a message
* Per-phase middleware: connection, HELO, MAIL FROM, RCPT TO, AUTH, VRFY,
  DATA, RESET, DISCONNECT
* Streaming `Envelope.Data` as `io.ReadCloser` - no forced buffering
* `context.Context` threaded through every hook and handler
* Structured logging via `*slog.Logger`
* Graceful `Shutdown(ctx)` that lets the messages in progress finish
* Ready-made middleware in `github.com/chrj/smtpd/v2/middleware`: SPF, RBL,
  greylisting, per-IP rate limiting, per-IP limiting of failed authentication,
  `RequireAuth`, `RequireTLS`
* Test servers in `github.com/chrj/smtpd/v2/smtptest`, for end-to-end tests of
  an SMTP client, and a server on an in-memory pipe for timeout tests in a
  `testing/synctest` bubble

Quick start
-----------

A no-op server that accepts and discards:

```go
srv := &smtpd.Server{Logger: slog.Default()}
_ = srv.ListenAndServe(":25")
```

A relay with per-IP rate limiting, SPF, and `RequireTLS`:

```go
srv := &smtpd.Server{
    Hostname:  "mx.example.com",
    TLSConfig: tlsCfg,
    Logger:    slog.Default(),
    Handler:   forwardUpstream,
}

srv.Use(middleware.CheckConnection(middleware.IPAddressRateLimit(1, 10)))
srv.Use(middleware.CheckHelo(middleware.SPF().HeloCheck))
srv.Use(middleware.RequireTLS())

_ = srv.ListenAndServe(":25")
```

Architecture
------------

### Core types

| Type | Role |
|------|------|
| `Server` | Listener + configuration. Set fields, register middleware with `Use`, call `ListenAndServe` / `Serve`. |
| `Handler` | `func(ctx, peer, *Envelope) (ctx, error)` - the terminal delivery stage. |
| `Middleware` | Struct with optional per-phase hook fields. Any combination of fields may be set. |
| `Peer` | Connection-scoped state, populated progressively (`Addr` at connect, `HeloName` after HELO, `TLS` after handshake, `Username` after AUTH). Passed by value to every hook. |
| `Envelope` | Transaction-scoped state: `Sender`, `Recipients`, `Data io.ReadCloser`, `BodyType`, `DSN`. Passed by pointer so Handlers can mutate `Data`. |
| `Error` | `{Code, Enhanced, Message}` - returned from any hook to produce a specific SMTP reply. Any other error gets `451 4.3.0`, and its text goes to the log. |
| `EnhancedCode` | `[3]int` - the RFC 3463 status code that goes after the reply code, such as `{5, 7, 1}`. |

### Address form

`Envelope.Sender` and `Envelope.Recipients` hold an address in the form that
goes on the wire. An address with a quoted local part keeps its quoting, so a
relay can write the value into a command of its own.

| The client sends | The value |
| --- | --- |
| `MAIL FROM:<user@example.org>` | `user@example.org` |
| `MAIL FROM:<"a b"@example.org>` | `"a b"@example.org` |
| `MAIL FROM:<>` | `""` (the null sender) |
| `MAIL FROM:<jörg@example.org> SMTPUTF8` | `jörg@example.org` |

The server answers `501` for an address that carries a line break. An address
of Unicode needs `Server.EnableSMTPUTF8`. See [SMTPUTF8](#smtputf8).

### Delivery handlers

Message delivery is expressed with the `Handler` function type:

```go
type Handler func(ctx context.Context, peer Peer, env *Envelope) (context.Context, error)
```

`Server.Handler` is the terminal delivery step for an accepted message.
Middleware can also contribute a `Handler`; those run first, in `Use` order, as
pre-delivery stages that can inspect or replace `env.Data` before
`Server.Handler` runs.

### The `Middleware` value

`Middleware` is a struct of optional function fields - one per SMTP phase. A
middleware only "participates" in phases whose field it sets:

```go
type Middleware struct {
    CheckConnection    func(ctx, peer) (ctx, error)
    CheckHelo          func(ctx, peer, name) (ctx, error)
    CheckSender        func(ctx, peer, addr) (ctx, error)
    CheckRecipient     func(ctx, peer, addr) (ctx, error)
    CheckDataPreflight func(ctx, peer, env) (ctx, error)    // before the message
    Authenticate       func(ctx, peer, user, pass) (ctx, error)
    Verify             func(ctx, peer, name) (ctx, Verification, error)
    Handler            Handler                              // pre-deliver stage
    Reset              func(ctx, peer) ctx
    Trace              func(ctx, peer, line TraceLine)      // every command and reply line
    Quit               func(ctx, peer) (ctx, error)         // before the reply to QUIT
    Disconnect         func(ctx, peer, err error)
}
```

`Server.Use` appends every non-nil field to the matching per-phase list. At
runtime, the server walks each list in `Use` order; the first non-nil error
short-circuits the phase and is returned to the client. `Server.Handler` (the
terminal delivery function) runs after all middleware `Handler` stages succeed.

An `smtpd.Error` with the code 421 also ends the session. RFC 5321 gives 421
the meaning "closing transmission channel", so the server closes the
connection after the reply, as it does after a 421 of its own. In LMTP, every
recipient gets its reply first.

To close the connection without a reply, return `smtpd.ErrDropConnection`, or
an error that wraps it. The server writes no reply to the command, and the
`Disconnect` hooks get the error. The server does not write it to the log as
a fault.

### Context flow

Each accepted connection gets its own `context.Context`, derived from
`Server.BaseContext` / `Server.ConnContext`. It:

* is cancelled when the connection closes, or when `Shutdown` reaches its
  deadline
* carries a per-connection `*slog.Logger` retrievable with `LoggerFromContext`.
  A hook adds attributes to it with `ContextWithLogAttrs`, such as the ID of the
  session, and every later line of the session has them
* carries the current MAIL FROM via `SenderFromContext` (useful inside
  `CheckRecipient`, e.g. for greylisting)
* carries the parameters of that MAIL FROM via `MailParamsFromContext`: `BODY`,
  `SMTPUTF8`, and `RET` and `ENVID` of DSN. A relay that opens its own
  transaction inside `CheckRecipient` needs them for its MAIL FROM
* is returned from every checker, so middleware can install its own values
  for later stages using `context.WithValue`

### Logging and credentials

At the `DEBUG` level the server writes each command it receives and each reply
it sends. It does not write the message itself, or a line whose verb it does
not know. The credentials of an `AUTH` command do not go to the log: the
server keeps the verb and the mechanism, and replaces the rest.

### The address of the client

`Peer.IP` gives the address as a `netip.Addr`. It gives an IPv4 address in its
IPv4 form, so a `netip.Prefix` matches it:

```go
ip, ok := peer.IP()
if ok && netip.MustParsePrefix("192.0.2.0/24").Contains(ip) {
    return ctx, nil
}
```

`ok` is false for a client without an IP address, such as that of a unix
socket.

### Trace

A `Trace` hook gets each command that the server reads, and each line of each
reply that it writes, in the order of the session. A `TraceLine` holds the
line without its CRLF, and `FromClient` says which side sent it. A command
has no white space at its ends, as the server reads it. Use it to keep a transcript of a session, for a test or
for an audit:

```go
srv.Use(smtpd.Middleware{
    Trace: func(ctx context.Context, peer smtpd.Peer, line smtpd.TraceLine) {
        if line.FromClient {
            audit.Command(peer.Addr, line.Text)
        }
    },
})
```

`Trace` sees what the log sees: no octets of a message, and no credentials of
`AUTH`. A panic in a `Trace` hook goes to the log, and the session and the
hooks after it go on.

```
level=DEBUG msg=received peer=10.0.0.7:52344 line="AUTH PLAIN [redacted]"
```

The other form of `AUTH` sends the credentials on their own lines, after a
`334` reply. The server reads those lines directly, so they never reach the
log.

A client whose `AUTH` the server refused before the `334` can still send its
credentials on lines of their own, and the server reads those as commands. The
two lines after such a refusal reach the log as `[redacted]`, whatever they
read as: a line of base64 can read as a command of the server. Any other line
that is not a command of the server reaches the log as `[redacted]` as well.

```
level=DEBUG msg=received peer=10.0.0.7:52344 line=[redacted]
```

`Peer.Username` holds the user name after a successful `AUTH`. The password is
given to the `Authenticate` hooks and is not kept.

One `AUTH` command can succeed in a session. RFC 4954 section 4 gives `503` to
every `AUTH` command after that one, so a client cannot take a second identity
on a session whose earlier commands ran under the first. A refused `AUTH`
closes no door: the client can try again, up to the limit below.

A successful `STARTTLS` opens the session to a new `AUTH`, because the
handshake drops everything the client sent in plain text.

An `AUTH` command inside a mail transaction gets `503` as well, which RFC 4954
section 4 asks for. A transaction is open from `MAIL FROM` to the end of the
message or to `RSET`, and the chunks of a `BDAT` transfer stand inside it.

```
C: MAIL FROM:<sender@example.org>
S: 250 2.1.0 Go ahead
C: AUTH PLAIN AHVzZXIAcGFzcw==
S: 503 5.5.1 Cannot AUTH during a mail transaction. Send AUTH before MAIL FROM.
```

The hooks of a transaction read `Peer.Username`, so the user of a session
stands before the transaction starts. With an `AUTH` between `MAIL FROM` and
`RCPT TO`, `CheckSender` reads no user and `CheckRecipient` reads one. A rule
that holds a user to its own sender address then lets every sender pass.

The session and the transaction go on after the refusal. A `MAIL FROM` that
the server refused opened no transaction, so a client that gets `530` from
`middleware.RequireAuth` there can send `AUTH` next.

The server refuses two kinds of credentials before the `Authenticate` hooks
run:

- An empty user name or an empty password gets `501`, in both mechanisms.
  RFC 4616 section 2 gives both one character at the least. A hook that binds
  to LDAP with an empty password makes an anonymous bind, and many directories
  answer that with success.
- An `AUTH PLAIN` message with an authorization identity that is not the user
  name gets `535 5.7.8`. RFC 4616 section 2 asks the server to verify that the
  credentials permit the client to act as that identity, and the hooks read no
  such identity. A client that sends an empty identity, or the user name,
  sees no change.

```
C: AUTH PLAIN YWRtaW4AdXNlcgBwYXNz
S: 535 5.7.8 Leave the authorization identity empty, or make it the user name
```

The refusal comes before the hooks, so it says nothing about the password,
and it is not a failed attempt for the limit below.

### Limits on authentication

`AUTH PLAIN` and `AUTH LOGIN` both carry a password, and a client that sends
enough guesses finds one. Two limits stand against that.

`Server.MaxAuthAttempts` is the number of `AUTH` commands that can fail on one
connection. The default is 5. The attempt that reaches the limit gets a `421`
reply in the place of the refusal, and the server closes the connection.

```
C: AUTH PLAIN AHVzZXIAd3Jvbmc=
S: 535 5.7.8 Authentication credentials invalid
C: AUTH PLAIN AHVzZXIAd3Jvbmcy
S: 421 4.7.0 Too many failed authentication attempts
```

The `535` above is the reply of the `Authenticate` hook, which writes its own
code. Only a refusal from those hooks counts. A command that does not read
leaves the count where it is, and a successful `AUTH` sets it back to zero.
Set the field to `-1` for a server that closes no connection for this reason.

The limit counts the attempts of one connection, so a client that opens
another one starts over. `middleware.AuthRateLimit` holds the failures of an
address across connections:

```go
srv.Use(middleware.Authenticator(
    middleware.AuthRateLimit(myAuthFn, 1.0/60, 10),
))
```

Each address gets a bucket of 10 attempts that refills at one per minute. A
failed attempt takes a token, and a successful one takes none, so a client
that always sends the right password never spends the bucket of its address.

An address with no tokens left gets a `454` reply, and the credential check
does not run for it. A successful attempt gives back none of the tokens that
earlier failures took, because a client that holds one good credential would
then clear the count and go on guessing the rest.

The bucket belongs to the address, so clients behind one address share it,
and the `454` reaches a client with the right password as well. Idle buckets
are dropped once they would have refilled.

An IPv6 address spends the bucket of its /64. A client on an IPv6 network can
take any address of its /64, so a bucket for each address would never stop
it. `middleware.IPAddressRateLimit` keys its buckets the same way. An IPv4
address in the IPv6 form, such as `::ffff:192.0.2.7`, spends the bucket of
the IPv4 address.

### Limits on a session

`Server.MaxCommands` is the number of commands that one session takes. The
default is 10000. The command after them does not run: it gets a `421` reply,
and the server closes the connection.

```
C: NOOP
S: 421 4.7.0 Too many commands, closing the connection
```

Nothing else bounds how long a session lasts. `Server.ReadTimeout` bounds the
wait for one command, so a client that sends `NOOP` in time keeps a session
for as long as it likes. A hook that adds a value to the context for each
command grows the context for as long as well.

The lines of a `DATA` message, of a `BDAT` chunk and of an `AUTH` exchange are
no commands. The default takes some 3000 messages of one recipient each, and
a client that sends mail in bulk opens a new connection after the `421` and
goes on. Set the field to `-1` for a server that closes no session for this
reason.

### Session lifecycle

```mermaid
flowchart TD
    accept["accept"] --> checkConnection["CheckConnection"]
    checkConnection --> vrfy["VRFY (any time)"]
    vrfy --> verifyHook["Verify"]
    checkConnection --> helo["HELO/EHLO"]
    helo --> checkHelo["CheckHelo"]
    checkHelo --> starttls["STARTTLS?"]
    checkHelo --> auth["AUTH?"]
    starttls --> auth
    checkHelo --> mailFrom["MAIL FROM"]
    auth --> authenticate["Authenticate"]
    authenticate --> mailFrom
    mailFrom --> checkSender["CheckSender"]
    checkSender --> rcptTo["RCPT TO (0..n)"]
    rcptTo --> checkRecipient["CheckRecipient"]
    checkRecipient --> data["DATA"]
    checkRecipient --> bdat["BDAT (1..n)"]
    data --> checkDataPreflight["CheckDataPreflight"]
    bdat --> checkDataPreflight
    checkDataPreflight --> middlewareHandler["middleware Handler"]
    middlewareHandler --> serverHandler["Server.Handler"]
    serverHandler --> rset["RSET"]
    rset --> resetHook["Reset"]
    resetHook --> mailFrom
    serverHandler --> quit["QUIT"]
    quit --> quitHook["Quit"]

    classDef phase fill:#1d4ed8,stroke:#1e3a8a,color:#ffffff;
    classDef hook fill:#f59e0b,stroke:#92400e,color:#111827;

    class accept,helo,starttls,auth,vrfy,mailFrom,rcptTo,data,bdat,rset,quit phase;
    class checkConnection,checkHelo,authenticate,verifyHook,checkSender,checkRecipient,checkDataPreflight,middlewareHandler,serverHandler,resetHook,quitHook hook;
```

Blue boxes are SMTP phases; amber boxes are middleware hooks. The `Envelope`
is created at `MAIL FROM`, grows across `RCPT TO`, gets `Data` at `DATA` or at
the first `BDAT`, and is cleared after delivery or `RSET`.

The handlers start as soon as the message does, and `Data` streams the rest to
them, both for `DATA` and for `BDAT`. The two differ in where they run: the
handlers of a `DATA` message hold the session while they read, and the
handlers of a `BDAT` message run on a goroutine of their own while the session
reads the commands that carry the chunks.

`VRFY` stands outside the transaction. RFC 5321 section 4.1.4 lets a client
send it at any time, and it changes nothing that the transaction holds.

`Disconnect` always runs exactly once per session. `err` is nil on a clean
end (QUIT, or the 421 of a `Shutdown`); non-nil if a TLS/read/DATA error
terminated the session, or a `PanicError` if a hook panicked. A session that
`Shutdown` closes at its deadline ends with such an error.

A connection over `Server.MaxConnections` ends with
`smtpd.ErrTooManyConnections`. The hooks that check the client did not run for
it, so a `Disconnect` hook finds none of their values on the context.

`Quit` runs when the client sends `QUIT`, before the `221` reply. The session
ends after `QUIT`, whatever the hook returns, and a session that ends without
`QUIT` runs no `Quit` hook. An error from the hook replaces the `221`, as the
error of any other hook replaces its reply. RFC 5321 asks for the `221`, so
such a hook stands for a server that breaks the rule, such as in a test of a
client.

### Shutdown

`Shutdown` closes every listener and lets the messages in progress finish. Give
it a context with a deadline:

```go
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()
if err := srv.Shutdown(ctx); err != nil {
    log.Printf("shutdown: %v", err)
}
```

What happens to a session depends on what it does at that moment:

| Session | At `Shutdown` |
| --- | --- |
| Waits between two messages | It gets a `421` reply and ends at once. |
| Waits for a TLS handshake or a PROXY header | It ends at once, because no message is on its way. |
| Is inside a transaction, from `MAIL FROM` on | The client can complete the message and gets the reply to it. The session then ends with a `421`. |

```
S: 421 4.3.2 Shutting down, closing the connection
```

The context of a session stays live, so a handler that delivers a message can
complete the delivery. At the deadline, `Shutdown` cancels the contexts,
closes the connections that are left, waits for the handlers, and returns the
error of its context.

Without a deadline, a client that keeps a transaction open can hold
`Shutdown` for a long time.

### STARTTLS

Everything the client sends before the handshake goes over the wire in plain
text, where anybody on the path can change it. RFC 3207 says the server must
drop what it learned there, so a successful `STARTTLS` clears `Peer.HeloName`,
`Peer.Protocol` and `Peer.Username`, and the envelope. It opens the session to
a new `AUTH` command as well.

The count of the failed `AUTH` attempts stays. It bounds what the client may
try on this connection, and it says nothing about the client, so a client that
could set it back would take its guesses over again.

The client must send `EHLO` or `HELO` again. Without it, `MAIL FROM` is
answered with `503`. Client libraries do this for themselves: `StartTLS` in
`net/smtp` sends `EHLO` again as part of the call.

Commands that arrive in the same write as `STARTTLS` never run. The session
builds a new reader on the TLS connection, so the bytes that were read into
the buffer with `STARTTLS` are dropped.

If the server takes mail from the internet, turn off the TLS session tickets:

```go
srv.TLSConfig = &tls.Config{
    Certificates:           []tls.Certificate{cert},
    SessionTicketsDisabled: true,
}
```

In TLS 1.3, `crypto/tls` sends a session ticket before the client finished the
handshake. The mail servers of Microsoft, such as those of Outlook.com, can
then close the connection. They send the mail again without encryption, and a
server with `RequireTLS` refuses it. The log shows `tls handshake failed` with
the error `EOF`, and the attribute `remedy` names this setting. The Go issue is
[70232](https://go.dev/issue/70232). Without tickets, a client that comes back
does the full handshake again.

The server does not change `TLSConfig`, so this setting stays with the caller.

### Implicit TLS

`Serve` takes a TLS listener, such as the one from `tls.Listen`. The TLS
handshake then comes before the greeting, as it does for SMTPS on port 465.

The handshake runs on the goroutine of the session, so a client that sends
nothing there holds no other connection. `Server.ReadTimeout` bounds the whole
handshake. A handshake that fails, or one that takes longer, ends that session,
and the `Disconnect` hooks read the cause.

A connection over `Server.MaxConnections` gets a `421` reply on a plain
listener. On a TLS listener it closes without a reply. A reply there needs the
handshake first, and a client that sends nothing never finishes it. The limit
does not count such a connection, so it must not stay open.

### Trusted proxies

The `XCLIENT` command and the PROXY protocol both let the sender restate who
the client is. `Peer.Addr` is what the greylist, the RBL check, the rate limit
and the SPF check all read, so a client that reaches either one takes the
identity of any client it names.

`Server.TrustedProxies` holds the addresses that may do that. It is one list
for both features.

An empty list trusts the loopback addresses and unix sockets alone. That
covers a proxy on the host of the server.

A private range is not trusted by default. Every host on such a network
reaches the server from it, so a default that trusted the range let any of
them name a client of its choice. Name the addresses of the proxy where it
stands on another host, on a private network or not:

```go
srv.TrustedProxies = []netip.Prefix{
    netip.MustParsePrefix("10.0.0.5/32"),
}
```

A refused sender goes to the log with a remedy. For an empty list, the remedy
says that the server trusts the loopback addresses alone.

The list replaces the default rule rather than adding to it. A server that
names its proxies and still takes connections over the loopback interface
names that range too:

```go
srv.TrustedProxies = []netip.Prefix{
    netip.MustParsePrefix("203.0.113.7/32"),
    netip.MustParsePrefix("127.0.0.0/8"),
    netip.MustParsePrefix("::1/128"),
}
```

The server reads the address of the connection, and never `Peer.Addr`. A
`PROXY` header writes `Peer.Addr` before any `XCLIENT` command arrives, so a
client that could authorize itself with the address it just sent would get
past the list in two steps.

A unix socket and a pipe are always trusted: they carry no address to match,
and a local process is at the other end of one. An address of any other kind
that carries no IP is refused, because no prefix can name it either.

A session that took a PROXY header for a client behind the proxy takes no
`XCLIENT` command, and answers `550` to one. The proxy writes its header and
then passes on what the client sends, so every octet after the header comes
from that client. The address of the connection is still that of the proxy,
so it says nothing about who wrote the command, and the client would take an
identity of its own with it.

A header of the `LOCAL` command leaves `XCLIENT` open. The proxy opened such a
connection for itself, so the proxy is the one that speaks SMTP on it.

The list bounds who may speak for another client. It does not turn the
features on: without `Server.EnableProxyProtocol` or `Server.EnableXCLIENT`
the server takes neither, from any address.

### XCLIENT

Set `Server.EnableXCLIENT` to let a proxy in front of the server give the
identity of the client it took the connection from. `ADDR` and `PORT` replace
`Peer.Addr`, `HELO` replaces `Peer.HeloName`, `LOGIN` replaces
`Peer.Username`, and `PROTO` replaces `Peer.Protocol`.

The command gives the client any identity it asks for, and middleware such as
the greylist, the RBL check and the rate limit all read `Peer.Addr`, so only a
trusted proxy may send one. See [Trusted proxies](#trusted-proxies). A client
that is not trusted gets a `550`, and the session goes on with the address of
the connection.

Attribute values arrive in the xtext encoding of RFC 1891, where `+` starts a
byte written as two hexadecimal digits. The server decodes them, so
`LOGIN=user+40example.com` gives `user@example.com`. A `+` that two such
digits do not follow stands for itself, so a value that the proxy sent without
encoding still arrives whole.

The values `[UNAVAILABLE]` and `[TEMPUNAVAIL]` say that the proxy has no
information for that attribute, and leave it as it was.

`ADDR` takes an IPv4 address as it is, and an IPv6 address after the prefix
`IPV6:`, which the specification gives. Postfix writes an IPv6 client in that
form. The prefix comes in either case, and an IPv6 address without it is read
as well, because it says one thing alone.

```
C: XCLIENT ADDR=IPV6:2001:db8::7 PORT=4242
S: 220 localhost.localdomain ESMTP ready.
```

`PROTO` takes `SMTP` or `ESMTP`, in either case.

A command with a value that does not read gets `501`, and no attribute of
that command reaches the peer. A value that the server dropped would leave the
attribute as it was. For `ADDR` that is the address of the proxy, so every
hook that reads `Peer.Addr` reads the proxy in the place of the client. The
`501` goes for:

- An `ADDR` that is not an address, such as an address with a port, an
  address in brackets, or an IPv4 address after `IPV6:`.
- A `PROTO` other than `SMTP` and `ESMTP`.
- A value that holds a control character once it is decoded, such as
  `HELO=a+0D+0Ab`. A handler writes `Peer.HeloName` and `Peer.Username` into
  a `Received` header and into the log, and a line break there starts a line
  of the client's choice.
- A space of another kind than SP, such as a tab or a no-break space. One SP
  separates two attributes, as the specification gives. A proxy that passes a
  HELO name on without encoding it keeps such a character inside the value,
  and a server that broke there would read an attribute that the client
  wrote.

An `XCLIENT` command between `MAIL FROM` and the end of the message gets
`503`, which the specification asks for. The hooks checked the sender of that
transaction for the client that the peer named then. The transaction goes on
after the refusal.

### PROXY protocol

Set `Server.EnableProxyProtocol` to take the header that a proxy such as
HAProxy writes ahead of the session. The address of the client goes on
`Peer.Addr`, so the middleware that reads it sees the client and not the
proxy.

Only a trusted proxy may send a header. See [Trusted
proxies](#trusted-proxies). A header of version 1 from an address that is not
trusted gets a `550` and the session ends. A header of version 2 from one ends
the session without a reply.

The server takes both versions of the
[protocol](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt).
Version 1 is a line of text, and version 2 is binary. The first octet of the
stream tells them apart, so a proxy of either version needs no setting of its
own.

```
C: PROXY TCP4 42.42.42.42 5.6.7.8 4242 25
S: 220 localhost.localdomain ESMTP ready.
```

The specification asks the receiver not to guess whether a header is there.
A session that does not begin with a header therefore ends without a reply,
and no hook runs for it. A session that goes on there carries the address of
the proxy, and the hooks that read `Peer.Addr` read the wrong client.

A header of version 1 keeps to the form of the specification, octet for
octet:

- `PROXY`, a space, and `TCP4`, `TCP6` or `UNKNOWN`, all in upper case.
- For `TCP4` and `TCP6`: the source address, the destination address, the
  source port and the destination port, with one space between two fields.
  An address is of the family of the protocol. Neither an address nor a port
  takes a zero in front.
- A CRLF at the end, inside the first 107 octets. A CR or an LF that stands
  alone does not end the line.

A header of version 1 that breaks the form ends the session without a reply.
A source address or a port that does not read is such a header.

`PROXY UNKNOWN` says that the proxy could not give the address of the client.
The server takes it, ignores what follows the keyword, and keeps the
addresses of the connection on the peer, as the specification asks. A client
stands behind the proxy there, so the session takes no `XCLIENT` command.

A header of version 1 gives the whole address of the client, so it works on a
connection of any kind, such as a unix socket. `Peer.Addr` holds a
`*net.TCPAddr` after it.

A header of version 2 carries the address family. `Peer.Addr` holds a
`*net.TCPAddr` for the IPv4 and the IPv6 families, and a `*net.UnixAddr` for a
unix socket. The values that follow the addresses come off the stream with the
rest of the header, and the server looks at none of them. They carry what the
proxy knows about the connection, such as the name that the client asked for
in a TLS handshake.

Two headers of version 2 carry no address of a client, and the addresses of
the connection stay on the peer: the `LOCAL` command, which a proxy writes for
a connection of its own such as a health check, and the unspecified address
family.

A header of version 2 that the server cannot read ends the session without a
reply, which the specification asks for. A version that is not 2, a command
that is neither `LOCAL` nor `PROXY`, a transport protocol of datagrams, and an
address block that is too short all end it. So does a header that stops in the
middle, and `ProxyError.Err` carries the error of the read there.

The `Disconnect` hooks read the cause as a `smtpd.ProxyError`, from the first
octet of the stream on, in both versions:

```go
smtpd.Middleware{
    Disconnect: func(ctx context.Context, peer smtpd.Peer, err error) {
        var proxyErr smtpd.ProxyError
        if errors.As(err, &proxyErr) {
            log.Printf("%s sent a bad PROXY header: %s", peer.Addr, proxyErr.Reason)
        }
    },
}
```

The header is the first line of the session, in both versions. A `PROXY`
command after it gets a `503` reply, because the proxy writes its header
before it passes on anything of the client.

> [!NOTE]
> The server holds the greeting back until the header arrives, so give it a
> listener that the proxy alone reaches. A client that reaches it from an
> address in `Server.TrustedProxies` can send a header of its own, and it
> writes the address that every hook then reads.

### DATA and line breaks

A `DATA` message ends at `<CRLF>.<CRLF>`, and at no other sequence. RFC 5321
section 2.3.8 gives `<CRLF>` as the one line break of the protocol. Section
4.1.1.4 names `<LF>.<LF>` as a sequence that must not end a message.

A CR or an LF that stands alone is a character of the line it stands in. No
line begins after it, so a dot after it does not end the message. Such a dot
is not the escape of section 4.5.2 either, and it stays in the body.

| The client sends | The server reads |
| --- | --- |
| `<CRLF>.<CRLF>` | the end of the message |
| `<LF>.<LF>` | an LF, a dot and an LF inside a line |
| `<LF>.<CRLF>` | an LF and a dot inside a line, and the line break after them |
| `<CRLF>.<LF>` | a line break, and a line that begins with an LF |

In the last row the dot stands first on a line, so it is the escape, and the
server takes it off.

The server reads commands again after the end of a message. A server that
takes another sequence as the end therefore reads the rest of the message as
commands. A client behind a relay then writes a transaction of its own into
the session of that relay. The relay never saw the sender of that
transaction. This is known as SMTP smuggling.

`Envelope.Data` gives the message as the client sent it, with `<CRLF>` at the
end of each line. The server takes off only the dot that ends the message and
the dots that are escapes. A `BDAT` message arrives in the same form, so a
handler can check a DKIM signature or make a hash of either one.

A handler that needs the message with `"\n"` alone converts it. The parser of
`net/mail` takes both forms. A handler that sends the message on with
`net/smtp` converts nothing. The writer of `Client.Data` sends a `<CRLF>` as it
is, and it escapes each dot at the start of a line.

A client that ends its message with `<LF>.<LF>` gets no reply. The server
waits for `<CRLF>.<CRLF>` until `Server.DataTimeout`, and then it closes the
connection.

Every message whose read fails ends in the same way, also one that is larger
than `Server.MaxMessageSize`. The server cannot know how much of such a
message is still on the wire, so it takes no line after it as a command. The
`Disconnect` hooks read the error of the read.

A message that arrives through `BDAT` carries no such framing, because each
chunk carries its length.

### CHUNKING and BDAT

The server takes a message in chunks with the `BDAT` command of
[RFC 3030](https://www.rfc-editor.org/rfc/rfc3030). It offers `CHUNKING` and
`BINARYMIME` in the reply to `EHLO`, and there is nothing to turn on.

A relay must not take a binary message that the next server does not take.
Set `Server.DisableBinaryMIME` where the handler sends the message on with
`DATA`, as `net/smtp` does. The server then does not offer `BINARYMIME`, and
it answers `555` to `BODY=BINARYMIME`. `CHUNKING` stays.

```
C: BDAT 24
S: 250 2.0.0 24 octets received
C: BDAT 12 LAST
S: 250 2.0.0 Message OK, 36 octets received
```

The octets of a chunk follow the command line on the same stream. They carry
no dot stuffing and no line structure, so the body reaches the handler as the
client sent it. A line with one dot on it is part of the message, where the
same line ends a `DATA` message.

`Envelope.Data` streams the chunks as they arrive. The handler starts with the
first chunk and reads the message through the rest of the transfer, in the same
way as for a `DATA` message, so a chunked message is never held in memory as a
whole. The server runs it on a goroutine of its own and waits for it at
`BDAT LAST`.

A transfer that ends before the last chunk gives the handler an error in the
place of the rest of the message. `RSET` does that, and so do a refused chunk
and a connection that closes in the middle. Half a message therefore never
looks whole to a handler.

A handler that still runs then also has its context cancelled, and the server
waits for it to return. A handler that waits for another server on that
context therefore returns at once, and does not hold the session. The context
that such a handler returns does not replace the context of the session,
because the message did not arrive. A handler that returned before the end of
the transfer, and a handler of a message that arrives whole, keep a live
context, and the context that they return replaces the session context, as
for a `DATA` message.

| The client sends | The server answers |
| --- | --- |
| `BDAT` before `RCPT TO` | `503`, after it read the chunk off the wire |
| a chunk that takes the message past `MaxMessageSize` | `552`, and every chunk after it gets the same answer |
| `DATA` after `BDAT` in one transaction | `503` |
| `DATA` for a `BODY=BINARYMIME` message | `503` |
| `RCPT TO` after the first chunk | `503` |
| `BDAT` with a chunk size that is not a number | `501`, and the connection closes |

A refused chunk still comes off the wire, which is what RFC 3030 asks for: a
chunk that stays there is read as commands. The one command that closes the
connection is a `BDAT` whose size cannot be read, because nothing then says
where the chunk ends.

`Envelope.BodyType` holds the `BODY` parameter of `MAIL FROM`: `7BIT`,
`8BITMIME` or `BINARYMIME`. It is empty when the client sent no such
parameter. A `BINARYMIME` message needs `BDAT`, so `DATA` answers `503` for
one.

### DSN

Set `Server.EnableDSN` to offer the DSN extension of
[RFC 3461](https://www.rfc-editor.org/rfc/rfc3461). The server reads four
parameters and puts them on `Envelope.DSN`.

| Command | Parameter | Field |
| --- | --- | --- |
| `MAIL FROM` | `RET` | `DSN.Return` |
| `MAIL FROM` | `ENVID` | `DSN.EnvID` |
| `RCPT TO` | `NOTIFY` | `DSN.Recipients[i].Notify` |
| `RCPT TO` | `ORCPT` | `DSN.Recipients[i].OriginalRecipient` and `.OriginalType` |

`DSN.Recipients` holds one entry for each address in `Envelope.Recipients`, at
the same index. A recipient that came with no parameter of its own has the
zero value there. `Envelope.DSN` is nil when the client sent none of the four
parameters.

```go
srv := &smtpd.Server{
    EnableDSN: true,

    Handler: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
        defer func() { _ = env.Data.Close() }()

        if env.DSN != nil {
            for i, addr := range env.Recipients {
                rcpt := env.DSN.Recipients[i]
                if rcpt.Notify&smtpd.DSNNotifyNever != 0 {
                    log.Printf("%s asks for no notification", addr)
                }
            }
        }

        return ctx, deliver(env)
    },
}
```

The server writes no notification of its own. It carries the request to the
handler, which knows what became of the message. A relay passes the parameters
on to the next server, and a mailbox store writes the notification.

`DSNNotify` is a set of events, and `String` writes it back in the form that
the parameter takes, such as `SUCCESS,DELAY`.

The extension is off by default. A server that offers it tells the client that
a notification follows the request. Without `EnableDSN`, the server answers
`555` to each of the four parameters.

The values of `ENVID` and `ORCPT` arrive in the xtext encoding of RFC 3461,
where `+` starts a byte written as two hexadecimal digits. The server decodes
them, so `ENVID=QQ+40314159` gives `QQ@314159`. A value that breaks the
encoding gets a `501` reply, and so does a byte outside printable US-ASCII.
That check keeps a line break out of the command that a relay writes next.

An `ORCPT` of the `utf-8` address type carries an address of Unicode, and it
takes the encoding of
[RFC 6533](https://www.rfc-editor.org/rfc/rfc6533) instead, where `\x{HEX}`
holds one code point. A server with `Server.EnableSMTPUTF8` decodes that one
too, so `ORCPT=utf-8;j\x{00F6}rg@example.net` gives `jörg@example.net`. A
transaction with the `SMTPUTF8` parameter takes the bytes of the address as
they came, and every other one needs the escape.

Without `EnableSMTPUTF8`, the server reads the value as ordinary xtext, in the
way that it did before, and the escape reaches the handler as it came. RFC
6531 section 3.2 asks for the address type from a server that offers `DSN`
next to `SMTPUTF8`, and this one offers neither.

### SMTPUTF8

Set `Server.EnableSMTPUTF8` to offer the SMTPUTF8 extension of
[RFC 6531](https://www.rfc-editor.org/rfc/rfc6531). A client that sends the
`SMTPUTF8` parameter with `MAIL FROM` can then write an address of Unicode in
UTF-8, in the local part and in the domain. The server offers `8BITMIME` next
to the keyword, which RFC 6531 section 3.1 asks for.

```
C: MAIL FROM:<jörg@example.org> SMTPUTF8
S: 250 2.1.0 Go ahead
C: RCPT TO:<用户@例子.广告>
S: 250 2.1.5 Go ahead
```

The parameter takes no value, and `Envelope.SMTPUTF8` tells the handler that
the transaction carried it. The message itself can hold headers in UTF-8, and
the server streams it as it does every other message.

```go
srv := &smtpd.Server{
    EnableSMTPUTF8: true,

    Handler: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
        defer func() { _ = env.Data.Close() }()

        if env.SMTPUTF8 {
            log.Printf("an internationalized message from %s", env.Sender)
        }

        return ctx, deliver(env)
    },
}
```

The extension is off by default. A server that offers it says that it carries
such a message onward, and the next server on the way has to offer the
extension as well. Turn it on where the handler keeps the message, or where it
relays to a server that takes one.

A server that offers the extension holds every other transaction to US-ASCII.
RFC 6531 section 3.5 gives the two replies:

| The client sends | The reply |
| --- | --- |
| `MAIL FROM:<jörg@example.org>` | `550 5.6.7` |
| `RCPT TO:<用户@example.net>` | `553 5.6.7` |

An address in such a transaction has to be UTF-8. A byte outside that encoding
gets a `501` reply.

Without `EnableSMTPUTF8`, the server answers `555` to the parameter and reads
an address as it did before.

The server looks up no domain of its own, so it keeps an address as the client
wrote it. A domain of Unicode reaches the handler and the middleware in the
U-label form. RFC 6531 section 3.2 asks the party that looks a domain up in
the DNS to convert it to the A-label form first. The SPF middleware does that
for the domain of the sender and for the HELO name. A handler that relays the
message has to do it as well. Read
[RFC 5890](https://www.rfc-editor.org/rfc/rfc5890) for the two forms.

### VRFY

The `VRFY` command asks the server to confirm that a name stands for a user.
RFC 5321 section 4.5.1 counts it among the commands that every server
implements. A `Verify` hook looks the name up:

```go
srv.Use(smtpd.Middleware{
    Verify: func(ctx context.Context, peer smtpd.Peer, name string) (context.Context, smtpd.Verification, error) {
        user, err := directory.Lookup(ctx, name)
        if errors.Is(err, directory.ErrNoSuchUser) {
            return ctx, smtpd.Verification{}, smtpd.Error{
                Code:     550,
                Enhanced: smtpd.EnhancedCode{5, 1, 1},
                Message:  "No such user here",
            }
        }
        if err != nil {
            return ctx, smtpd.Verification{}, err
        }

        return ctx, smtpd.Verification{
            Mailbox:  user.Mailbox,
            FullName: user.FullName,
        }, nil
    },
})
```

```
C: VRFY Smith
S: 250 2.1.5 Jörg Smith <jörg@example.org>
```

`Verification.Mailbox` is an address in the form that `Envelope.Sender` takes,
without the angle brackets. The server writes it inside them, which RFC 5321
section 3.5.2 asks for, because the client writes that address into a `RCPT
TO` command of its own. `FullName` is optional and stands before the mailbox.

| What the hook gives back | The reply |
| --- | --- |
| a `Verification` with a mailbox | `250` with the mailbox |
| the zero `Verification` and no error | `252` |
| an `Error` | the code of that error, such as `550` or `553` |
| an error of another kind | `451`, and the error goes to the log |

A hook that fails gets a `451`, because a `500` or a `502` says that the
server does not carry the command, which RFC 5321 section 3.5.3 calls a fault.
The text of the error stays in the log: it comes from the site, and a client
of any kind reads a reply.

A server without a `Verify` hook answers `252 Cannot VRFY user, but will
accept message and attempt delivery`. RFC 5321 section 7.3 asks for that code
and no other one: a server that answers `250` says that it verified the name,
and one that answers `550` says that the name is wrong. A `502` there would
say that the command is not implemented, which the same section calls a fault.

The hooks run in `Use` order. The first one that finds a mailbox, or that
returns an error, ends the phase. A hook that finds nothing returns the zero
`Verification` and lets the next one look.

The name reaches the hook as the client wrote it, and RFC 5321 section 3.5.1
leaves its form to the site: a user name, an address, or a string of another
kind. A name with a space in it arrives whole.

A mailbox that is not an address gets the `252` reply, and the server writes
the fault to the log at the `ERROR` level. The reply carries an address that
the client uses, so a broken one never goes on the wire.

A reply of UTF-8 needs a client that reads one. RFC 6531 section 3.7.4.2 adds
an `SMTPUTF8` parameter to the command for that, and a server with
`Server.EnableSMTPUTF8` takes it:

```
C: VRFY Smith SMTPUTF8
S: 250 2.1.5 Jörg Smith <jörg@example.org>
```

The parameter stands after the name and takes no value. A value on it gets a
`501` reply. It holds for that one command, so the next `VRFY` needs it again.

Without it, the reply keeps to US-ASCII. A `FullName` of Unicode goes, and the
mailbox stays, because RFC 5321 section 3.5.1 gives the name as the optional
part. A `Mailbox` of Unicode leaves nothing to write, so it gets `252 2.6.8`,
which is the status code that RFC 6531 gives for a reply that needs UTF-8 and
cannot use it.

| The client sends | The mailbox | The reply |
| --- | --- | --- |
| `VRFY Smith SMTPUTF8` | `jörg@example.org` | `250` with the mailbox |
| `VRFY Smith` | `jörg@example.org` | `252 2.6.8` |
| `VRFY Smith` | `joe@example.org` | `250` with the mailbox |

A server without `EnableSMTPUTF8` knows no such parameter, so the whole
argument is the name there: `VRFY Smith SMTPUTF8` looks up `Smith SMTPUTF8`.
The name of a user takes any form that the site knows, and `VRFY SMTPUTF8`
asks for the user named `SMTPUTF8` on every server.

A mailbox and a name of the hook reach the client as UTF-8, and as nothing
else. A value that carries a byte outside that encoding gets the `252` reply,
and the server writes the fault to the log.

The message of an `Error` goes on the wire as the hook wrote it, and the
server writes it to every client. The hook does not see the parameter, so keep
that message to US-ASCII. The mailbox needs no such care: the server holds it
back with a `252` where the client cannot read it.

The server offers no `VRFY` keyword in the reply to `EHLO`. RFC 5321 section
3.5.2 makes that keyword optional, because every server carries the command.

> [!NOTE]
> `VRFY` tells anybody who asks which addresses exist, and RFC 5321 section
> 7.3 gives that as the reason to hold it back. The hook reads `Peer`, so it
> can answer for an authenticated client alone, and give the zero
> `Verification` to every other one.

### LMTP

Set `Server.LMTP` to serve the Local Mail Transfer Protocol of
[RFC 2033](https://www.rfc-editor.org/rfc/rfc2033) in the place of SMTP. Such
a server takes `LHLO` as the greeting, and it answers `500` to `HELO` and to
`EHLO`. `Peer.Protocol` holds `LMTP` from the greeting on.

`LHLO` carries the semantics of `EHLO`, so the reply lists the same
extensions, and the replies of the session carry a status code.

The server writes one reply for every recipient of a message, in the order
that `RCPT TO` added them. Two `RCPT TO` commands for one address therefore
take two replies:

```
S: 220 localhost.localdomain LMTP ready.
C: LHLO client.local
S: 250-localhost.localdomain
S: 250-SIZE 10240000
S: 250-8BITMIME
S: 250-BINARYMIME
S: 250-CHUNKING
S: 250-PIPELINING
S: 250 ENHANCEDSTATUSCODES
C: MAIL FROM:<sender@example.org>
S: 250 2.1.0 Go ahead
C: RCPT TO:<one@example.net>
S: 250 2.1.5 Go ahead
C: RCPT TO:<two@example.net>
S: 250 2.1.5 Go ahead
C: DATA
S: 354 Go ahead. End your data with <CR><LF>.<CR><LF>
C: [the message, and a line with one dot on it]
S: 250 2.0.0 Thank you.
S: 550 5.1.1 No such user
```

A handler that takes a message for some of the recipients calls
`Envelope.RejectRecipient` for each of the rest. The index is the one of the
recipient in `Envelope.Recipients`:

```go
srv := &smtpd.Server{
    LMTP: true,
    Handler: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
        defer env.Data.Close()

        body, err := io.ReadAll(env.Data)
        if err != nil {
            return ctx, err
        }

        for i, recipient := range env.Recipients {
            if err := mailbox.Deliver(recipient, body); err != nil {
                // The index comes from the range, so it is a recipient of
                // the envelope and the call takes it.
                _ = env.RejectRecipient(i, smtpd.Error{
                    Code:     550,
                    Enhanced: smtpd.EnhancedCode{5, 1, 1},
                    Message:  "No such user",
                })
            }
        }

        return ctx, nil
    },
}
```

A recipient without an error of its own gets the reply of the message: the
`250`, or the error that the handler returned. An error of the handler refuses
the message for every recipient, because the message failed for all of them.

The server writes one reply for each address in `Envelope.Recipients`, and the
index of `RejectRecipient` points into that list. A handler must therefore not
add, remove or reorder the addresses of the list.

| The client sends | The server answers |
| --- | --- |
| `HELO` or `EHLO` | `500`, with the name of the greeting to send |
| `LHLO`, to a server of SMTP | `500` |
| the last chunk of a `BDAT` transfer | one reply for every recipient |
| a message that is larger than `MaxMessageSize` | `552` for every recipient |

A message that arrives in chunks takes the same replies. The chunks before the
last one take one reply each, because they end no message.

`RejectRecipient` returns an error for an index that no recipient carries, and
it records nothing. A server of SMTP writes one reply for the whole message
and reads none of these errors, so a handler for both protocols reads
`Peer.Protocol`.

> [!NOTE]
> LMTP keeps no queue. The client holds the message until the server answers
> `250` for a recipient, and the server delivers no message on its own. RFC
> 2033 section 5 keeps the protocol off port 25 and away from wide area
> networks. `Serve` takes any `net.Listener`, so a unix socket or an address
> of the loopback interface carries it.

### Panics

A panic in `Server.Handler` or in a middleware hook stops that session only.
The server writes the panic and the stack trace to the log at the `ERROR`
level, replies `421`, and closes the connection. Other sessions continue.

The `Disconnect` hooks receive the panic as a `smtpd.PanicError`. `Value`
holds the value given to `panic` and `Stack` holds the stack trace:

```go
smtpd.Middleware{
    Disconnect: func(ctx context.Context, peer smtpd.Peer, err error) {
        var panicErr smtpd.PanicError
        if errors.As(err, &panicErr) {
            report(peer.Addr, panicErr.Value, panicErr.Stack)
        }
    },
}
```

A panic in a `Disconnect` hook is contained the same way, but it cannot
reach a hook, so the server only writes it to the log.

`BaseContext` and `ConnContext` run in the accept loop, not in a session, so
they behave differently:

| Hook | On a panic |
| --- | --- |
| `BaseContext` | `Serve` returns a `PanicError`. The hook runs once, before the accept loop, so the server never starts. |
| `ConnContext` | The server writes the panic to the log, drops that connection, and keeps accepting. |

### More than one listener

Call `Serve` once for each listener, each call on a goroutine of its own. This
server takes mail on port 25, and on port 465 behind TLS:

```go
plain, err := net.Listen("tcp", ":25")
if err != nil {
    log.Fatal(err)
}
implicit, err := tls.Listen("tcp", ":465", tlsConfig)
if err != nil {
    log.Fatal(err)
}

errs := make(chan error, 2)
go func() { errs <- srv.Serve(plain) }()
go func() { errs <- srv.Serve(implicit) }()

log.Fatal(<-errs)
```

The listeners share the configuration of the server and its middleware.
`Server.MaxConnections` counts the connections of all of them together, and one
call to `Shutdown` closes all of them.

A `Serve` call that returns an error does not end the others. To stop the
whole server at that point, call `Shutdown`.

`Server.Addr` gives the address of the last listener that `Serve` got. Read
the address of each listener from the listener itself.

### Errors from the listener

`Serve` returns when `Accept` gives an error that comes back on every call,
such as that of a closed listener. Some errors pass on their own, and `Serve`
keeps accepting through them:

- a timeout,
- `EMFILE` and `ENFILE`, the limits of the process and of the system on open
  files,
- `ENOBUFS` and `ENOMEM`, a lack of memory for a new connection.

After such an error, `Serve` writes it to the log at the `ERROR` level and
waits before it accepts again. The first pause is 5ms, and each one after it
is twice as long, up to one second. A connection that `Accept` gives sets the
pause back to 5ms. A server that runs out of open files therefore takes new
connections again as soon as old ones close.

If the log shows `EMFILE`, raise the limit on open files, such as with
`ulimit -n`. `Server.MaxConnections` holds the number of sessions under a
limit, but a connection over it still takes a file until it gets its `421`.

Writing a handler
-----------------

`Server.Handler` is the delivery step:

```go
func deliver(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
    defer env.Data.Close()

    body, err := io.ReadAll(env.Data)
    if err != nil {
        return ctx, err
    }

    if err := store.Save(ctx, env.Sender, env.Recipients, body); err != nil {
        return ctx, smtpd.Error{Code: 451, Message: "temporary failure, try again"}
    }
    return ctx, nil
}

srv := &smtpd.Server{Handler: deliver}
```

Notes:

* `env.Data` is a stream over the connection. It is valid only for the
  duration of the call. Fully consume it, or stream it through `io.Copy`.
  The server drains and closes it after you return, to keep the SMTP
  protocol in sync.
* Returning an `smtpd.Error` lets you pick the reply code. Any other error
  becomes `451 4.3.0 Requested action aborted: local error in processing`,
  the reply that RFC 5321 section 4.2.3 gives a local error, and its text
  goes to the log. The client never reads that text, because it can name a
  host, a file, or a database of the site.
* To pick the reply and keep the cause in the log, join the two:
  `errors.Join(smtpd.Error{Code: 554, Message: "Transaction failed"}, err)`.
  The client reads the `Error`, and the whole error goes to the log. An
  `Error` alone, or one wrapped with `%w`, goes to no log.
* Set `Enhanced` on the error to give the client a precise reason. An error
  that leaves it out takes the generic code for its class, such as `5.0.0`.
  See [Enhanced status codes](#enhanced-status-codes).
* The returned context replaces the session context for any subsequent
  commands on the connection. A handler that still runs when a `BDAT`
  transfer ends before the last chunk is the one exception: see
  [CHUNKING and BDAT](#chunking-and-bdat).

A handler or a `CheckRecipient` hook that talks to another server can pass the
answer of that server on. `ErrorFromReply` makes an `smtpd.Error` from the
`*textproto.Error` of `net/smtp`:

```go
if err := client.Rcpt(addr); err != nil {
    var reply *textproto.Error
    if errors.As(err, &reply) {
        return ctx, smtpd.ErrorFromReply(reply)
    }
    return ctx, err
}
```

A `421` from that server becomes a `451`, because the session of your client
goes on. Do not pass on the reply to an `AUTH` command. It is about the
credentials of your relay.

Enhanced status codes
---------------------

The server offers `ENHANCEDSTATUSCODES` and writes the status code of
[RFC 3463](https://www.rfc-editor.org/rfc/rfc3463) after the reply code:

```
250 2.1.5 Go ahead
550 5.7.1 Relay access denied
452 4.5.3 Too many recipients
```

Set the code on the error that your hook returns:

```go
return ctx, smtpd.Error{
    Code:     550,
    Enhanced: smtpd.EnhancedCode{5, 7, 1},
    Message:  "Relay access denied",
}
```

`Enhanced` is optional. An error that leaves it out takes the generic code
for the class of `Code`, which RFC 3463 section 3.1 writes as `x.0.0`. The
example above sends `550 5.0.0 Relay access denied` without the `Enhanced`
field.

A `Message` that starts with a status code of the class of `Code` keeps that
code, and the server adds no generic code in front of it. So
`smtpd.Error{Code: 550, Message: "5.1.1 No such user"}` sends
`550 5.1.1 No such user`. The server sends such a message as it is, also to
a client that sent `HELO`.

The server leaves the status code out in three places, because
[RFC 2034](https://www.rfc-editor.org/rfc/rfc2034) does:

* The greeting, which the client reads before it sends a command.
* The reply to `HELO` and to `EHLO`.
* Every reply to a client that sent `HELO`. Such a client never saw the
  server offer the extension, so it gets the replies of RFC 5321.

RFC 3463 defines no status class for a `1yz` or a `3yz` reply, so the `354`
of `DATA` and the `334` of `AUTH` also stay as they were.

The middleware in `middleware` sets a code for each of its refusals:

| Middleware | Reply |
| --- | --- |
| `RequireAuth` | `530 5.7.0 Authentication required` |
| `RequireTLS` | `530 5.7.0 Must issue STARTTLS first` |
| `Greylist` | `450 4.7.1 greylisted, try again later` |
| `IPAddressRateLimit` | `421 4.7.1 rate-limited, try again later` |
| `AuthRateLimit` | `454 4.7.0 Too many failed authentication attempts, try again later` |
| `RBL` | `554 5.7.1 {list message}` |
| `SPF` (fail) | `550 5.7.23 SPF check failed` |
| `SPF` (temporary error) | `451 4.7.24 SPF check temporary error` |
| `SPF` (permanent error) | `550 5.7.24 SPF check permanent error` |

The SPF codes come from [RFC 7372](https://www.rfc-editor.org/rfc/rfc7372).

Writing middleware
------------------

A middleware is just a `smtpd.Middleware` value. Set the fields for the phases
you participate in, leave the rest nil:

```go
func rejectNullSender() smtpd.Middleware {
    return smtpd.Middleware{
        CheckSender: func(ctx context.Context, peer smtpd.Peer, addr string) (context.Context, error) {
            if addr == "" {
                return ctx, smtpd.Error{Code: 550, Message: "Null sender not accepted"}
            }
            return ctx, nil
        },
    }
}

srv.Use(rejectNullSender())
```

### Lifting plain check functions

For single-phase checks, the `middleware` sub-package defines three function
signatures and matching adapters that turn them into a `smtpd.Middleware`:

```go
type PeerCheck func(ctx, peer) error                 // Connect, Helo
type AddrCheck func(ctx, peer, addr) error           // MailFrom, RcptTo
type DataCheck func(ctx, peer, env) error            // DataPreflight, post-DATA
```

```go
srv.Use(middleware.CheckConnection(myPeerCheck))
srv.Use(middleware.CheckSender(mySenderCheck))
srv.Use(middleware.CheckDataPreflight(myEnvelopeCheck))
srv.Use(middleware.CheckData(myDataCheck))
```

This is the pattern used by built-ins like `SPF`, `RBL`, and `Greylist`, which
expose check methods you can wire to any compatible phase.

Those methods refuse the client. `SPFChecker.Check` and `RBLChecker.Check`
refuse nothing and give the result, for a server that tags a message or that
adds the result to a score:

```go
spfChecker := middleware.SPF()

srv.Use(smtpd.Middleware{
    Handler: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
        result := spfChecker.Check(ctx, peer, env.Sender)
        smtpd.LoggerFromContext(ctx).InfoContext(ctx, "SPF",
            "result", result.Result, "domain", result.Domain)
        return ctx, nil
    },
})
```

### Checking the envelope before the message

`CheckDataPreflight` runs when the client starts to send the message: at
`DATA`, before the `354` reply, and at the first `BDAT` chunk. The envelope
is complete at that point, and no part of the message has arrived. Use it for
a rule that needs every recipient, but not the message.

This example refuses a bounce with more than one recipient. A bounce has the
null sender, and it goes to one address:

```go
srv.Use(smtpd.Middleware{
    CheckDataPreflight: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
        if env.Sender == "" && len(env.Recipients) > 1 {
            return ctx, smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "A bounce goes to one recipient"}
        }
        return ctx, nil
    },
})
```

The hook gets a copy of the envelope, so a change to it does not reach the
server. `env.Data` is nil. A refused `DATA` command keeps the transaction
open. A refused `BDAT` refuses every chunk of the message, and the server
discards the octets of those chunks.

### Mutating the envelope

A middleware-level `Handler` runs as a pre-deliver stage, before
`Server.Handler`. It starts when the message starts to arrive, and `env.Data`
gives the message as it arrives. Use it to rewrite or enrich the message.
This is also the v2 replacement for v1's `Envelope.AddReceivedLine`:

```go
func addReceivedHeader() smtpd.Middleware {
    return smtpd.Middleware{
        Handler: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
            env.Prepend(smtpd.Received{Peer: peer, SMTPUTF8: env.SMTPUTF8}.String())
            return ctx, nil
        },
    }
}

srv.Use(addReceivedHeader())
```

`Envelope.Prepend` puts any text in front of the message, so it works for other
header fields as well. The text must end with `<CRLF>`.

`smtpd.Received` writes the header field of RFC 5321 section 4.4. It can also
hold the reverse name of the client, an ID and the recipient. The client
chooses its HELO name, so `Received` replaces the characters of that name that
have a meaning in the field, and the ones outside printable US-ASCII. A client
can thus not write an address of its own into it. `Received` also cuts a long
name, so that no line is longer than RFC 5322 permits.

### Propagating values through context

Every checker returns a `context.Context`. To pass data to later stages,
return a derived context:

```go
CheckHelo: func(ctx context.Context, peer smtpd.Peer, name string) (context.Context, error) {
    if _, ok := ctx.Value(traceIDKey{}).(string); ok {
        return ctx, nil
    }
    return context.WithValue(ctx, traceIDKey{}, uuid.NewString()), nil
}
```

A value that a hook adds stays on the context for the rest of the session.
The server keeps its own values in one place, so a command by itself adds
nothing to the context. A hook that adds a value on every call makes the
context grow with each command. A client sends as many commands as it likes.
The hook above therefore looks for its value first, and adds it one time for
a session.

Testing
-------

The sub-package `github.com/chrj/smtpd/v2/smtptest` runs a real server on the
loopback interface, so a test can drive an SMTP client end to end. It follows
`net/http/httptest`. A setup fault that a test cannot correct causes a panic,
and the caller must call `Close`.

```go
import "github.com/chrj/smtpd/v2/smtptest"
```

| Function | Transport |
|----------|-----------|
| `NewServer` | Plain SMTP. |
| `NewSTARTTLSServer` | Plain SMTP, with STARTTLS in the reply to EHLO. |
| `NewTLSServer` | TLS before the greeting, as SMTPS on port 465. |
| `NewUnstartedServer` | None yet. Change `Config` or `TLS`, then call a `Start` method. |

A `Recorder` is an `smtpd.Handler` that keeps the messages that it receives:

```go
rec := &smtptest.Recorder{}
srv := smtptest.NewSTARTTLSServer(rec.Handler)
defer srv.Close()

sendWithTheClientUnderTest(srv.Addr, srv.ClientTLSConfig())

if got := rec.Messages()[0].Sender; got != "sender@example.org" {
    t.Errorf("Sender: got %q, want %q", got, "sender@example.org")
}
```

The server gives its address in three forms. `Addr` is the "host:port" pair
for `net.Dial`. `Host` and `Port` are the two parts, for a client that takes
them apart, and `Host` is also the name that `smtp.PlainAuth` expects.

### Waiting for messages and reading them

A client often sends from a goroutine of its own, such as a mail queue.
`Wait` waits until the `Recorder` holds a number of messages, so a test needs
no loop that sleeps and looks. `Parse` reads a message with `net/mail`, so a
test can read the header fields and the body:

```go
ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
defer cancel()

messages, err := rec.Wait(ctx, 1)
if err != nil {
    t.Fatalf("wait for the message: %v", err)
}

msg, err := messages[0].Parse()
if err != nil {
    t.Fatalf("parse the message: %v", err)
}
if got := msg.Header.Get("Subject"); got != "Welcome" {
    t.Errorf("Subject: got %q, want %q", got, "Welcome")
}
```

When the context ends first, the error of `Wait` says how many messages
arrived. Inside a `testing/synctest` bubble, `Wait` waits on the fake clock.

### Sessions

The server records each session when it ends. `Sessions` gives them, and
`WaitSessions` waits until a number of them ended. A `Session` holds the
`Peer` at the end, with the HELO name, the user name and the TLS state, and
the error that ended it. Use them to check what a client did with its
connections.

To count the connections of a client, call `Close` first. After `Close`,
every session ended, so the count is final:

```go
mailer.SendAll(threeMessages) // the client under test
srv.Close()

sessions := srv.Sessions()
if len(sessions) != 1 {
    t.Fatalf("the client opened %d connections, want 1", len(sessions))
}
if sessions[0].Peer.TLS == nil {
    t.Error("the client did not use STARTTLS")
}
```

`WaitSessions` returns as soon as a number of sessions ended, and other
sessions can still be open then. Use it to wait for a session that must end,
such as after the client closed its connection.

`Err` is nil when the session ended between two commands. The server reads a
close there as a clean end, so `Err` does not tell whether the client sent
QUIT. A session that a client left open ends only at `Close`. Between two
messages it gets a `421` reply, and its `Err` is nil. Inside a transaction,
its `Err` wraps `net.ErrClosed`.

`Transcript` holds each command of the client and each reply line of the
server, in order, as `smtpd.Middleware.Trace` gives them. `Commands` gives
the commands alone, so a test can check what the client sent:

```go
commands := sessions[0].Commands()
if !slices.Contains(commands, "QUIT") {
    t.Error("the client did not send QUIT")
}
```

`Replies` gives the reply lines of the server alone, from the greeting to
the last reply. Each line of a multi-line reply is an item of its own. Use
it to check the reply that a client got, such as the last one before the
server ended the session.

The transcript holds no octets of a message, and the server replaces the
credentials of AUTH.

The `Start` methods add a `Trace` and a `Disconnect` hook to `Config` for
this, after the middleware of the test. They also wrap `Config.ConnContext`,
to give each session a transcript of its own. The `ConnContext` of the test
still runs first. The transcript lives in the context of the session, so a
hook or a handler of the test must return a context that comes from the one
that it got, as for the logger of the session.

### Recipes for a test of an SMTP client

These recipes use the server and the middleware of this module. Change
`Config` before a `Start` method, so start from `NewUnstartedServer` or
`NewUnstartedPipeServer`.

**The SMTP commands and replies in the test output.** At the DEBUG level,
the server writes each command that it receives and each reply that it
sends. It does not write the message itself, the credentials of AUTH, or a
line whose verb it does not know. Give it a logger that writes to
`t.Output()`, and a failing test shows the commands and the replies.

```go
srv := smtptest.NewUnstartedServer(rec.Handler)
srv.Config.Logger = slog.New(slog.NewTextHandler(t.Output(),
    &slog.HandlerOptions{Level: slog.LevelDebug}))
srv.Start()
defer srv.Close()
```

**AUTH.** `middleware.Authenticator` checks the user name and the password.
The server offers AUTH only after STARTTLS, so start the server with
`StartSTARTTLS`, or set `Config.AllowInsecureAuth` for a plain server. The
`Peer` of a message gives the user name:

```go
srv := smtptest.NewUnstartedServer(rec.Handler)
srv.Config.Use(middleware.Authenticator(func(_ context.Context, _ smtpd.Peer, user, pass string) error {
    if user != "joe" || pass != "secret" {
        return smtpd.Error{Code: 535, Enhanced: smtpd.EnhancedCode{5, 7, 8}, Message: "Authentication credentials invalid"}
    }
    return nil
}))
srv.StartSTARTTLS()
defer srv.Close()

// ... the client under test sends as joe ...

if got := messages[0].Peer.Username; got != "joe" {
    t.Errorf("Username: got %q, want %q", got, "joe")
}
```

**A recipient that the server refuses.** `middleware.CheckRecipient` refuses
one address, so a test can check how the client reports a message that
reached some of its recipients:

```go
srv.Config.Use(middleware.CheckRecipient(func(_ context.Context, _ smtpd.Peer, addr string) error {
    if addr == "unknown@example.net" {
        return smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 1, 1}, Message: "No such user"}
    }
    return nil
}))
```

`middleware.Greylist` greylists by the IP address of the client. A pipe
connection has none, so on a pipe server Greylist lets every client pass,
unless `PeerAddr` gives the connections an address. With `PeerAddr`, a test
in a `testing/synctest` bubble waits out the delay of Greylist on the fake
clock. On a TCP server, the test waits for the delay in real time. To test
the retries of a client without Greylist, use a fault with `Times`, below.

### Faults: error replies and delays

`Inject` returns a middleware that changes the replies of the server. Each
`Fault` applies at one phase of a session, and it gives an error reply, a
delay before the reply, or both:

| Phase | Reply |
|-------|-------|
| `AtConnect` | The greeting. A fault reply closes the connection. |
| `AtHelo` | HELO, EHLO and LHLO. |
| `AtAuth` | AUTH. A fault reply counts as a failed attempt. |
| `AtMail` | MAIL FROM. `Addr` limits the fault to one sender. |
| `AtRcpt` | RCPT TO. `Addr` limits the fault to one recipient. |
| `AtData` | DATA, before 354, and the first BDAT chunk. |
| `AtMessage` | The end of the message: the final dot of DATA, or BDAT LAST. |
| `AtQuit` | QUIT, in the place of 221. The session ends after it. |

```go
srv := smtptest.NewUnstartedPipeServer(rec.Handler)
srv.Config.Use(smtptest.Inject(
    // One recipient that does not exist.
    smtptest.Fault{At: smtptest.AtRcpt, Addr: "unknown@example.net",
        Reply: smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 1, 1}, Message: "No such user"}},
    // A temporary fault on the first two messages, so the client must retry.
    smtptest.Fault{At: smtptest.AtMessage, Times: 2,
        Reply: smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 0}, Message: "Try again later"}},
    // A server that takes 90 seconds to answer DATA.
    smtptest.Fault{At: smtptest.AtData, Delay: 90 * time.Second},
))
srv.Start()
defer srv.Close()
```

A `Reply` with the code 421 also ends the session after the command, so a
test can check how a client handles a server that shuts down in the middle.
A `Reply` of `smtpd.ErrDropConnection` closes the connection with no reply
at all.

A client must also handle a connection that breaks after the end of a
message and before the reply. It cannot know whether the message arrived. A
handler that records the message and then drops the connection makes that
case:

```go
srv := smtptest.NewUnstartedServer(func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
    ctx, err := rec.Handler(ctx, peer, env)
    if err != nil {
        return ctx, err
    }
    return ctx, smtpd.ErrDropConnection
})
```

`Times` and `After` count over all the sessions of the server, so a client
that retries on a new connection still reaches the third try. Each call of
`Inject` has counts of its own, so call it once for each server. `After` lets a
number of tries pass before a fault applies. With `After: 2, Times: 1`, only
the third try gets the reply, on whichever connection it comes. A test of a
client that keeps one connection can then check that the client recovers
from an error in the middle. When a fault reaches its `Times`, only that
fault stops: another fault at the same phase can still apply. A `Reply` that is not an
`smtpd.Error` gets `451 4.3.0`. The faults of one phase apply in the order of
the arguments.

A delay ends when the session ends, so `Close` waits five seconds for it at
most. On a pipe server inside a `testing/synctest` bubble, a delay takes no real time, so a
test of the timeouts of a client is fast. `Dial` waits 10 seconds for the
greeting, so a client with a longer delay at `AtConnect` opens its connection
with `DialContext`.

A fault at `AtAuth` adds an `Authenticate` hook, and the server offers AUTH
when it has one. Register an `Authenticate` hook of the test as well, or the
server takes every user name and password where the fault does not apply.

### Dial

`Dial` opens a connection and returns a `*smtp.Client` that completed the
handshake of the transport. It sends STARTTLS to a STARTTLS server, and it
does the TLS handshake before the greeting for an implicit TLS server:

```go
c := srv.Dial()
defer func() { _ = c.Quit() }()

if err := c.Auth(smtp.PlainAuth("", "joe", "secret", srv.Host)); err != nil {
    t.Fatalf("AUTH: %v", err)
}
```

Each call opens one connection. Use `Dial` for the parts of a test that only
need a working client. A client library under test connects to `Addr`
itself.

`DialContext` opens a raw connection and does no handshake. It has the
signature of `net.Dialer.DialContext`, so a client library under test can
take it as its dialer. It ignores the network and the address, and it always
connects to the server:

```go
conn, err := srv.DialContext(ctx, "tcp", "mx.example.org:25")
```

If the server stopped, `Dial` panics with the reason from `Serve`. A test
with a bad configuration reads that reason instead of a dial error.

`Dial` speaks SMTP. A test of an LMTP server sets `Config.LMTP` on an
unstarted server and drives the connection to `Addr` itself, because
`net/smtp` sends `EHLO`.

`Close` ends a session between two messages at once. It waits five seconds for
a message in progress, then closes the connection and writes one line to
stderr. A test that ends with a transaction open is the usual cause, so
`Close` does not fail for it.

### Send and Cmd

`Send` runs one transaction on a client: MAIL FROM, RCPT TO, DATA and QUIT.
It returns the first error, so a test can read the reply code of a
rejection:

```go
err := smtptest.Send(srv.Dial(), "sender@example.org",
    []string{"recipient@example.net"}, "Subject: hello\r\n\r\nbody\r\n")

var reply *textproto.Error
if !errors.As(err, &reply) || reply.Code != 550 {
    t.Errorf("RCPT TO error: got %v, want 550", err)
}
```

`Cmd` sends one raw command and compares the reply code. Use it for a
command that `net/smtp` does not send, such as XCLIENT or PROXY, or for bad
syntax:

```go
if err := smtptest.Cmd(c.Text, 550, "XCLIENT NAME=ignored"); err != nil {
    t.Errorf("XCLIENT: %v", err)
}
```

Both take a `*smtp.Client`, and not a `*smtptest.Server`. A test of your own
SMTP server can use them against a server that this package did not start.

### Certificates

Both TLS servers present a self-signed certificate for `localhost`,
`127.0.0.1` and `::1`. Three methods pass it to the client under test:

* `ClientTLSConfig()` returns a `*tls.Config` that trusts the server.
* `Certificate()` returns the parsed `*x509.Certificate`.
* `CertPEM()` returns the certificate in PEM form, for a client that reads a
  trust anchor from a file.
* `KeyPEM()` returns the private key in PEM form. With `CertPEM` it makes the
  pair that a server under test loads from two files.

To present your own certificate, set `TLS` before a `Start` method. The
`Start` methods keep that certificate and add the default one only when the
configuration holds none.

```go
srv := smtptest.NewUnstartedServer(rec.Handler)
srv.TLS = &tls.Config{Certificates: []tls.Certificate{expiredCert}}
srv.StartSTARTTLS()
defer srv.Close()
```

The code under test can build the whole server, with a TLS configuration of
its own. Put that server in `Config` and leave `TLS` nil: `StartTLS` and
`StartSTARTTLS` then take `Config.TLSConfig`.

```go
srv := smtptest.NewUnstartedServer(nil)
srv.Config = newServerUnderTest() // sets TLSConfig
srv.StartSTARTTLS()
defer srv.Close()
```

### Recording in front of a real handler

`Recorder.Handler` reads the body into memory and then puts an equal stream
back on `env.Data`. A stage that runs after it reads the same bytes, so the
`Recorder` also works in front of the delivery handler under test:

```go
srv := smtptest.NewUnstartedServer(deliveryHandlerUnderTest)
srv.Config.Use(smtpd.Middleware{Handler: rec.Handler})
srv.Start()
defer srv.Close()
```

### Pipe server

`NewPipeServer`, `NewPipeSTARTTLSServer`, `NewPipeTLSServer` and
`NewUnstartedPipeServer` run the server over an in-memory pipe in place of
TCP. Use a pipe server to test a timeout inside a
`testing/synctest` bubble. A pipe applies its deadlines in Go, so the fake
clock of the bubble controls them. A TCP deadline comes from the operating
system, which keeps the real clock.

```go
synctest.Test(t, func(t *testing.T) {
    srv := smtptest.NewUnstartedPipeServer(nil)
    srv.Config.ReadTimeout = time.Minute
    srv.Start()
    defer srv.Close()

    c := srv.Dial()
    defer c.Close()

    time.Sleep(2 * time.Minute)
    // The server closed the session, and no real time went by.
})
```

Make the server inside the bubble. A bubble controls only the channels and
the timers that were made inside it.

A pipe server differs from a TCP server in these ways:

* `Addr` is `"pipe"`, and `Host` and `Port` stay empty and zero. `Dial` and
  `DialContext` open the connections.
* `Peer.Addr` is the address of the pipe and carries no IP address. The
  server trusts the connection to send XCLIENT and a PROXY header, as it
  trusts a unix socket. Set `PeerAddr` to give the connections the address
  of a client:

  ```go
  srv.PeerAddr = &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 2525}
  ```

  The server then treats each connection as a TCP connection from that
  address: `Peer.Addr`, the hooks that check the client, such as
  `middleware.IPAddressRateLimit`, and the trust in a proxy go by it. Each
  connection keeps the address that the field held when it opened, and a
  later change to a `*net.TCPAddr` in the field does not reach it. XCLIENT
  changes a TCP address, so a test of XCLIENT needs `PeerAddr`.
* Each direction of a pipe holds 64 KiB. A write waits while that buffer is
  full, as a write to a TCP socket does. A write after the other end closed
  returns no error, and the data is lost.

### A listener of your own

The server accepts on a TCP listener of the loopback interface, because most
SMTP clients take an address and not a connection. A test that needs another
transport, such as a unix socket, replaces `Listener` before a `Start`
method:

```go
srv := smtptest.NewUnstartedServer(rec.Handler)
srv.Listener = myListener
srv.Start()
defer srv.Close()
```

Such a listener gives no TCP address. `Host` and `Port` stay empty and zero,
`Peer.Addr` no longer identifies the client, and `Dial` cannot open the
connection for you.

Migration guide - v1 → v2
--------------------------

The wire behavior is unchanged. The Go API changed significantly. Minimum
required Go version is 1.25.

### 1. Import path

```go
// v1
import "github.com/chrj/smtpd"

// v2
import "github.com/chrj/smtpd/v2"
```

### 2. `Handler` signature

`Handler` is now context-aware, takes an `*Envelope` (so it can replace
`Data`), and returns the context back.

```go
// v1
Handler: func(peer smtpd.Peer, env smtpd.Envelope) error { ... }

// v2
Handler: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) { ... }
```

### 3. `Envelope.Data` is a stream

```go
// v1
body := env.Data   // []byte, already buffered

// v2
body, err := io.ReadAll(env.Data)
// or: io.Copy(dst, env.Data) to stream without buffering
```

For DKIM / content inspection, read it once; for relay, stream it directly
into the upstream writer.

### 4. `Envelope.AddReceivedLine` → middleware `Handler`

v1's helper was removed along with the old buffered `Envelope.Data`. In v2,
put the `Received:` line in front of the message with `Envelope.Prepend`, in a
middleware `Handler`:

```go
srv.Use(addReceivedHeader())
```

The `addReceivedHeader` example above is the direct compatibility pattern.

### 5. Checkers are now middleware

The four checker fields (`ConnectionChecker`, `HeloChecker`, `SenderChecker`,
`RecipientChecker`) and `Authenticator` have been removed from `Server`. Use
`srv.Use(smtpd.Middleware{...})`:

```go
// v1
srv := &smtpd.Server{
    HeloChecker:   checkHelo,
    SenderChecker: checkSender,
    Authenticator: authFn,
}

// v2
srv := &smtpd.Server{}
srv.Use(smtpd.Middleware{
    CheckHelo: func(ctx context.Context, peer smtpd.Peer, name string) (context.Context, error) {
        return ctx, checkHelo(peer, name)
    },
    CheckSender: func(ctx context.Context, peer smtpd.Peer, addr string) (context.Context, error) {
        return ctx, checkSender(peer, addr)
    },
    Authenticate: func(ctx context.Context, peer smtpd.Peer, u, p string) (context.Context, error) {
        return ctx, authFn(peer, u, p)
    },
})
```

Or, for single-phase checks, use the lifting adapters from the `middleware`
package: `middleware.CheckHelo`, `middleware.CheckSender`, etc.

### 6. `AuthOptional` → `RequireAuth`

Registering an authenticator no longer implicitly enforces AUTH. Opt in:

```go
// v1
srv.Authenticator = authFn
srv.AuthOptional = false   // enforced at MAIL FROM

// v2
srv.Use(middleware.Authenticator(authFn))
srv.Use(middleware.RequireAuth())                        // MAIL FROM (default)
srv.Use(middleware.RequireAuthAt(middleware.AuthAtData)) // or pick a stage
```

### 7. `ForceTLS` → `RequireTLS`

```go
// v1
srv.TLSConfig = tlsCfg
srv.ForceTLS  = true

// v2
srv.TLSConfig = tlsCfg
srv.Use(middleware.RequireTLS())
```

### 8. `ProtocolLogger` → `Logger`

```go
// v1
srv.ProtocolLogger = log.New(os.Stderr, "", log.LstdFlags)

// v2
srv.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
```

Per-connection loggers are exposed to middleware via
`smtpd.LoggerFromContext(ctx)`.

### 9. `Shutdown(wait)` + `Wait()` → `Shutdown(ctx)`

```go
// v1
_ = srv.Shutdown(true)

// v2
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()
_ = srv.Shutdown(ctx)
```

### 10. `Peer.Password` removed

The password is still delivered to the `Authenticate` hook, but is no longer
stored on `Peer`. If you need it beyond the AUTH step, stash whatever you
need in the returned context.

### 11. Behavior differences worth testing

* A failed STARTTLS handshake now closes the connection (v1 continued the
  session in cleartext). The failure is reported through the `Disconnect`
  hook's `err` argument.
* `smtpd.Error` renders to `"{Code} {Message}"`, or to
  `"{Code} {Enhanced} {Message}"` when you set `Enhanced` -
  `errors.Is`/`errors.As` work as expected on it.
* A client that sends `EHLO` now gets the status codes of RFC 3463 on every
  reply. A test that asserts on the text of a reply must expect them. A
  client that sends `HELO` sees no change.
* `Reset` and `Disconnect` middleware hooks are new in v2.

Feedback
--------

Reach the author at [christian@technobabble.dk](mailto:christian@technobabble.dk).
