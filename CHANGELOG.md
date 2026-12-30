# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.13.0] - 2026-12-30

### Added

- `Peer.IP`: the address of the client as a `netip.Addr`, with an IPv4 address
  in its IPv4 form.
- `smtpd.ContextWithLogAttrs`: a hook adds attributes to every later log line of
  the session, those of the server included.
- `smtpd.ErrorFromReply`: a relay passes the reply of the next server on to its
  client.
- The log line `tls handshake failed` has a `remedy` when a client closes a TLS
  1.3 handshake after `STARTTLS` and the server sends session tickets. It names
  `SessionTicketsDisabled`.
- `smtpd.ErrTooManyConnections`: the `Disconnect` hooks get it for a connection
  over `Server.MaxConnections`.

### Changed

- The error of the `Disconnect` hooks is not nil for a connection over
  `Server.MaxConnections`. Before, such a connection looked like a clean end.
- The documentation of `Server.TLSConfig` tells a server that takes mail from
  the internet to set `SessionTicketsDisabled`. With the tickets of
  `crypto/tls`, the mail servers of Microsoft can close the TLS handshake and
  send the mail without encryption.
- `middleware.IPAddressRateLimit` answers `421` and not `450`. RFC 5321 gives
  `421` for a server that closes the connection. The session now also ends when
  the check runs after the connect phase, such as in `middleware.CheckHelo`.

## [2.12.1] - 2026-12-30

### Fixed

- `Serve` closes its listener when `Shutdown` ran before the call. Before, it
  left that listener open. `ListenAndServe` then kept the port that it bound,
  and the caller had no way to close it.

## [2.12.0] - 2026-12-30

### Added

- A server can serve more than one listener: call `Serve` once for each one.
  `Shutdown` now closes all of them. Before, it closed only the last one, and
  the other `Serve` calls went on.

### Changed

- `Shutdown` lets the messages in progress finish. Before, it canceled the
  context of every session at once, so a handler that obeys its context
  failed, and the client had to send the message again.
  - The contexts now end at the deadline of the context that `Shutdown` gets.
    A handler that waits for its own context to end now holds `Shutdown` until
    that deadline.
  - A session outside a transaction gets `421 4.3.2` and ends at once. Before,
    an idle client held `Shutdown` until the deadline, and its connection then
    closed without a reply.
  - A client inside a transaction can complete its message. The session ends
    with the same `421` after it.
- `smtptest.Server.Close` follows `Shutdown`. It no longer waits five seconds
  for an idle client, and the `Err` of such a session is now nil. A handler
  or a fault with a `Delay` now runs for up to five seconds after the call.
- `Server.MaxConnections` counts the connections of all listeners of a server
  together. Before, each `Serve` call had the whole limit for itself. A server
  with one listener sees no change.
- `Shutdown` gives no error for a listener that closed before the call. That
  also holds for a second call to `Shutdown`.

### Fixed

- A `CheckHelo` hook gets the `HeloName` and the `Protocol` of the greeting on
  its `Peer`. Before, both were empty at the first greeting, and a later
  greeting gave the values of the one before it.
  - `middleware.CheckHelo(middleware.SPF().HeloCheck)` had no name to check, so
    it refused no client. It now refuses a client if the SPF record of its HELO
    name does not permit the address. It also refuses one if that SPF record
    has an error.
- A `Serve` call that starts while `Shutdown` runs now always returns
  `ErrServerClosed`. Before, it could miss the shutdown and keep its listener
  open until the next connection.

## [2.11.0] - 2026-12-26

### Added

- `Server.DisableBinaryMIME` takes `BINARYMIME` out of the reply to `EHLO`,
  and the server then answers `555` to `BODY=BINARYMIME`. Use it for a relay
  whose next server does not take a binary message. The default stays as it
  was.
- `middleware.SPFChecker.Check` gives the SPF result and the domain that it is
  for. `middleware.RBLChecker.Check` gives every listing of the client, with
  the codes and the text of the list. Both refuse nothing. Use them to tag a
  message, for DMARC, or to write an `Authentication-Results` field.
- `MailParamsFromContext` gives a hook the parameters of `MAIL FROM`: `BODY`,
  `SMTPUTF8`, `RET` and `ENVID`. A relay that opens its own transaction in
  `CheckRecipient` can send them on. `ContextWithMailParams` prepares such a
  context for a test, as `ContextWithSender` does.
- `Received` writes a `Received` header field from the `Peer`: the HELO name,
  the address, the protocol and the TLS state of the client. The HELO name
  comes from the client, so `Received` replaces the characters that have a
  meaning in the field or are not printable US-ASCII, and it cuts a long name.
  This takes the place of `Envelope.AddReceivedLine` of v1.
- `Envelope.Prepend` puts text in front of the message, such as a `Received`
  field or another header field.

### Fixed

- `Envelope.Data` gives a `DATA` message as the client sent it, with `<CRLF>`
  at the end of each line. Before, the server gave each `<CRLF>` as `"\n"`. A
  bare LF then read as a line break, and a check of a DKIM signature had to
  put the CR back. A `BDAT` message always arrived with its `<CRLF>`.
  - A handler that cuts the message at `"\n"`, compares it, or writes it to a
    file now finds a `"\r"` in front of each `"\n"`. Convert the line breaks
    there if you need `"\n"` alone. `net/mail` and `net/smtp` take both.
  - `Server.MaxMessageSize` now counts both octets of each `<CRLF>`, as the
    `SIZE` parameter of RFC 1870 does. A message just under the limit can now
    be too large.
  - `Data` of a message in `smtptest.Recorder` changes in the same way.
- `middleware.RBL` takes only an answer in `127.0.0.0/8` as a listing, as
  RFC 5782 says. Before, every address was one. Spamhaus answers with an
  address in `127.255.255.0/24` when it refuses a query, such as one through
  a public resolver, so the check then refused every client with a `554`.
  Such a list now counts as clean.
- `middleware.RBL` writes a list without a usable answer to the log: a refused
  query, an address outside `127.0.0.0/8`, or a failed lookup. Before, a list
  that did not answer left no trace.

## [2.10.0] - 2026-12-20

### Added

- `Middleware.Quit` runs when the client sends `QUIT`, before the `221`
  reply. An error from the hook replaces the reply, and
  `smtpd.ErrDropConnection` closes the connection without one. The session
  ends after `QUIT` in each case.
- `smtptest.AtQuit` is a fault phase for the reply to `QUIT`. A `Delay` there
  makes a slow `221`, a `Reply` gives an error in its place, and
  `smtpd.ErrDropConnection` closes the connection without the `221`.
- `smtptest.Server.PeerAddr` gives the connections of a pipe server the
  address of a client. The server then treats each connection as a TCP
  connection from that address. A test can then cover a check that goes by
  the IP address of the client, such as `middleware.Greylist`, on the fake
  clock of a `testing/synctest` bubble.
- `smtptest.Session.Replies` gives the reply lines of the server from the
  transcript of a session, as `Commands` gives the commands of the client.

### Changed

- `smtptest.Server.StartTLS` and `StartSTARTTLS` take the `TLSConfig` that
  `Config` already holds when `TLS` is nil, such as one that the code under
  test built. Before, they replaced it with the self-signed certificate for
  `localhost`. `TLS` still comes first when both are set.

### Fixed

- `Shutdown` could return while the session of a connection that the server
  had just accepted still started. The server counted that session after it
  released the lock that `Shutdown` takes, so `Shutdown` could wait with a
  count of zero. The race detector reported it.
- An `smtpd.Error` with no `Enhanced` code, whose `Message` starts with a
  status code of the class of `Code`, keeps that code. The server added the
  generic code in front of it, so the reply carried two codes, such as
  `550 5.0.0 5.1.1 No such user`. Now it sends `550 5.1.1 No such user`.

## [2.9.0] - 2026-12-19

### Added

- `smtptest.Recorder.Wait` waits until the `Recorder` holds a number of
  messages, or until a context ends. A test of a client that sends from a
  goroutine of its own needs no loop that sleeps and looks.
- `smtptest.Message.Parse` reads the data of a message with `net/mail`, so a
  test can read the header fields and the body.
- `smtptest.Server.Sessions` and `smtptest.Server.WaitSessions` give the
  sessions that ended, each with the `Peer` at its end and the error that
  ended it. A test can check how many connections a client opened, whether it
  used STARTTLS, and whether it left a connection open.
- `smtptest.Inject` returns a middleware that applies `smtptest.Fault`s: an
  error reply, a delay before the reply, or both, at one phase of a session.
  `Times` limits a fault to a number of tries, for a test of the retries of a
  client, and `Addr` limits a fault to one sender or recipient.
- `smtptest.Fault.After` lets a number of tries pass before a fault applies.
  With `Times`, a fault applies to a range of tries, such as the third
  message on a connection that a client keeps.
- `Middleware.Trace` gets each command that the server reads and each line
  of each reply that it writes, in the order of the session. A `TraceLine`
  holds the line without its CRLF, and a command without the white space at
  its ends. The server replaces the credentials of `AUTH`, as in the log, and
  contains a panic in the hook.
- `smtptest.Session.Transcript` holds each command and each reply line of a
  session, and `Session.Commands` gives the commands alone. A test can check
  whether a client sent `QUIT`, or `RSET` after an error.

- `smtpd.ErrDropConnection`: a hook or a handler that returns it, or an
  error that wraps it, makes the server close the connection without a
  reply. The `Disconnect` hooks get the error. In a test of a client, it
  stands for a connection that breaks, such as after the end of a message and
  before the reply to it.

### Changed

- A hook or a handler that answers with an `smtpd.Error` with the code 421
  ends the session after the command. RFC 5321 gives 421 the meaning
  "closing transmission channel", and the server's own 421 replies already
  ended the session. In LMTP, every recipient gets its reply first.

  **This changes behavior.** Before, the session went on after such a reply.
  A hook that answers 421 and expects more commands on the same connection
  must answer with another code, such as 451.

### Fixed

- The first `BDAT` chunk of a message gets the whole of `DataTimeout` after
  the `CheckDataPreflight` hooks. Before, the time of the hooks counted
  against it. A hook that took longer than `DataTimeout` made the server
  answer `451` and close the session, when part of the chunk still had to
  arrive. A `DATA` message was not affected.

## [2.8.0] - 2026-12-18

### Added

- `Middleware.CheckDataPreflight` runs when the client starts to send a
  message, before the message arrives: at `DATA`, before the `354` reply, and
  at the first `BDAT` chunk. It sees the sender and every recipient, and an
  error refuses the message. A refused `BDAT` refuses every chunk that
  follows in the same message. `middleware.CheckDataPreflight` lifts a
  `DataCheck` into this hook.
- `smtptest.NewPipeServer`, `smtptest.NewPipeSTARTTLSServer`,
  `smtptest.NewPipeTLSServer` and `smtptest.NewUnstartedPipeServer` run the
  test server over an in-memory pipe in place of TCP. A pipe applies its
  deadlines in Go, so a test of a timeout inside a `testing/synctest` bubble
  takes no real time.
- `smtptest.Server.DialContext` opens a raw connection to a test server. It
  has the signature of `net.Dialer.DialContext`, so a client library under
  test can take it as its dialer.

### Changed

- The certificate of the TLS servers of `smtptest` is valid from 1999 to
  2100. Before, it was valid from one hour before the first server of the
  test binary until 24 hours after. A `testing/synctest` bubble starts its
  clock in the year 2000, so the old window failed there.

## [2.7.1] - 2026-12-18

### Changed

- go.mod names `toolchain go1.27.5`. Go 1.27.5 corrects
  [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038) in `encoding/json` and
  [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051) in `net/http`. The
  `toolchain` line applies only when this module is the main module, so a
  consumer gets the correction from its own Go version, not from this release.

### Security

- The module requires `golang.org/x/net` v0.64.0. Before, it required v0.62.0,
  which has [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051): IDNA
  processing uses too much CPU on some labels. The SPF middleware converts the
  domain of `HELO` and of `MAIL FROM` with that code, so a client controls the
  input. With it, `golang.org/x/text` moves from v0.43.0 to v0.44.0.

## [2.7.0] - 2026-11-25

### Security

- An `AUTH` command inside a mail transaction gets `503`. RFC 4954 section 4
  permits no `AUTH` command there, and the server took one.

  The hooks of a transaction read `Peer.Username`. A client that sent `AUTH`
  between `MAIL FROM` and `RCPT TO` had its sender checked without a user, and
  its recipients checked with one. A `CheckSender` hook that holds a user to
  its own address read no user there, so it let every sender pass. A
  `CheckRecipient` hook that lets a user relay then read the user. Such a
  client sent mail to any recipient under the address of another user.

  A transaction is open from `MAIL FROM` to the end of the message or to
  `RSET`, and the chunks of a `BDAT` transfer stand inside it. A `MAIL FROM`
  that the server refused opened none, so a client that gets `530` there can
  still send `AUTH`.

  **This changes behavior.** A client that sends `AUTH` after `MAIL FROM` gets
  `503 5.5.1`, where it got `235` before. The session and the transaction go
  on. Such a client must send `AUTH` before `MAIL FROM`, which is the order
  that RFC 4954 gives.

  A server whose hooks read `Peer.Username` at `MAIL FROM` and at `RCPT TO`
  needs this release.

- A client on a TLS listener can no longer hold the accept loop of the server.
  The server ran the TLS handshake of such a connection in the accept loop,
  with no deadline. One client that opened a connection and sent nothing
  therefore held every connection behind it, for as long as it stayed.

  The handshake now runs on the goroutine of the session, after the session
  took its slot of `Server.MaxConnections`. `Server.ReadTimeout` bounds the
  whole handshake. A handshake that fails, or one that takes longer, ends
  that session alone, and the `Disconnect` hooks read the cause.

  A plain listener with `STARTTLS` did not have this fault. That handshake
  always ran in the session, under the timeouts of the session.

  A server that listens with `tls.Listen` or `tls.NewListener` needs this
  release. An earlier version has no setting that bounds the handshake.

  **This changes behavior.** A connection over `Server.MaxConnections` on a
  TLS listener now closes without a reply. Before, it got a `421` after the
  handshake. A reply there needs the handshake first, and a client that sends
  nothing never finishes it. The limit does not count such a connection, so
  each one that waits keeps a goroutine and a file descriptor, with no bound
  on their number.

- With `Server.EnableProxyProtocol`, a session must begin with a PROXY
  header. A session that began with an SMTP command went on without a
  header, with the address of the proxy on `Peer.Addr`, and no
  `CheckConnection` hook ran for it. The RBL check and the rate limit stand in
  those hooks, so a client that reached the listener without the proxy got
  past both.

  A header of version 1 that did not read had the same result. `PROXY
  UNKNOWN`, a source port that is not a number, and too few fields got `501`,
  and the session went on. A source address that is not an address kept the
  address of the proxy without an error.

  The server now reads the header before the greeting, in both versions, and
  a stream that does not begin with one ends the session. A header of version
  1 must keep to the form of the specification, octet for octet. `PROXY
  UNKNOWN` is a valid header: the server keeps the addresses of the
  connection, as the specification asks.

  **This changes behavior.**

  - A session that does not begin with a header, and a header of version 1
    that does not read, end without a reply. Before, they got a `501` or a
    session. The `Disconnect` hooks read a `ProxyError`.
  - `PROXY UNKNOWN` gets the greeting, where it got `501`.
  - A header of version 1 from an address that is not trusted still gets
    `550`. The `Disconnect` hooks now read a `ProxyError` for it, as for a
    header of version 2.
  - A header of version 1 works on a connection without a TCP address, such
    as a unix socket. Before, it got `502`.
  - A header that stops before its end carries `io.ErrUnexpectedEOF` in
    `ProxyError.Err`, in both versions. Before, a header of version 2 that
    stopped after its first 16 octets carried `io.EOF`.

  A proxy that keeps to the specification sees no change. Look at the
  `Disconnect` hooks or at the `refused a PROXY header` log line to find a
  proxy that does not.

- The context of a session no longer grows with every command. Each command
  put a new context on top of the one before it, and so did each `MAIL FROM`
  and each end of a transaction. Every lookup of the logger or of the sender
  walked all of them, so each command cost more than the one before it.

  A client needs no authentication for that, and a session takes as many
  commands as the client sends. One connection that sent 100000 `NOOP`
  commands, which is 500 kB of traffic, held one processor core for more than
  30 seconds and 26 MB of memory. The same commands now take about one second,
  and the memory of the session does not grow.

  The values that the session sets now stand in one context, and a new one
  takes the place of the one before it. `LoggerFromContext`,
  `SenderFromContext` and `ContextWithSender` behave as they did before.

  A value that a hook adds with `context.WithValue` still stays for the rest
  of the session. A hook that adds one on every call therefore still makes the
  context grow. A hook that looks for its value first, and adds it one time
  for a session, keeps the context small.

- A `DATA` message ends at `<CRLF>.<CRLF>`, and at no other sequence. The
  server took `<LF>.<LF>`, `<LF>.<CRLF>` and `<CRLF>.<LF>` as the end of a
  message as well. RFC 5321 section 4.1.1.4 gives the one sequence, and it
  names `<LF>.<LF>` as one that a server must not take.

  The server reads commands again after the end of a message, so it read the
  rest of such a message as commands. A relay that passes one of the three
  sequences on let its client write a transaction into the session of the
  relay. The relay never saw the sender of that transaction. The message
  arrives from the address of the relay, so it passes an SPF check for every
  domain that sends through the relay. This is known as SMTP smuggling, and
  CVE-2023-51764 describes it for Postfix.

  The server read a `DATA` message through the reader of `net/textproto`,
  which takes a bare LF as a line break. It now reads the message with a
  reader of its own, which knows `<CRLF>` alone. A CR or an LF that stands
  alone is a character of the line it stands in.

  `BDAT` is not affected, because each chunk carries its length.

  **This changes behavior.**

  - A client that ends its message with `<LF>.<LF>` gets no reply. The server
    waits for `<CRLF>.<CRLF>` until `Server.DataTimeout`, and then it closes
    the connection. RFC 5321 section 2.3.8 asks every client for `<CRLF>`.
  - No line begins after a bare LF, so a dot after one stays in the body.
    Before, the server took that dot off as an escape.

  Update the module on every server that takes mail from a relay. No setting
  turns the earlier reading back on.

- An `XCLIENT` command with a value that does not read gets `501`, and no
  attribute of it reaches the peer. The server dropped such a value and took
  the rest of the command, so the attribute kept the value it had.

  For `ADDR`, that value is the address of the proxy. Postfix writes an IPv6
  client as `ADDR=IPV6:2001:db8::7`, which the server did not read. Every
  IPv6 client behind such a proxy therefore reached the RBL check, the SPF
  check, the greylist and the rate limits as the proxy.

  A value could also decode to a control character. `HELO=a+0D+0Ab` put a
  line break on `Peer.HeloName`, and a handler that writes the name into a
  `Received` header or into the log then wrote a line of the client's choice.

  The server also broke the command on a tab, a CR and the spaces of
  Unicode, where the specification gives one SP alone. A proxy that passes a
  HELO name on without encoding it keeps such a character inside the value.
  A client could then add an attribute of its own, such as `LOGIN=admin`.

  The server now reads the `IPV6:` form of `ADDR`, in either case. It answers
  `501` to an `ADDR` that is not an address, to a `PROTO` other than `SMTP`
  and `ESMTP`, and to a value with a control character. It answers `501` to
  a space of another kind than SP as well. It answers `503` to
  an `XCLIENT` command inside a mail transaction, which the specification
  asks for. Before, the command changed the client of a transaction whose
  sender the hooks had checked for another one.

  **This changes behavior.** A proxy that sends such a value, or that sends
  `XCLIENT` between `MAIL FROM` and the end of the message, gets an error
  where it got `220` before. A proxy that keeps to the specification sees no
  change, other than an IPv6 address that now arrives on `Peer.Addr`.

- The SPF middleware checks the policy of the domain after the last `@` of
  the sender. RFC 5321 lets a quoted local part carry an `@` of its own, and
  the SPF library took the domain after the first one. For
  `"x@attacker.example"@victim.example` it looked up a name that does not
  exist, which gave the result none. A client could therefore send under any
  domain, past the SPF policy of that domain.

  A domain of Unicode had the same result. The server keeps such a domain in
  the U-label form, and the DNS holds the A-label form alone. The middleware
  now converts the domain of the sender and the HELO name to the A-label form
  before the check, as RFC 6531 section 3.2 asks. A domain without an A-label
  form gives none, which RFC 7208 section 4.3 gives for a domain that is not
  well formed.

  The SPF library cannot carry an `@` in the local part, so it reaches the
  `%{l}` and `%{s}` macros of a record as `%40`. The macros then read
  `"x@y"` as they read `"x%40y"`. The DNS client of Go refuses a name with a
  `%` or an `@` without a query, so the two meet the same records through
  it. A resolver from `WithSPFResolver` that looks such a name up reads the
  two as one.

  The module now requires `golang.org/x/net` for the conversion, and
  `golang.org/x/text` with it.

  **This changes behavior.** Such a sender gets `550 5.7.23` where the policy
  of its domain refuses the address of the client. Before, it passed.

- `AUTH` refuses an empty user name and an empty password with `501`, in
  `PLAIN` and in `LOGIN`. The server gave both to the `Authenticate` hooks. A
  hook that binds to LDAP with an empty password makes an anonymous bind, and
  many directories answer that with success. RFC 4616 section 2 gives the user
  name and the password of `PLAIN` one character at the least.

- `AUTH PLAIN` refuses an authorization identity that is not the user name,
  with `535 5.7.8`. The server dropped that identity without a check, where
  RFC 4616 section 2 asks the server to verify that the credentials permit
  the client to act as it. The `Authenticate` hooks read no such identity, so
  the server takes the one identity that it derives itself: the user name.

  Both refusals come before the hooks, and they do not count against
  `Server.MaxAuthAttempts`.

  **This changes behavior.** A client that sends `admin\0user\0pass` gets
  `535` where it got the reply of the hook. A client that sends an empty
  identity, or the user name, sees no change.

- `IPAddressRateLimit` and `AuthRateLimit` hold one bucket for each IPv6 /64.
  They held one for each IPv6 address. RFC 4291 section 2.5.1 gives an
  interface identifier of 64 bits, so a client on an IPv6 network takes any of
  the 2^64 addresses of its /64. Such a client opened every connection, or
  sent every guess of a password, from a new address, and no limit held it.

  An IPv4 address keeps a bucket of its own, also in the IPv6 form
  `::ffff:192.0.2.7`. The log line of `AuthRateLimit` gives the address of the
  client as `ip` and the key of its bucket as `bucket`.

  **This changes behavior.** The clients of one IPv6 /64 now share a bucket,
  so one of them spends the tokens of the others.

- `Serve` keeps accepting after `EMFILE`, `ENFILE`, `ENOBUFS` and `ENOMEM`
  from `Accept`. It returned such an error, and the server stopped. A client
  that opened connections up to the limit of open files of the process could
  therefore stop the server for good.

  `Serve` now writes the error to the log, and accepts again after a pause of
  5ms that doubles up to one second, as `net/http` does. A connection that
  `Accept` gives sets the pause back to 5ms. Every other error from `Accept`
  still makes `Serve` return it.

  **This changes behavior.** `Serve` no longer returns these four errors. A
  timeout from `Accept` waits 5ms first, where it waited one second each
  time, and it goes to the log as well.

- A hook that returns an error that is not an `smtpd.Error` gives the client
  `451 4.3.0 Requested action aborted: local error in processing`, and the
  text of the error goes to the log at the error level. The server sent that
  text to the client with `502`. It comes from the site, such as the address
  of a database or the name of a file, so every client read it. A `502` also
  said that the server does not carry the command, which RFC 5321 section
  3.5.3 calls a fault.

  **This changes behavior.** A client that gets such an error reads `451`,
  and retries, where it read `502` and gave up. Return an `smtpd.Error` with a
  `5xx` code for an error that a retry does not cure.

- A `DATA` message whose read fails ends the session without a reply, also
  when the message is larger than `Server.MaxMessageSize`. The server cannot
  know how much of such a message is still on the wire, and it read the next
  line as a command.

  A message over the limit that timed out in the drain got `552`, which
  renewed the read deadline, and a reset. The session then read the rest of
  the message as commands. A client that sent such a message and paused past
  `Server.DataTimeout` had the lines after the pause run as commands of the
  session. A read that failed and then worked again had the same result.

  **This changes behavior.** Such a message gets no `552`, and the session
  closes. A message that ends with `<LF>.<LF>` already got no reply.

- The `DEBUG` log keeps the credentials of a refused `AUTH` out. A client
  whose `AUTH` the server refused before the `334`, such as in plain text or
  inside a mail transaction, can still send its user name and its password on
  lines of their own. The server read those lines as commands and wrote them
  to the log in base64.

  The two lines after such a refusal now reach the log as `[redacted]`,
  whatever they read as, because a line of base64 can read as a command of
  the server. Any other line that is not a command of the server reaches the
  log as `[redacted]` as well.

  **This changes behavior.** The `DEBUG` log no longer holds the text of an
  unknown command, such as a request of HTTP that reached the port, nor the
  two lines after a refused `AUTH`.

- An empty `Server.TrustedProxies` trusts the loopback addresses and unix
  sockets alone. It trusted the private ranges of RFC 1918 and RFC 4193 and
  the link-local addresses as well. Every host on such a network reaches the
  server from it, so with `EnableXCLIENT` or `EnableProxyProtocol` any of
  them could name a client of its choice, past the RBL check, the SPF check,
  the greylist and the rate limits.

  **This changes behavior.** A server whose proxy stands on another host, on
  a private network or not, must name the proxy:

  ```go
  srv.TrustedProxies = []netip.Prefix{
      netip.MustParsePrefix("10.0.0.5/32"),
  }
  ```

  Until then, the server refuses the proxy, and the log line of the refusal
  says that the list is empty and that the server trusts the loopback
  addresses alone.

- A session takes `Server.MaxCommands` commands, 10000 by default. The
  command after them gets `421 4.7.0` and does not run, and the server closes
  the connection. Nothing bounded the length of a session before:
  `Server.ReadTimeout` bounds the wait for one command, so a client that sent
  `NOOP` in time kept the session, and its slot of `Server.MaxConnections`,
  for as long as it liked. A hook that adds a value to the context for each
  command grew the context for as long as well.

  **This changes behavior.** A client that sends more than 10000 commands on
  one connection gets `421` and opens a new one. Set the field to `-1` for no
  limit.

- The server reads the rest of a `DATA` message that the handler did not
  read, up to twice `Server.MaxMessageSize`. Twice a size larger than half of
  the largest `int` wrapped to a negative number, and the server then read
  none of the rest. `math.MaxInt` is such a size, and on a 32-bit platform so
  is any size of 1 GiB or more.

  A handler that returned before the end of the message left its lines on
  the wire, and the session read them as commands. A relay that sent such a
  message on to the server then ran the commands of its own client in its
  own session. The limit now stops at the largest `int`, which is 2 GiB on a
  32-bit platform.

  At a `MaxMessageSize` of `math.MaxInt`, that limit is the size of the
  largest message. A message that reached it is now whole only when its end
  comes next, and too large when an octet comes first. Before, the server
  took such a message without its end. The count of the octets of a message
  also stops at the largest `int` now, where a read past it wrapped the
  count. Both take 2 GiB on a 32-bit platform.

  A refused `BDAT` chunk has a limit of twice `MaxMessageSize` as well, in 64
  bits on every platform. It wrapped for `math.MaxInt` on a 64-bit platform,
  and the server closed the session in the place of reading the chunk. It now
  reads the chunk, and the session goes on.

- `Serve` refuses a `Server.MaxMessageSize` below zero. No message fits below
  such a size, and the drain of a `DATA` message had no limit to read to. A
  handler that did not read the whole message then left the rest of it on the
  wire, and the session read it as commands.

  **This changes behavior.** A server with a negative `MaxMessageSize` no
  longer starts. Other limits take `-1` for no limit, and this one has no
  such value. Set the largest message in octets, or `0` for the default.

### Changed

- go.mod names `toolchain go1.27.4`. Go 1.27.4 corrects
  [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859) in `net/http`, which
  this module does not use. The `toolchain` line applies only when this
  module is the main module, so a consumer gets the correction from its own
  Go version, not from this release.

### Fixed

- The server cancels the context of a handler that still runs when its
  `BDAT` transfer ends before the last chunk: at `RSET`, at a refused chunk,
  and at the end of the session. The session waits for the handler there, and
  a handler that waited on its context, such as for another server, held the
  session and its slot of `MaxConnections` until that wait ended by itself.
  The client got no reply to its command for that time. An error that the
  cancel gives the handler stays out of the log, as the error of the body
  does.

  **This changes behavior.** The context that such a handler returns no
  longer replaces the context of the session, because the server cancelled
  it. A handler that returned before the end of the transfer, and a handler
  of a message that arrives whole, keep a live context, and the context that
  they return replaces the session context as before.

- `Serve` closes the listener when it refuses the configuration of the
  server, such as a `TrustedProxies` prefix that does not read. The listener
  stayed open, so after `ListenAndServe` the port stayed bound, and a retry
  with a value that works failed with "address already in use".

- A panic in the handler of a `BDAT` message reaches the log and the
  `Disconnect` hooks when the read of a chunk fails. The session dropped the
  result of the handler on that path, so the panic left no trace, and the
  hooks read the error of the read. The client now gets the `421` of a panic,
  as on every other path.

## [2.6.0] - 2026-10-31

### Changed

- The module needs Go 1.26 or later. Before this release, it needed Go 1.25
  or later. `golang.org/x/time` v0.16.0 and `github.com/chrj/keyrate` v0.2.6
  both set `go 1.26.0`, so go.mod must name at least that version. The API
  does not change.
- go.mod names `toolchain go1.27.3`. Go 1.27.3 corrects
  [GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809) in `crypto/x509`. The
  `toolchain` line applies only when this module is the main module, so a
  consumer gets the correction from its own Go version, not from this release.

### Fixed

- `middleware.IPAddressRateLimit` and `middleware.AuthRateLimit` with an `rps`
  of 0 hold an address at its burst for good. `github.com/chrj/keyrate` v0.2.6
  corrects an overflow of the eviction time of a bucket. Before, the sweep
  did not start on amd64, or an eviction gave an address that had used its
  burst a full burst again. With an `rps` of 0, the limiter now keeps the
  bucket of each address and does not evict it.

## [2.5.1] - 2026-09-07

### Security

- `blitiri.com.ar/go/spf` reads a record with the counts of RFC 7208. The
  version this module required, v1.5.1, held four faults that v1.6.0 corrects:

  - The count of the DNS lookups of a record was off by one, and the check of
    the void lookups took the wrong number as well. Section 4.6.4 caps both,
    and the cap is what holds a record of a sender from turning one message
    into a long run of queries.
  - A `ptr` term counted its lookups wrong when a record named it more than
    once.
  - A `ptr` term matched a name against the address under test loosely, and it
    read a subdomain where it had to read the name itself. Such a match gives
    a `pass` to a sender that the record does not name.
  - A macro that never ends, and an `a` or `mx` field with no domain, both read
    as valid.

  `middleware.SPF` passes the address, the HELO name and the sender of the
  session to `spf.CheckHostWithSender`, and a client names all three. The
  record comes from the domain of the sender.

### Changed

- go.mod names `toolchain go1.27.1`. The `go` directive stays at 1.25.0, which
  is the lowest version that builds this module, so a consumer on Go 1.25 reads
  that line alone and sees no change.

## [2.5.0] - 2026-09-01

### Added

- `middleware.AuthRateLimit` limits the failed authentication attempts of one
  address, across the connections of that address. `Server.MaxAuthAttempts`
  bounds a single connection, which a client that opens a new one for every
  guess would otherwise get around.

  A failed attempt takes a token, and a successful one takes none, so a client
  that always sends the right password never spends the bucket of its address.
  An address with no tokens left gets a `454` reply.

### Security

- `Server.MaxAuthAttempts` closes a connection whose `AUTH` commands keep
  failing. RFC 4954 section 6 asks for such a limit: `PLAIN` and `LOGIN` both
  carry a password, and one connection took as many guesses as the client
  cared to send.

  Only a refusal from the `Authenticate` hooks counts, and a successful `AUTH`
  sets the count back to zero.

  **This changes behavior.** The default is 5, so a client that fails five
  times now gets a `421` reply and a closed connection, where it could go on
  before. Set the field to `-1` for the behavior of earlier versions.

- `Server.TrustedProxies` holds the addresses that may restate the identity of
  the client, with a PROXY protocol header or an `XCLIENT` command. Both write
  `Peer.Addr`, which the greylist, the RBL check, the rate limit and the SPF
  check all read, so a client that reached either one took the identity of any
  client it named.

  The server reads the address of the connection, and never `Peer.Addr`: a
  header that arrived already wrote that one, so a client could otherwise name
  a trusted address and then act on it.

  A client that is not trusted gets `550` for an `XCLIENT` command, and `550`
  and a closed session for a `PROXY` command. A header of version 2 from one
  ends the session without a reply, and the `Disconnect` hooks read a
  `ProxyError`.

  A session that took a PROXY header for a client behind the proxy answers
  `550` to an `XCLIENT` command as well. Everything after such a header comes
  from that client, and the address of the connection stays that of the proxy,
  so it says nothing about who wrote the command. A header of the `LOCAL`
  command leaves `XCLIENT` open, because the proxy opened that connection for
  itself.

  **This changes behavior.** An empty list trusts the addresses that the public
  internet does not reach: the loopback addresses, the private ranges of RFC
  1918 and RFC 4193, and the link-local addresses. A proxy that reaches the
  server from any other address, such as a load balancer with a public one,
  has to be named:

  ```go
  srv.TrustedProxies = []netip.Prefix{
      netip.MustParsePrefix("203.0.113.7/32"),
  }
  ```

  The list replaces the default rule rather than adding to it, so a server
  that names its proxies and still takes connections over the loopback
  interface names that range too.

### Fixed

- `middleware.Greylist` holds the three parts of a triple apart. The key put
  the address of the client, the sender and the recipient in one string with a
  `|` between them, and RFC 5321 gives `|` to the local part of an address, so
  two triples could meet on one entry:

  ```
  sender "a|b@example.org" with recipient "c@example.net"
  sender "a"               with recipient "b@example.org|c@example.net"
  ```

  The second of them read the entry of the first, and it passed a delay that
  it never waited.

- One `AUTH` command can succeed in a session, and every `AUTH` command after
  it gets a `503` reply. RFC 4954 section 4 asks for that. The server took
  every one of them, so a client could take a second identity on a session
  whose earlier commands ran under the first.

  A refused `AUTH` closes no door, and a successful `STARTTLS` opens the
  session to a new one: the handshake drops what the client sent in plain
  text.

  **This changes behavior.** A client that sends `AUTH` twice gets a `503` for
  the second one, where the server authenticated it again before.

- `Server.Shutdown` closes the connection that the listener gave, and not the
  one that the session holds. `STARTTLS` puts a TLS connection in the place of
  that one, on the goroutine of the session. `Shutdown` read the same field
  from the goroutine of its caller, and nothing ordered the two.

  The TLS connection reads and writes through the connection of the listener,
  so a close of that connection ends an upgraded session as well.

## [2.4.0] - 2026-08-22

### Security

- The `PROXY` command comes first in a session, before every other command,
  and a later one gets a `503` reply. A proxy writes its header before it
  passes on anything of the client, so a `PROXY` command that comes after a
  command comes from the client behind the proxy.

  The server took every `PROXY` command before, and each one wrote `Peer.Addr`
  and ran the `CheckConnection` hooks again. A client behind the proxy could
  therefore take the address of another one, and the greylist, the RBL check
  and the rate limit all read that address.

  **This changes behavior.** A client that sends `PROXY` twice gets a `503`
  for the second one, where it got a greeting before.

### Fixed

- The read of a PROXY protocol header takes `Server.ReadTimeout`. A server
  with `Server.EnableProxyProtocol` holds the greeting back until the header
  arrives, and no deadline stood on that read before. A connection that sent
  nothing therefore held a goroutine of the server for as long as it stayed
  open.

- The readers of an SMTP keyword take the letters of US-ASCII, where they took
  `strings.EqualFold` before. That function folds the case of Unicode, and two
  runes fold to a letter of US-ASCII: U+017F to `s` and U+212A to `k`.

  `BDAT 10 LAſT` therefore ended a message, where `LAſT` is not the marker of
  RFC 3030. The two other readers, the `utf-8` address type of an `ORCPT`
  parameter and the marks of an `XCLIENT` attribute, carry no letter that a
  rune of Unicode folds to today, and they take the same reader now.

- A control character in the message of a reply becomes a space. A middleware
  writes what it knows into the message of a refusal, and some of that comes
  from the client. The user name of an `AUTH` command is one example: the
  session decodes it from base64, so it holds any byte at all.

  A line break inside a reply ended that reply and started a line of the
  client's choosing. The client then read an answer to a command that the
  server never ran.

  A byte at 0x80 and above stays as it is, so a message in UTF-8 arrives
  whole.

### Added

- `Server.EnableProxyProtocol` takes a header of version 2 of the PROXY
  protocol, next to the version 1 that it took before. Version 2 is binary,
  and the first octet of the stream tells the two versions apart.

  The address of the client goes on `Peer.Addr`: a `*net.TCPAddr` for the IPv4
  and the IPv6 families, and a `*net.UnixAddr` for a unix socket. A header of
  the `LOCAL` command, of the unspecified address family, or of the
  unspecified transport protocol carries no address of a client, and the
  addresses of the connection stay.

  A header of version 2 is the first line of the session in the same way as a
  header of version 1, so a `PROXY` command after one gets a `503` reply.

  A header that the server cannot read ends the session without a reply, which
  the specification asks for, and the `Disconnect` hooks read a `ProxyError`
  with the reason. A header that stops in the middle gives the same error, and
  `ProxyError.Err` carries the error of the read. The values that a proxy
  writes after the addresses come off the stream with the rest of the header,
  and the server looks at none of them.

- `Server.LMTP` serves the Local Mail Transfer Protocol of RFC 2033 in the
  place of SMTP. Such a server takes `LHLO` as the greeting and answers `500`
  to `HELO` and to `EHLO`, and `Peer.Protocol` holds `LMTP`.

  `LHLO` carries the semantics of `EHLO`, so the reply lists the extensions of
  the server, and the replies of the session carry a status code.

  The server writes one reply for every recipient of a message, in the order
  that `RCPT TO` added them, which RFC 2033 section 4.2 asks for. The last
  chunk of a `BDAT` transfer ends a message in the same way, so it takes the
  same replies.

  `Envelope.RejectRecipient` records the answer of one recipient, by the index
  of that recipient in `Envelope.Recipients`. A handler that takes the message
  for some of the recipients calls it for each of the rest. A recipient
  without an error of its own gets the reply of the message.

- The server answers the `VRFY` command of RFC 5321. A `Verify` hook in the
  middleware looks the name up and gives back a `Verification` with the
  mailbox of the user, which the client reads in a `250` reply.

  A hook that knows the name to be wrong returns an `Error`, such as `550` for
  a user that the server does not carry, or `553` for a name that more than
  one user answers to. The hooks run in `Use` order, and the first one that
  finds a mailbox or returns an error ends the phase.

  A server without a `Verify` hook answers `252`, which RFC 5321 section 7.3
  asks for. The server answered `500` before, and section 3.5.3 counts that
  answer as a fault: a `500` or a `502` says that the command is not
  implemented. A hook that fails gets a `451` for the same reason, and the
  error goes to the log.

  A server with `Server.EnableSMTPUTF8` takes the `SMTPUTF8` parameter of RFC
  6531 section 3.7.4.2 on the command, and the reply to that one command can
  then carry a mailbox of Unicode. The parameter takes no value, and a value
  on it gets a `501` reply. Without the parameter the reply keeps to US-ASCII:
  a `FullName` of Unicode goes and the mailbox stays, and a `Mailbox` of
  Unicode gets `252 2.6.8`.

- `Server.EnableSMTPUTF8` offers the `SMTPUTF8` extension of RFC 6531 and takes
  its parameter on `MAIL FROM`. Such a transaction carries an address of
  Unicode in UTF-8, in the local part and in the domain, and
  `Envelope.SMTPUTF8` tells the handler that it did.

  The extension is off by default, in the same way as `DSN`. A server that
  offers it says that it carries such a message onward, and the next server on
  the way has to offer the extension as well.

  A server that offers it holds every other transaction to US-ASCII: a
  non-ASCII sender without the parameter gets `550 5.6.7`, and a recipient gets
  `553 5.6.7`. Without `EnableSMTPUTF8`, the server answers `555` to the
  parameter and reads an address as it did before.

  A server with `EnableSMTPUTF8` reads an `ORCPT` parameter of the `utf-8`
  address type with the encoding of RFC 6533, where `\x{HEX}` holds one code
  point. RFC 6531 asks for that address type from a server that offers `DSN`
  next to `SMTPUTF8`. A transaction with the parameter takes the bytes of the
  address as they came, and every other one needs the escape.

  A server without `EnableSMTPUTF8` reads that value as ordinary xtext, in the
  way that it did before.

- The server offers `CHUNKING` and takes a message in chunks with the `BDAT`
  command of RFC 3030. There is nothing to turn on, in the same way as for
  `PIPELINING` and `8BITMIME`.

  `Envelope.Data` streams the chunks as they arrive: the handler starts with
  the first chunk and reads the message through the rest of the transfer, so a
  chunked message is never held in memory as a whole. The server runs the
  handler on a goroutine of its own and waits for it at `BDAT LAST`.

  A transfer that ends before the last chunk gives the handler an error in the
  place of the rest of the message, so half a message never looks whole to it.
  `RSET` does that, and so does a connection that closes in the middle.

  A chunk that the server refuses still comes off the wire, which is what
  RFC 3030 asks for: a chunk that stays there is read as commands.

- The server offers `BINARYMIME` and takes `BODY=BINARYMIME` on `MAIL FROM`.
  Such a message needs `BDAT`, so `DATA` answers `503` for one.

- `Envelope.BodyType` holds the `BODY` parameter of `MAIL FROM`, as one of the
  new `Body7Bit`, `Body8BitMIME` and `BodyBinaryMIME` values. It is empty when
  the client sent no such parameter.

- The server offers the `DSN` extension of RFC 3461 when `Server.EnableDSN` is
  set. It reads `RET` and `ENVID` on `MAIL FROM`, and `NOTIFY` and `ORCPT` on
  `RCPT TO`, and puts them on the new `Envelope.DSN` field.

  `DSN.Recipients` holds one entry for each address in `Envelope.Recipients`,
  at the same index, so a handler reads the parameters of one recipient
  together with the address.

  The server writes no notification of its own. It carries the request to the
  handler, which knows what became of the message.

  The extension is off by default. A server that offers it tells the client
  that a notification follows the request, and only the handler can write one.
  Without it, the server answers `555` to each of the four parameters, as it
  did before.

- The server offers `ENHANCEDSTATUSCODES` and writes the status code of
  RFC 3463 after the reply code, for example `250 2.1.5 Go ahead` and
  `550 5.7.1 Relay access denied`.

- `EnhancedCode` holds such a status code, and the new `Enhanced` field of
  `Error` carries it from a middleware to the client. The field is optional.
  An error that leaves it out takes the generic code for the class of `Code`,
  which RFC 3463 section 3.1 writes as `x.0.0`.

- The middleware in `middleware` sets a status code for each of its refusals.
  The SPF checker uses the codes of RFC 7372: `5.7.23` for a check that
  fails, and `5.7.24` for an error in the check.

### Changed

- `smtptest.Server.Dial` gives up after ten seconds on the part of a session
  that comes before the test: the connection, the greeting, and the TLS
  handshake of a transport that needs one. It waited for the greeting with no
  deadline before.

  A server that takes a connection and answers nothing held the client for as
  long as the test run, and the run then failed on its own timeout, with no
  line to name the cause. A listener that nobody accepts on does that, because
  the connection reaches the queue of the listener and waits there.

  The deadline comes off once the handshake is over, so a test that drives a
  slow session keeps its own pace.

- The parser of a `MAIL FROM` and `RCPT TO` command takes a parameter keyword
  that comes without a value, which is the form of the `SMTPUTF8` parameter.
  RFC 5321 section 4.1.2 writes the value as an optional part.

  A keyword with an `=` sign and nothing after it is still an error. A known
  keyword that needs a value and comes without one gets a `501` reply from the
  parameter reader, where the command parser refused it before. Both replies
  carry the same code.

- The session reads its command lines from the reader of the connection, where
  it read them through a `bufio.Scanner` before. A read that fails once fails
  from then on, in the way that a scanner stops for good. A scanner reads ahead, and the
  octets of a `BDAT` chunk follow the command line on the same stream.

  A message that a client sends in the same write as its `DATA` command now
  arrives whole. The scanner took those octets into a buffer of its own, where
  the reader of the body could not reach them. RFC 2920 tells a client to wait
  for the `354` reply, so this reached only a client that does not.

- A client that sends `EHLO` gets a status code on every reply after that
  command. A test that asserts on the text of a reply must expect it.

  Three replies stay as they were, because RFC 2034 takes them out of the
  extension: the greeting, the reply to `HELO` and the reply to `EHLO`. A
  client that sends `HELO` sees no change at all, because it never saw the
  server offer the extension.

  The `354` of `DATA` and the `334` of `AUTH` also stay as they were.
  RFC 3463 defines no status class for those replies.

## [2.3.1] - 2026-08-16

### Fixed

- The credentials of an `AUTH` command stay out of the log when the client
  writes the command with tabs between the parts. The server reads
  `AUTH<TAB>PLAIN<TAB><credentials>` as a command, and the log carried that
  line in full at the `DEBUG` level.

- An address with a quoted local part keeps its quoting. Before,
  `MAIL FROM:<" "@example.org>` put ` @example.org` into `Envelope.Sender`.
  That value is not an address any more. A relay that sends it on writes a
  command that the next server cannot read.

- An address that carries a line break gets a `501` reply. Such an address
  lets the client add a command of its own to the session of a relay.

## [2.3.0] - 2026-08-08

### Added

- `PanicError` records a panic from a `Handler` or a middleware hook. `Value`
  holds the value given to `panic`, and `Stack` holds the stack trace. The
  `Disconnect` hooks receive it through their `err` argument.

### Changed

- The server answers with the reply code that RFC 5321 gives for each fault.
  It used `502`, which means that the command is not implemented, for a
  command that came in the wrong order and for one with a bad argument.

  | The client does this | Before | Now |
  | --- | --- | --- |
  | Sends a command this server does not know | `502` | `500` |
  | Sends a line that is not a command | `502` | `500` |
  | Leaves out the name on `HELO` or `EHLO` | `502` | `501` |
  | Writes `MAIL FROM` or `RCPT TO` wrongly | `502` | `501` |
  | Gives an address that does not parse | `502` | `501` |
  | Writes `XCLIENT` or `PROXY` wrongly | `502` | `501` |
  | Sends `AUTH` with no mechanism | `502` | `501` |
  | Sends credentials that do not decode | `502` | `501` |
  | Sends `MAIL FROM` before a greeting | `502` | `503` |
  | Sends `MAIL FROM` twice | `502` | `503` |
  | Sends `RCPT TO` before `MAIL FROM` | `502` | `503` |
  | Sends `DATA` before `RCPT TO` | `502` | `503` |
  | Sends `AUTH` before a greeting | `502` | `503` |
  | Sends `STARTTLS` inside TLS | `502` | `503` |
  | Asks for a mechanism this server does not have | `502` | `504` |
  | Sends `AUTH` in plain text where STARTTLS is offered | `502` | `530` |

  `502` stays where the command really is not implemented: `AUTH` with no
  authenticator, `STARTTLS` with no TLS, `AUTH` in plain text where STARTTLS
  is not offered, and `XCLIENT` or `PROXY` on a connection that is not TCP.

  A client that reads the first digit only sees no change. One that matches
  the whole code has to be read again.

- A panic in a `Handler` or a middleware hook no longer stops the process. The
  server writes the panic and the stack trace to the log at the `ERROR` level,
  replies `421`, and closes that connection. Other sessions continue. A panic
  in a `Disconnect` hook is contained the same way.

  A server that must stop on a panic has to do the check in its own handler.

- A panic in `BaseContext` stops `Serve` with a `PanicError`, instead of
  stopping the process. The hook runs once, before the accept loop.

- A panic in `ConnContext` drops that connection only. The server writes the
  panic to the log and keeps accepting. A `ConnContext` that returns a nil
  context still stops `Serve`, because that fault repeats on every connection.

### Fixed

- `XCLIENT` decodes its attribute values. The XCLIENT specification writes
  them in the xtext encoding of RFC 1891, where `+` starts a byte written as
  two hexadecimal digits. The server read them as they came, so
  `LOGIN=user+40example.com` gave the user name `user+40example.com` instead
  of `user@example.com`. A `+` that two such digits do not follow stands for
  itself, so a value that the proxy sent without encoding still arrives whole.

- `XCLIENT` reads `[UNAVAILABLE]` and `[TEMPUNAVAIL]` as the marks for an
  attribute the proxy has no information for, and leaves that attribute as it
  was. `HELO` and `LOGIN` took the mark itself as the name and the user
  before, and `PORT=[UNAVAILABLE]` failed the whole command with `502`, which
  dropped the address of the client along with it.

- `XCLIENT` accepts a value that carries an equals sign, such as the padding
  of base64 in `LOGIN=dXNlcg==`. Every equals sign split the item before, so
  the server answered `502` and the proxy lost the attributes it sent.

- The server no longer reads a message without bound after it rejected the
  size. It read to the end of the message to keep the SMTP stream in step,
  which let a client hold the session for as long as `DataTimeout` allows. It
  now stops at twice `MaxMessageSize`.

  A message that ends inside that gets a `552` and the session goes on, as
  before. A client that is still sending gets a `552` and loses the
  connection, because the rest of the message would otherwise be read as SMTP
  commands.

- `middleware.Greylist` no longer reads the whole map on every `RCPT TO`. The
  sweep for expired entries ran on each check, under the lock, so each check
  cost as much as the map was large. At 20000 entries a check took 271µs. It
  now takes 156ns, and the cost no longer grows with the map.

  The sweep runs once a minute, and as soon as the map reaches the cap.
  Whether a triple is past the TTL is read at the check itself, so the answer
  does not depend on when the sweep runs.

### Security

- A successful `STARTTLS` now clears `Peer.HeloName`, `Peer.Protocol` and
  `Peer.Username`. The server kept the name from the greeting before the
  handshake, which goes over the wire in plain text where anybody on the path
  can change it. RFC 3207 says the server must drop what it learned there, and
  names the argument of `EHLO`.

  A handler or a middleware could therefore read a `HeloName` that an attacker
  in the middle chose.

  **This changes behavior.** The client must send `EHLO` or `HELO` again after
  `STARTTLS`. Without it, `MAIL FROM` is answered with `503`. Client libraries
  already do this: `StartTLS` in `net/smtp` sends `EHLO` again as part of the
  call. A client of your own that skips it stops working.

- `middleware.Greylist` holds at most 100000 triples and drops the oldest at
  that point. The map had no bound, so a client that sent many different
  triples made the server hold all of them until the 24 hour TTL removed them.
  `WithGreylistMaxEntries` sets another cap.

- The credentials of an `AUTH` command no longer go to the log. At the `DEBUG`
  level the server writes every line it receives, and the inline forms of
  `AUTH` carry the credentials on that line:

  ```
  line="AUTH PLAIN AGh1bnRlcjJ1c2VyAHN1cDNyczNjcjN0"
  ```

  Base64 is not protection, so anybody who read the log had the password. The
  server now keeps the verb and the mechanism, and replaces the rest with
  `[redacted]`.

  Read your logs if you run with `DEBUG` and accept `AUTH`. Passwords in them
  must be changed.

## [2.2.0] - 2026-08-06

### Added

- `github.com/chrj/smtpd/v2/smtptest`: test servers that run on the loopback
  interface, for end-to-end tests of an SMTP client. The package follows
  `net/http/httptest`.
  - `NewServer`, `NewSTARTTLSServer` and `NewTLSServer` cover the three
    transports. `NewUnstartedServer` gives a server that a test configures
    first.
  - `Recorder` is an `smtpd.Handler` that keeps the messages that the client
    sent. It restores `env.Data`, so it also works as a middleware stage in
    front of a delivery handler.
  - `Server.Dial` returns a `*smtp.Client` that already completed the
    handshake of the transport. `Addr`, `Host` and `Port` give the address in
    the three forms that a client needs.
  - `ClientTLSConfig`, `Certificate`, `CertPEM` and `KeyPEM` pass the
    certificate of the server to the client under test.
  - `Send` runs one transaction and returns the reply of the server. `Cmd`
    sends one raw command, such as XCLIENT or PROXY. Both take an
    `*smtp.Client`, so a test of an SMTP server of your own can use them
    against a server that the package did not start.

## [2.1.2] - 2026-07-25

A test for `AllowInsecureAuth` on a connection without TLS. The library did
not change.

## [2.1.1] - 2026-07-25

### Fixed

- `LoggerFromContext` added one phase attribute for every phase that a
  session passed. A log record from a handler carried the whole list. Each
  phase now tags a fresh logger, so a record names only the phase that
  produced it.

## [2.1.0] - 2026-07-25

### Added

- `Server.AllowInsecureAuth` permits AUTH on a connection that did not
  negotiate TLS. It is false by default, because PLAIN and LOGIN both send
  the password in the clear. Set it only when the transport is trusted by
  other means, such as a listener on the loopback interface. Fixes #19.

## [2.0.0] - 2026-07-05

Ground-up rewrite of the v1 API. The SMTP wire behavior is unchanged; the Go
programming model is new. Import as `github.com/chrj/smtpd/v2`. See the
[migration guide](README.md#migration-guide---v1--v2) for a field-by-field
walkthrough.

### Added

- `context.Context` threaded through every hook and handler, cancelled when the
  connection closes or `Shutdown` is called.
- Composable `Middleware` value with optional per-phase hook fields
  (`CheckConnection`, `CheckHelo`, `CheckSender`, `CheckRecipient`,
  `Authenticate`, `Handler`, `Reset`, `Disconnect`), registered via `Server.Use`.
- Streaming `Envelope.Data` as an `io.ReadCloser` — no forced buffering.
- Structured logging via `*slog.Logger` on `Server.Logger`, with a
  per-connection logger exposed through `LoggerFromContext`.
- `SenderFromContext` for retrieving the current MAIL FROM in later stages.
- Context-aware `Shutdown(ctx)` that drains in-flight sessions.
- `Reset` and `Disconnect` middleware hooks.
- Ready-made middleware in `github.com/chrj/smtpd/v2/middleware`: SPF, RBL,
  greylisting, per-IP rate limiting, `RequireAuth`/`RequireAuthAt`, `RequireTLS`,
  and lifting adapters (`CheckConnection`, `CheckSender`, `CheckData`, ...).

### Changed

- `Handler` is now `func(ctx, peer, *Envelope) (ctx, error)` — context-aware,
  takes an `*Envelope` so it can replace `Data`, and returns the context back.
- The `Server` checker fields (`ConnectionChecker`, `HeloChecker`,
  `SenderChecker`, `RecipientChecker`, `Authenticator`) are replaced by
  middleware registered with `Server.Use`.
- `AuthOptional` is replaced by opt-in `middleware.RequireAuth` /
  `middleware.RequireAuthAt`; registering an authenticator no longer implicitly
  enforces AUTH.
- `ForceTLS` is replaced by `middleware.RequireTLS`.
- `ProtocolLogger` (`*log.Logger`) is replaced by `Logger` (`*slog.Logger`).
- `Shutdown(wait bool)` + `Wait()` are replaced by `Shutdown(ctx)`.
- `smtpd.Error` renders as `"{Code} {Message}"` and works with
  `errors.Is`/`errors.As`.
- A failed STARTTLS handshake now closes the connection (v1 continued in
  cleartext); the failure is reported through the `Disconnect` hook's `err`.

### Removed

- `Envelope.AddReceivedLine` — inject the `Received:` line from a middleware
  `Handler` and replace `env.Data` instead.
- `Peer.Password` — the password is still passed to the `Authenticate` hook but
  is no longer stored on `Peer`.

[Unreleased]: https://github.com/chrj/smtpd/compare/v2.13.0...main
[2.13.0]: https://github.com/chrj/smtpd/releases/tag/v2.13.0
[2.12.1]: https://github.com/chrj/smtpd/releases/tag/v2.12.1
[2.12.0]: https://github.com/chrj/smtpd/releases/tag/v2.12.0
[2.11.0]: https://github.com/chrj/smtpd/releases/tag/v2.11.0
[2.10.0]: https://github.com/chrj/smtpd/releases/tag/v2.10.0
[2.9.0]: https://github.com/chrj/smtpd/releases/tag/v2.9.0
[2.8.0]: https://github.com/chrj/smtpd/releases/tag/v2.8.0
[2.7.1]: https://github.com/chrj/smtpd/releases/tag/v2.7.1
[2.7.0]: https://github.com/chrj/smtpd/releases/tag/v2.7.0
[2.6.0]: https://github.com/chrj/smtpd/releases/tag/v2.6.0
[2.5.1]: https://github.com/chrj/smtpd/releases/tag/v2.5.1
[2.5.0]: https://github.com/chrj/smtpd/releases/tag/v2.5.0
[2.4.0]: https://github.com/chrj/smtpd/releases/tag/v2.4.0
[2.3.1]: https://github.com/chrj/smtpd/releases/tag/v2.3.1
[2.3.0]: https://github.com/chrj/smtpd/releases/tag/v2.3.0
[2.2.0]: https://github.com/chrj/smtpd/releases/tag/v2.2.0
[2.1.2]: https://github.com/chrj/smtpd/releases/tag/v2.1.2
[2.1.1]: https://github.com/chrj/smtpd/releases/tag/v2.1.1
[2.1.0]: https://github.com/chrj/smtpd/releases/tag/v2.1.0
[2.0.0]: https://github.com/chrj/smtpd/releases/tag/v2.0.0
