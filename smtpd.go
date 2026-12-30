// Package smtpd implements an SMTP server with support for STARTTLS, authentication (PLAIN/LOGIN), XCLIENT and optional restrictions on the different stages of the SMTP session.
//
// Server.LMTP serves the Local Mail Transfer Protocol of RFC 2033 in the
// place of SMTP, with one reply for every recipient of a message.
package smtpd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ErrServerClosed is returned by Serve/ListenAndServe after Shutdown.
var ErrServerClosed = errors.New("smtpd: server closed")

// ErrTooManyConnections is the error that the Disconnect hooks get for a
// connection over Server.MaxConnections. No other hook ran for that
// connection, except Trace.
var ErrTooManyConnections = errors.New("smtpd: too many connections")

// Protocol identifies the variant that the greeting of the client selected:
// SMTP after HELO, ESMTP after EHLO, LMTP after LHLO. Read it from
// Peer.Protocol in phase hooks and handlers.
type Protocol string

const (
	// SMTP is set on Peer.Protocol after a HELO greeting.
	SMTP Protocol = "SMTP"
	// ESMTP is set on Peer.Protocol after an EHLO greeting, which also
	// enables extensions advertised in the 250 response.
	ESMTP Protocol = "ESMTP"
	// LMTP is set on Peer.Protocol after an LHLO greeting, which a server
	// of Server.LMTP takes in the place of HELO and of EHLO. It enables the
	// same extensions as ESMTP, and the server writes one reply for every
	// recipient of a message.
	LMTP Protocol = "LMTP"
)

// extended reports whether the greeting of the client came with the
// extensions of ESMTP. RFC 5321 gives them to a client that sent EHLO, and
// RFC 2033 section 4.1 gives the same to a client that sent LHLO. A client
// that sent HELO saw no offer of them, so it reads the replies of RFC 5321.
func (p Protocol) extended() bool {
	return p == ESMTP || p == LMTP
}

// Peer describes the remote client. Fields are populated progressively as
// the SMTP session advances: Addr and ServerName are set at connection
// time, HeloName after HELO/EHLO, Protocol at the same point, TLS after
// a successful (implicit or STARTTLS) handshake, and Username after AUTH.
// A Peer is passed by value to every phase hook and handler, so hook
// implementations observe the peer state as of the current phase.
type Peer struct {
	HeloName   string
	Username   string
	Protocol   Protocol
	ServerName string
	Addr       net.Addr
	TLS        *tls.ConnectionState
}

// IP gives the IP address of the client. ok is false for a client without
// one, such as that of a unix socket.
//
// An IPv4 address always comes in its IPv4 form, also from a listener that
// gives it as ::ffff:192.0.2.1. A netip.Prefix for IPv4 then matches it.
func (p Peer) IP() (ip netip.Addr, ok bool) {
	return connIP(p.Addr)
}

// Error is the SMTP protocol error returned by middleware phase hooks
// (CheckConnection, CheckHelo, CheckSender, CheckRecipient,
// CheckDataPreflight, Authenticate, Verify, Quit)
// and by Handler to signal a wire-level rejection. Code is the 3-digit
// SMTP status code (for example 550 or 421) and Message is the text after
// the code in the reply line. The session layer inspects the returned error
// via errors.As: an Error produces "{Code} {Message}" on the wire, while
// any other non-nil error gets "451 4.3.0" and goes to the log.
//
// A Code of 421 also ends the session. RFC 5321 gives 421 the meaning
// "closing transmission channel", so the server closes the connection after
// the command, as it does after a 421 of its own. In LMTP, every recipient
// gets its reply first.
//
// Enhanced holds the RFC 3463 status code. It is optional: the zero value
// takes the generic code for the class of Code, such as "5.0.0" for a 550.
// Set it to give the client a precise reason, such as {5, 7, 1} for a
// refused relay.
//
// A Message that starts with a status code of the class of Code, such as
// "5.1.1 No such user" for a 550, keeps that code. The server then adds no
// generic code in front of it.
//
// The server writes the status code only to a client that sent EHLO, and
// only after that command. See EnhancedCode.
type Error struct {
	Code     int
	Enhanced EnhancedCode
	Message  string
}

// Error writes the code, the status code and the message. It leaves out a
// status code that the caller did not set, because the server writes one
// only to a client that sent EHLO. The generic code that such an error
// takes on the wire is a property of the session, not of the error.
func (e Error) Error() string {
	if e.Enhanced.valid() {
		return fmt.Sprintf("%d %s %s", e.Code, e.Enhanced, e.Message)
	}
	return fmt.Sprintf("%d %s", e.Code, e.Message)
}

// enhanced gives the status code to write for this error. An error that
// carries none takes the generic code for the class of Code, unless Message
// starts with a status code of that class. Such a message goes to the client
// as it is, so the reply carries one status code and not two.
func (e Error) enhanced() EnhancedCode {
	if e.Enhanced.valid() {
		return e.Enhanced
	}
	if startsWithStatusCode(e.Code, e.Message) {
		return EnhancedCode{}
	}
	return defaultEnhancedCode(e.Code)
}

// ErrDropConnection makes the server close the connection without a reply. A
// hook or a handler returns it, or an error that wraps it, in the place of an
// Error. The server writes no reply to the command, closes the connection
// after it, and gives the error to the Disconnect hooks. It does not write
// the error to the log as a fault.
//
// Use it for a client that the server ends without a word. In a test of a
// client, it stands for a connection that breaks, such as after the end of a
// message and before the reply to it. The client then cannot know whether
// the message arrived.
var ErrDropConnection = errors.New("smtpd: drop the connection without a reply")

// PanicError is the error recorded on a session when a Handler or a
// middleware hook panics. Value is the value given to panic and Stack is the
// stack trace taken at the point of recovery. Disconnect hooks receive it
// through their err argument, and callers match it with errors.As.
type PanicError struct {
	Value any
	Stack []byte
}

func (e PanicError) Error() string {
	return fmt.Sprintf("smtpd: panic: %v", e.Value)
}

// Handler delivers a received message. It is the terminal stage of an SMTP
// transaction: the server invokes Server.Handler once per accepted message,
// after every middleware-contributed Handler stage has run. The returned
// context replaces the session context for any subsequent commands on the
// connection.
//
// A message that arrives in BDAT chunks starts its handlers with the first
// chunk, on a goroutine of its own, and env.Data gives the chunks as they
// arrive. A handler that reads env.Data to the end therefore waits for the
// last chunk. The peer is the one of the moment the message started, because
// the session goes on reading commands while the handler runs.
//
// A transfer can end before BDAT LAST: at RSET, at a refused chunk, or at the
// end of the session. The server then gives env.Data an error. A handler that
// still runs then also has ctx cancelled, and the server waits for it. The
// context that such a handler returns does not replace the session context,
// because the message did not arrive. A handler that returned before keeps
// the rule above.
//
// A panic in a Handler stops that session only: the server logs it, replies
// 421, closes the connection, and reports a PanicError to the Disconnect
// hooks. Other sessions continue.
type Handler func(ctx context.Context, peer Peer, env *Envelope) (context.Context, error)

// Middleware participates in one or more SMTP phases. Every field is optional;
// a nil field means "this middleware contributes nothing to that phase". When
// registered via Server.Use, all non-nil hooks for a given phase run in Use
// order; the first non-nil error short-circuits the phase.
//
// Handler is the middleware's pre-deliver stage. It runs once the message
// starts to arrive, before Server.Handler, and in series with every other
// middleware Handler in Use order. Middlewares may mutate the envelope
// - including replacing env.Data - to rewrite or enrich the message before
// delivery. A non-nil error aborts the transaction: later middleware Handlers
// and Server.Handler are not called. This is *not* an "around" wrapper; there
// is no next to call, the server invokes each stage in sequence.
type Middleware struct {
	// Handler runs as a pre-deliver stage, once the message starts to
	// arrive and before Server.Handler. nil = no contribution. Middlewares
	// may mutate env, including replacing env.Data. The first non-nil error
	// aborts delivery: subsequent middleware Handlers and Server.Handler are
	// skipped.
	Handler Handler

	// Per-phase hooks. nil = no contribution to that phase. Hooks run in
	// Use order; the first non-nil error short-circuits the phase.
	//
	// CheckHelo gets the peer with the HeloName and the Protocol of the
	// greeting. If a hook refuses the greeting, the session keeps the values
	// from before it.
	CheckConnection func(ctx context.Context, peer Peer) (context.Context, error)
	CheckHelo       func(ctx context.Context, peer Peer, name string) (context.Context, error)
	CheckSender     func(ctx context.Context, peer Peer, addr string) (context.Context, error)
	CheckRecipient  func(ctx context.Context, peer Peer, addr string) (context.Context, error)
	Authenticate    func(ctx context.Context, peer Peer, username, password string) (context.Context, error)
	Reset           func(ctx context.Context, peer Peer) context.Context

	// CheckDataPreflight runs when the client starts to send a message, before
	// the message arrives. It runs at the DATA command, before the 354 reply,
	// and at the first BDAT chunk of a message. The envelope is complete at
	// that point, so the hook sees the sender and every recipient.
	//
	// env is a copy of the envelope, so a change to it does not reach the
	// server. Data is nil, because the message is not there yet. Use Handler
	// to read the message.
	//
	// The hooks run in Use order. The first error refuses the message, and
	// no Handler runs. The DATA command gets the reply of the error, and the
	// transaction stays open, so the client can send RSET. The first BDAT
	// chunk and every chunk after it get the reply of the error. The server
	// reads those chunks and discards them.
	//
	// In LMTP, a refused DATA command gets one reply. A refused BDAT LAST gets
	// one reply for each recipient, as the end of every message does.
	CheckDataPreflight func(ctx context.Context, peer Peer, env *Envelope) (context.Context, error)

	// Verify runs for a VRFY command and looks the name up. name is the
	// argument of the command, as the client wrote it: RFC 5321 section
	// 3.5.1 gives a user name, a mailbox, or a string of another kind that
	// the site knows.
	//
	// A hook that finds the user returns the mailbox, and the client gets a
	// 250 reply with it. A hook that knows the name to be wrong returns an
	// Error, such as 550 for a user that the server does not carry, or 553
	// for a name that more than one user answers to.
	//
	// A hook that finds nothing returns the zero Verification and no error,
	// and the hook after it looks next. A name that no hook verified gets a
	// 252 reply, which RFC 5321 section 7.3 asks for: a server must never
	// look as though it verified a name that it did not.
	//
	// The message of an Error goes on the wire as the hook wrote it, and the
	// server writes it to every client. RFC 6531 section 3.7.4.2 holds a
	// reply to US-ASCII unless the client asked for UTF-8, and the hook does
	// not see that parameter, so keep the message to US-ASCII.
	//
	// The mailbox needs no such care. A mailbox of Unicode takes the reply of
	// RFC 6531 where the client asked for one, and a 252 where it did not.
	//
	// The hooks run in Use order. The first one that finds a mailbox or
	// returns an error ends the phase.
	Verify func(ctx context.Context, peer Peer, name string) (context.Context, Verification, error)

	// Trace runs for each command that the server reads, and for each line of
	// each reply that it writes, in the order of the session. It sees the
	// session and does not change it. Use it to keep a transcript, such as
	// for a test of a client or for an audit.
	//
	// The server does not give the octets of a message, or the lines of an
	// AUTH exchange after a 334 reply, to Trace. It replaces the credentials
	// of AUTH and a line whose verb it does not know, as it does in the log.
	//
	// The server recovers a panic in a Trace hook and writes it to the log,
	// and the session goes on. The hooks after it still run.
	Trace func(ctx context.Context, peer Peer, line TraceLine)

	// Quit runs when the client sends QUIT, before the 221 reply. The
	// session ends after QUIT, whatever the hooks return, as RFC 5321
	// section 4.1.1.10 asks. A session that ends without QUIT, such as at
	// Shutdown, runs no Quit hook.
	//
	// An error replaces the 221 reply: an Error gives its reply, and
	// ErrDropConnection closes the connection without a reply. Any other
	// error gets 451 4.3.0 and goes to the log. RFC 5321 asks for the 221,
	// so a hook that returns an error stands for a server that breaks the
	// rule, such as in a test of a client.
	//
	// The hooks run in Use order. The first error ends the phase. The
	// Disconnect hooks run after them and get the context that they
	// returned.
	Quit func(ctx context.Context, peer Peer) (context.Context, error)

	// Disconnect runs exactly once per session, after the final reply is
	// flushed and before the underlying connection is closed. err is nil
	// when the session ended cleanly (QUIT, or the 421 of a Shutdown) and
	// non-nil when a TLS handshake, a read, or a DATA read error terminated
	// it. A session that Shutdown closes at its deadline ends with such an
	// error. A connection over Server.MaxConnections ends with
	// ErrTooManyConnections.
	// Middleware-level rejections (CheckConnection, CheckSender, etc.) are
	// reported as clean ends - they already produced an SMTP reply.
	Disconnect func(ctx context.Context, peer Peer, err error)
}

// Server is an SMTP server. Configure it by setting fields on a zero
// value, register middleware with Use, then call ListenAndServe or Serve.
// All configuration fields must be set before Serve is called; the server
// reads them under no lock once the accept loop starts. Shutdown stops a
// running server and lets the messages in progress finish.
type Server struct {
	// Identity
	Hostname       string // default: "localhost.localdomain"
	WelcomeMessage string // default: "{Hostname} ESMTP ready.", and "{Hostname} LMTP ready." with LMTP

	// LMTP serves the Local Mail Transfer Protocol of RFC 2033 in the place
	// of SMTP. Such a server takes LHLO as the greeting and answers 500 to
	// HELO and to EHLO, and Peer.Protocol holds LMTP.
	//
	// The server writes one reply for every recipient of a message, in the
	// order that RCPT TO added them, so the client learns which of them the
	// server holds the message for. A handler that takes a message for some
	// of the recipients calls Envelope.RejectRecipient for each of the rest.
	//
	// LMTP keeps no queue: a client holds the message until the server
	// answers 250 for a recipient, and it delivers no message on its own.
	// Serve it where the local mail system reaches it and nothing else, such
	// as a unix socket or an address of the loopback interface. RFC 2033
	// section 5 keeps the protocol off port 25 and away from wide area
	// networks.
	LMTP bool

	// Timeouts
	//
	// ReadTimeout also bounds the TLS handshake of a connection from a TLS
	// listener. It is one deadline for the whole handshake there.
	ReadTimeout  time.Duration // per-read; default 60s
	WriteTimeout time.Duration // per-write; default 60s
	DataTimeout  time.Duration // DATA command; default 5m

	// Limits
	//
	// MaxConnections counts the connections of every listener of the server
	// together. A connection over it gets a 421 reply, and the server
	// closes it. On a TLS listener, such a connection closes without a reply:
	// the reply needs the TLS handshake first, and the handshake waits for
	// the client.
	MaxConnections int // default 100; -1 unlimited
	MaxMessageSize int // default 10MB; enforced at protocol level; no value below zero
	MaxRecipients  int // default 100

	// MaxAuthAttempts is the number of AUTH commands that can fail on one
	// connection. The server answers the attempt that reaches the limit with
	// 421 and closes the connection.
	//
	// RFC 4954 section 6 asks for such a limit. PLAIN and LOGIN both carry a
	// password, and without a limit one connection takes as many guesses as
	// the client cares to send.
	//
	// Only a refusal from the Authenticate hooks counts. A command that does
	// not read, or one whose credentials are not base64, leaves the count
	// where it is. A successful AUTH sets the count back to zero.
	//
	// The limit counts the attempts of one connection, so a client that opens
	// another one starts over. Pair it with middleware.AuthRateLimit, which
	// holds the failures of an address across connections.
	MaxAuthAttempts int // default 5; -1 unlimited

	// MaxCommands is the number of commands that one session takes. The
	// command after them gets 421 and does not run, and the server closes the
	// connection.
	//
	// Nothing else bounds how long a session lasts: ReadTimeout bounds the
	// wait for one command, and a client that sends NOOP in time keeps the
	// session for as long as it likes. A hook that adds a value to the context
	// of the session for each command grows it for as long as well.
	//
	// The lines of a DATA message, of a BDAT chunk and of an AUTH exchange
	// are no commands. The default takes some 3000 messages of one recipient
	// each, and a client that sends mail in bulk opens a new connection after
	// the 421 and goes on.
	MaxCommands int // default 10000; -1 unlimited

	// TrustedProxies holds the addresses that may restate the identity of the
	// client that reaches the server, with a PROXY protocol header or an
	// XCLIENT command. Both write Peer.Addr, which the greylist, the RBL
	// check and the rate limit all read, so a client that reaches either one
	// takes the identity of any client it names.
	//
	// The server reads the address of the connection, and never Peer.Addr: a
	// header that arrived already wrote that one.
	//
	// An empty list trusts the loopback addresses alone, which covers a proxy
	// on the host of the server. A private range is not trusted by default:
	// every host on such a network reaches the server from it, and any of
	// them could name a client of its choice.
	//
	// Give the list where the proxy stands on another host, on a private
	// network or not:
	//
	//	srv.TrustedProxies = []netip.Prefix{
	//	    netip.MustParsePrefix("10.0.0.5/32"),
	//	}
	//
	// A client that is not trusted gets 550 for an XCLIENT command and for a
	// PROXY header of version 1, and its session ends without a reply for a
	// PROXY header of version 2. The address of the connection stays on
	// Peer.Addr.
	//
	// A unix socket and a pipe are always trusted: they carry no address to
	// match, and a local process is at the other end of one. An address of any
	// other kind that carries no IP is refused, because no prefix can name it
	// either.
	//
	// A session that took a PROXY header for a client behind the proxy takes
	// no XCLIENT command. The proxy passes on what that client sends, so the
	// address of the connection says nothing about who wrote the command.
	//
	// The list bounds who may speak for another client. It does not turn the
	// extensions on: without Server.EnableProxyProtocol or
	// Server.EnableXCLIENT the server takes neither, from any address.
	TrustedProxies []netip.Prefix

	// Extensions
	EnableXCLIENT bool

	// EnableProxyProtocol takes the header of the PROXY protocol of HAProxy
	// ahead of the SMTP session, and puts the address of the client on
	// Peer.Addr. The server takes version 1, which is a line of text, and
	// version 2, which is binary.
	//
	// A server with this field holds the greeting back until the header
	// arrives, so give it a listener that the proxy alone reaches. A session
	// that does not begin with a header ends without a reply, and no hook
	// runs for it. A client that sends a header of its own from a trusted
	// address writes the address that the hooks read.
	//
	// A header that the server cannot read ends the session without a reply,
	// in both versions, and the Disconnect hooks get a ProxyError. A header
	// for a connection of the proxy itself, such as a health check, leaves
	// the addresses of the connection where they are.
	EnableProxyProtocol bool

	// EnableDSN offers the DSN extension of RFC 3461 and takes its
	// parameters: RET and ENVID on MAIL FROM, NOTIFY and ORCPT on RCPT TO.
	// The server puts them on Envelope.DSN, where the handler reads them.
	//
	// The extension is off by default. A server that offers it tells the
	// client that a notification follows the request, and only the handler
	// can write one. Turn it on where the handler acts on Envelope.DSN, or
	// where it passes the parameters to a relay behind the server.
	//
	// Without it, the server answers 555 to each of the four parameters,
	// and a client that follows RFC 3461 sends none of them.
	EnableDSN bool

	// EnableSMTPUTF8 offers the SMTPUTF8 extension of RFC 6531 and takes its
	// parameter on MAIL FROM. A transaction that carries the parameter takes
	// an address of Unicode in UTF-8, and Envelope.SMTPUTF8 tells the handler
	// that it did.
	//
	// A VRFY command takes the parameter as well, and the reply to that one
	// command can then carry a mailbox of Unicode. See Middleware.Verify.
	//
	// The extension is off by default. A server that offers it says that it
	// carries such a message onward, and the next server on the way has to
	// offer the extension as well. Turn it on where the handler keeps the
	// message, or where it relays to a server that takes one.
	//
	// A server that offers the extension holds every other transaction to
	// US-ASCII: it answers 550 to a non-ASCII sender and 553 to a non-ASCII
	// recipient that came without the parameter, which is what RFC 6531
	// section 3.5 asks for. Without EnableSMTPUTF8, the server answers 555 to
	// the parameter and reads an address as it did before.
	EnableSMTPUTF8 bool

	// DisableBinaryMIME takes BINARYMIME out of the reply to EHLO, and the
	// server then answers 555 to BODY=BINARYMIME. CHUNKING stays, so a client
	// can still send a message with BDAT.
	//
	// RFC 3030 permits a relay to pass a binary message on only to a server
	// that offers the extension as well. Turn it off where the handler sends
	// the message on with the DATA command, as net/smtp does. The client then
	// converts the message before it sends it.
	DisableBinaryMIME bool

	// TLSConfig turns on STARTTLS. The server uses it as it is.
	//
	// Set SessionTicketsDisabled on it for a server that takes mail from the
	// internet. In TLS 1.3, crypto/tls sends a session ticket before the
	// client finished the handshake. The mail servers of Microsoft can then
	// close the connection and send the mail without encryption. See
	// https://go.dev/issue/70232.
	TLSConfig *tls.Config

	// AllowInsecureAuth permits AUTH on connections that have not negotiated
	// TLS. It is false by default: AUTH is neither advertised nor accepted in
	// plain text, because PLAIN and LOGIN both transmit the password in the
	// clear. RFC 4954 discourages offering them without a security layer.
	//
	// Set this only when the transport is trusted by other means - a listener
	// bound to loopback, a unix socket, or a private network segment. Pair it
	// with a CheckConnection middleware that rejects non-local peers so the
	// exposure is bounded explicitly rather than by assumption.
	AllowInsecureAuth bool

	// Logging
	Logger *slog.Logger // nil = silent

	// BaseContext optionally specifies a function that returns the base
	// context for incoming connections. If nil, context.Background() is used.
	// It runs once, before the accept loop, so a panic here stops Serve with
	// a PanicError.
	BaseContext func(net.Listener) context.Context

	// ConnContext optionally specifies a function that modifies the context
	// used for a new connection. The provided ctx is derived from BaseContext
	// and has a per-connection cancel. A panic here drops that connection
	// only: the server logs it and keeps accepting. Returning a nil context
	// stops Serve, because that fault repeats on every connection.
	ConnContext func(ctx context.Context, conn net.Conn) context.Context

	// Handler is the terminal delivery stage. It runs after every middleware
	// Handler stage has run successfully. nil is treated as a no-op handler
	// that accepts and discards the message.
	Handler Handler

	// Pre-resolved per-phase hook lists, populated by Use.
	handlers           []Handler
	connectionCheckers []func(ctx context.Context, peer Peer) (context.Context, error)
	heloCheckers       []func(ctx context.Context, peer Peer, name string) (context.Context, error)
	senderCheckers     []func(ctx context.Context, peer Peer, addr string) (context.Context, error)
	recipientCheckers  []func(ctx context.Context, peer Peer, addr string) (context.Context, error)
	preflightCheckers  []func(ctx context.Context, peer Peer, env *Envelope) (context.Context, error)
	authenticators     []func(ctx context.Context, peer Peer, username, password string) (context.Context, error)
	verifiers          []func(ctx context.Context, peer Peer, name string) (context.Context, Verification, error)
	resetters          []func(ctx context.Context, peer Peer) context.Context
	disconnecters      []func(ctx context.Context, peer Peer, err error)
	tracers            []func(ctx context.Context, peer Peer, line TraceLine)
	quitters           []func(ctx context.Context, peer Peer) (context.Context, error)

	mu sync.Mutex

	// listener is the one of the last Serve call, for Addr.
	listener net.Listener

	// listeners holds the listener of each Serve call that runs. The keys are
	// pointers, because a net.Listener can be of a type that is no map key.
	listeners map[*net.Listener]struct{}

	// connections counts the sessions of every listener that hold a place
	// under MaxConnections.
	connections int

	active     map[*session]context.CancelFunc
	wg         sync.WaitGroup
	inShutdown atomic.Bool
}

// Use registers a Middleware. Each non-nil field is appended to the matching
// per-phase list and runs in Use order at the corresponding SMTP stage. Use
// is not safe to call concurrently with Serve; configure all middleware
// before starting the server.
func (srv *Server) Use(m Middleware) *Server {
	if m.Handler != nil {
		srv.handlers = append(srv.handlers, m.Handler)
	}
	if m.CheckConnection != nil {
		srv.connectionCheckers = append(srv.connectionCheckers, m.CheckConnection)
	}
	if m.CheckHelo != nil {
		srv.heloCheckers = append(srv.heloCheckers, m.CheckHelo)
	}
	if m.CheckSender != nil {
		srv.senderCheckers = append(srv.senderCheckers, m.CheckSender)
	}
	if m.CheckRecipient != nil {
		srv.recipientCheckers = append(srv.recipientCheckers, m.CheckRecipient)
	}
	if m.CheckDataPreflight != nil {
		srv.preflightCheckers = append(srv.preflightCheckers, m.CheckDataPreflight)
	}
	if m.Authenticate != nil {
		srv.authenticators = append(srv.authenticators, m.Authenticate)
	}
	if m.Verify != nil {
		srv.verifiers = append(srv.verifiers, m.Verify)
	}
	if m.Reset != nil {
		srv.resetters = append(srv.resetters, m.Reset)
	}
	if m.Disconnect != nil {
		srv.disconnecters = append(srv.disconnecters, m.Disconnect)
	}
	if m.Trace != nil {
		srv.tracers = append(srv.tracers, m.Trace)
	}
	if m.Quit != nil {
		srv.quitters = append(srv.quitters, m.Quit)
	}
	return srv
}

func (srv *Server) checkConnection(ctx context.Context, peer Peer) (context.Context, error) {
	var err error
	for _, h := range srv.connectionCheckers {
		ctx, err = h(ctx, peer)
		if err != nil {
			return ctx, err
		}
	}
	return ctx, nil
}

func (srv *Server) checkHelo(ctx context.Context, peer Peer, name string) (context.Context, error) {
	var err error
	for _, h := range srv.heloCheckers {
		ctx, err = h(ctx, peer, name)
		if err != nil {
			return ctx, err
		}
	}
	return ctx, nil
}

func (srv *Server) checkSender(ctx context.Context, peer Peer, addr string) (context.Context, error) {
	var err error
	for _, h := range srv.senderCheckers {
		ctx, err = h(ctx, peer, addr)
		if err != nil {
			return ctx, err
		}
	}
	return ctx, nil
}

func (srv *Server) checkRecipient(ctx context.Context, peer Peer, addr string) (context.Context, error) {
	var err error
	for _, h := range srv.recipientCheckers {
		ctx, err = h(ctx, peer, addr)
		if err != nil {
			return ctx, err
		}
	}
	return ctx, nil
}

// checkDataPreflight runs the CheckDataPreflight hooks. Each hook gets a copy
// of env of its own, so that no hook changes the transaction, or the envelope
// that the next hook sees.
func (srv *Server) checkDataPreflight(ctx context.Context, peer Peer, env *Envelope) (context.Context, error) {
	var err error
	for _, h := range srv.preflightCheckers {
		view := env.preflightCopy()
		ctx, err = h(ctx, peer, &view)
		if err != nil {
			return ctx, err
		}
	}
	return ctx, nil
}

func (srv *Server) quit(ctx context.Context, peer Peer) (context.Context, error) {
	var err error
	for _, h := range srv.quitters {
		ctx, err = h(ctx, peer)
		if err != nil {
			return ctx, err
		}
	}
	return ctx, nil
}

func (srv *Server) authenticate(ctx context.Context, peer Peer, username, password string) (context.Context, error) {
	var err error
	for _, h := range srv.authenticators {
		ctx, err = h(ctx, peer, username, password)
		if err != nil {
			return ctx, err
		}
	}
	return ctx, nil
}

// verify runs the Verify hooks until one of them finds a mailbox or refuses
// the name. A hook that finds nothing lets the next one look, and a name that
// none of them verified comes back as the zero Verification.
func (srv *Server) verify(ctx context.Context, peer Peer, name string) (context.Context, Verification, error) {
	var (
		verified Verification
		err      error
	)

	for _, h := range srv.verifiers {
		ctx, verified, err = h(ctx, peer, name)
		if err != nil {
			return ctx, Verification{}, err
		}
		if verified.Mailbox != "" {
			return ctx, verified, nil
		}
	}
	return ctx, Verification{}, nil
}

func (srv *Server) reset(ctx context.Context, peer Peer) context.Context {
	for _, h := range srv.resetters {
		ctx = h(ctx, peer)
	}
	return ctx
}

// deliver runs every middleware Handler and then Server.Handler. The peer
// comes as an argument, because a chunked message runs the handlers on a
// goroutine of its own, where the peer of the session can change under them.
func (srv *Server) deliver(ctx context.Context, peer Peer, env *Envelope) (context.Context, error) {
	var err error
	for _, h := range srv.handlers {
		ctx, err = h(ctx, peer, env)
		if err != nil {
			return ctx, err
		}
	}
	if srv.Handler != nil {
		return srv.Handler(ctx, peer, env)
	}
	return ctx, nil
}

func (srv *Server) disconnect(ctx context.Context, peer Peer, err error) {
	for _, h := range srv.disconnecters {
		h(ctx, peer, err)
	}
}

func (srv *Server) hasAuthenticator() bool {
	return len(srv.authenticators) > 0
}

// tooManyAuthFailures reports whether a session that saw failures refused
// attempts has reached MaxAuthAttempts. A limit of -1, or of any other value
// below one, closes no connection.
func (srv *Server) tooManyAuthFailures(failures int) bool {
	return srv.MaxAuthAttempts > 0 && failures >= srv.MaxAuthAttempts
}

// tooManyCommands reports whether a session that already read read commands
// has reached MaxCommands, so that the next command must not run. A limit of
// -1, or of any other value below one, closes no connection.
//
// The count is of the commands before the next one, so the largest limit
// needs no count past it, and the session counts only while a limit stands:
// the count never wraps.
func (srv *Server) tooManyCommands(read int) bool {
	return srv.MaxCommands > 0 && read >= srv.MaxCommands
}

// trackSession adds s to the live sessions and counts it in wg, unless the
// server shuts down. It reports whether it did. The caller then calls
// wg.Done when the session ends.
//
// The count goes up while mu is held. Shutdown takes mu before it waits on
// wg, so it always sees the count. A count that went up after the unlock
// could meet a Wait that began at zero, and Shutdown would return while the
// session still starts.
func (srv *Server) trackSession(s *session, cancel context.CancelFunc) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.inShutdown.Load() {
		return false
	}
	if srv.active == nil {
		srv.active = make(map[*session]context.CancelFunc)
	}
	srv.active[s] = cancel
	srv.wg.Add(1)
	return true
}

// trackListener adds l to the listeners that Shutdown closes, unless the
// server shuts down. It reports whether it did.
func (srv *Server) trackListener(l *net.Listener) bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.inShutdown.Load() {
		return false
	}
	if srv.listeners == nil {
		srv.listeners = make(map[*net.Listener]struct{})
	}
	srv.listeners[l] = struct{}{}
	srv.listener = *l
	return true
}

func (srv *Server) untrackListener(l *net.Listener) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	delete(srv.listeners, l)
}

// takePlace takes a place under MaxConnections, and reports whether one was
// free. The caller gives the place back with freePlace.
func (srv *Server) takePlace() bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.MaxConnections > 0 && srv.connections >= srv.MaxConnections {
		return false
	}
	srv.connections++
	return true
}

func (srv *Server) freePlace() {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.connections--
}

func (srv *Server) untrackSession(s *session) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	delete(srv.active, s)
}

// configureDefaults checks the configuration and fills in the defaults. Each
// Serve call runs it, so it holds mu. The first call that runs writes every
// default, and a later one finds nothing to write.
func (srv *Server) configureDefaults() error {
	srv.mu.Lock()
	defer srv.mu.Unlock()

	// No message fits below a size of zero, and the drain of a DATA message
	// has no limit to read to, so the rest of a message that the handler did
	// not read would run as commands. Other limits take -1 for no limit, and
	// this one has no such value, so -1 is refused as well.
	if srv.MaxMessageSize < 0 {
		return fmt.Errorf("smtpd: Server.MaxMessageSize is %d, and a size below zero takes no message: set the largest message in octets, or 0 for the default of 10240000", srv.MaxMessageSize)
	}
	if srv.MaxMessageSize == 0 {
		srv.MaxMessageSize = 10240000
	}
	if srv.MaxConnections == 0 {
		srv.MaxConnections = 100
	}
	if srv.MaxRecipients == 0 {
		srv.MaxRecipients = 100
	}
	if srv.MaxAuthAttempts == 0 {
		srv.MaxAuthAttempts = 5
	}
	if srv.MaxCommands == 0 {
		srv.MaxCommands = 10000
	}
	if srv.ReadTimeout == 0 {
		srv.ReadTimeout = 60 * time.Second
	}
	if srv.WriteTimeout == 0 {
		srv.WriteTimeout = 60 * time.Second
	}
	if srv.DataTimeout == 0 {
		srv.DataTimeout = 5 * time.Minute
	}
	if srv.Hostname == "" {
		srv.Hostname = "localhost.localdomain"
	}

	// A prefix that does not read matches no address, so the server would
	// refuse every proxy and say only that the address is not trusted. The
	// zero value of netip.Prefix is the one that arrives here, from a
	// netip.ParsePrefix whose error the caller passed over.
	for i, prefix := range srv.TrustedProxies {
		if !prefix.IsValid() {
			return fmt.Errorf("smtpd: Server.TrustedProxies[%d] is not a prefix that reads, and it would match no address", i)
		}
	}
	if srv.WelcomeMessage == "" {
		protocol := ESMTP
		if srv.LMTP {
			protocol = LMTP
		}
		srv.WelcomeMessage = fmt.Sprintf("%s %s ready.", srv.Hostname, protocol)
	}
	return nil
}

// errNilConnContext reports a ConnContext that returned a nil context. It
// separates that fault, which repeats on every connection, from a panic,
// which the accept loop survives.
var errNilConnContext = errors.New("smtpd: ConnContext returned nil")

// baseContext calls Server.BaseContext and contains a panic from it. The
// hook runs once, before the accept loop, so a panic there stops Serve.
func (srv *Server) baseContext(l net.Listener) (ctx context.Context, err error) {
	if srv.BaseContext == nil {
		return context.Background(), nil
	}

	defer func() {
		if v := recover(); v != nil {
			ctx, err = nil, PanicError{Value: v, Stack: debug.Stack()}
		}
	}()

	ctx = srv.BaseContext(l)
	if ctx == nil {
		return nil, errors.New("smtpd: BaseContext returned nil")
	}
	return ctx, nil
}

// connContext calls Server.ConnContext and contains a panic from it. The hook
// runs once per connection, so the caller drops that connection and keeps
// accepting.
func (srv *Server) connContext(in context.Context, conn net.Conn) (ctx context.Context, err error) {
	if srv.ConnContext == nil {
		return in, nil
	}

	defer func() {
		if v := recover(); v != nil {
			ctx, err = nil, PanicError{Value: v, Stack: debug.Stack()}
		}
	}()

	ctx = srv.ConnContext(in, conn)
	if ctx == nil {
		return nil, errNilConnContext
	}
	return ctx, nil
}

// ListenAndServe opens a TCP listener on addr and serves SMTP on it.
func (srv *Server) ListenAndServe(addr string) error {
	if srv.inShutdown.Load() {
		return ErrServerClosed
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return srv.Serve(l)
}

// The pauses of Serve after an error from Accept that passes. The first one
// is short, so that the server goes on as soon as a file is free again, and
// each one after it is twice as long, up to one second. net/http waits in the
// same way.
const (
	acceptPauseMin = 5 * time.Millisecond
	acceptPauseMax = time.Second
)

// acceptErrorPasses reports whether an error from Accept passes on its own,
// so that Serve waits and accepts again. A timeout passes. So do the limits of
// the process and of the system on open files and on memory: they ease as
// soon as a connection closes, and a server that stopped at one would stay
// down until someone started it again.
//
// Any other error, such as that of a closed listener, comes back on every
// call, and Serve returns it.
func acceptErrorPasses(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}

	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM)
}

// Serve accepts connections on l and handles each in its own goroutine.
// It returns ErrServerClosed after Shutdown. It closes l whenever it returns,
// also when Shutdown ran before the call, and when it refuses the
// configuration of the server.
//
// An error from Accept that passes, such as a timeout or the limit of open
// files, does not stop Serve. It goes to the log, and Serve accepts again
// after a pause of 5ms that doubles up to one second. Serve returns every
// other error from Accept.
//
// Call Serve once for each listener to serve more than one of them, each call
// on a goroutine of its own. The calls share the configuration and
// MaxConnections, and one call to Shutdown ends all of them. A call that
// returns another error does not end the others.
func (srv *Server) Serve(l net.Listener) error {
	// The listener closes on every return, so that ListenAndServe does not
	// keep the port that it bound.
	defer func() { _ = l.Close() }()

	if !srv.trackListener(&l) {
		return ErrServerClosed
	}

	// The untrack runs before the close, so that Shutdown does not close l
	// once more.
	defer srv.untrackListener(&l)

	if err := srv.configureDefaults(); err != nil {
		return err
	}

	baseCtx, err := srv.baseContext(l)
	if err != nil {
		return err
	}

	// pause is the wait before the next call to Accept, after a call that
	// failed with an error that passes. It is zero after a call that worked.
	var pause time.Duration

	for {
		conn, err := l.Accept()
		if err != nil {
			if srv.inShutdown.Load() {
				return ErrServerClosed
			}
			if !acceptErrorPasses(err) {
				return err
			}

			if pause == 0 {
				pause = acceptPauseMin
			} else {
				pause = min(2*pause, acceptPauseMax)
			}
			srv.newLogger().Error("accept failed, and the server tries again after a pause",
				slog.Any("error", err),
				slog.Duration("pause", pause),
			)
			time.Sleep(pause)
			continue
		}
		pause = 0

		connCtx, cancel := context.WithCancel(baseCtx)
		connCtx, err = srv.connContext(connCtx, conn)
		if err != nil {
			// Read the address before the close, so the log line still
			// names the peer.
			peer := conn.RemoteAddr().String()
			cancel()
			_ = conn.Close()

			// A nil context is a fault in the configuration and repeats on
			// every connection, so it stops the server. A panic stops the
			// one connection that caused it.
			if errors.Is(err, errNilConnContext) {
				return err
			}
			srv.newLogger().Error("dropped a connection",
				slog.String("peer", peer),
				slog.Any("error", err),
			)
			continue
		}

		ctx, s := srv.newSession(connCtx, conn)

		if !srv.trackSession(s, cancel) {
			cancel()
			_ = conn.Close()
			return ErrServerClosed
		}

		go func() {
			defer srv.wg.Done()
			defer srv.untrackSession(s)
			defer cancel()
			if !srv.takePlace() {
				s.reject(ctx)
				return
			}
			defer srv.freePlace()
			s.serve(ctx)
		}()
	}
}

// Shutdown closes the listener of every Serve call, and waits for the live
// sessions to end.
//
// A session outside a mail transaction gets a 421 reply and ends at once. A
// client that sent MAIL FROM can complete its message, and the session ends
// after the reply to it. The hooks and the handlers that run keep a live
// context until then.
//
// If ctx ends first, Shutdown cancels the context of every session that is
// left and closes its connection. It waits until the handlers returned, and it
// then returns ctx.Err(). Give ctx a deadline: a client can hold a transaction
// open for as long as it sends commands in time.
//
// Calling Shutdown more than once is safe.
func (srv *Server) Shutdown(ctx context.Context) error {
	srv.inShutdown.Store(true)

	srv.mu.Lock()
	var errs []error
	for l := range srv.listeners {
		errs = append(errs, (*l).Close())
	}
	lnerr := errors.Join(errs...)
	// A second call to Shutdown has no listener left to close.
	clear(srv.listeners)
	for s := range srv.active {
		s.stop()
	}
	srv.mu.Unlock()

	done := make(chan struct{})
	go func() {
		srv.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return lnerr
	case <-ctx.Done():
		// Deadline hit - cancel the contexts, so that handlers that honor
		// them return, and close the connections, so that blocked network
		// I/O returns as well. Closing the connection of the
		// listener ends a session that upgraded to TLS as well, because the
		// TLS connection reads and writes through this one.
		srv.mu.Lock()
		for s, cancel := range srv.active {
			cancel()
			_ = s.rawConn.Close()
		}
		srv.mu.Unlock()
		<-done
		return ctx.Err()
	}
}

// Addr returns the network address of the listener that the last Serve call
// got, or nil if Serve hasn't been called yet. A server with more than one
// listener reads the address of each one from the listener itself.
func (srv *Server) Addr() net.Addr {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.listener == nil {
		return nil
	}
	return srv.listener.Addr()
}
