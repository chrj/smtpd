package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"runtime/debug"
	"sync"
	"time"
)

// Type session represents a client session with the SMTP server
type session struct {
	server *Server

	peer     Peer
	envelope *Envelope

	conn net.Conn

	// rawConn is the connection as it came from the listener. STARTTLS puts a
	// TLS connection in the place of conn, and this field keeps the one that
	// holds the socket, which closes the session either way.
	//
	// Shutdown reads it from the goroutine of its caller, so it is set before
	// the session is tracked and never written again. Reading conn there
	// would race with the STARTTLS upgrade.
	rawConn net.Conn

	reader *bufio.Reader
	writer *bufio.Writer

	// chunk carries the message of a BDAT transfer while it arrives. It is
	// nil outside such a transfer.
	chunk *chunkTransfer

	tls    bool
	closed bool

	// closeAfterCommand is set when a hook or a handler answered 421. RFC
	// 5321 gives 421 the meaning "closing transmission channel", so the
	// session ends after the command. A command can write more than one
	// reply, as LMTP does for each recipient, so the close waits until the
	// command is done.
	closeAfterCommand bool

	// silent is set when a hook or a handler asked for ErrDropConnection. The
	// session writes no more replies, and it closes after the command.
	silent bool

	// authFailures counts the AUTH commands of this session that the
	// Authenticate hooks refused. Server.MaxAuthAttempts bounds it, and a
	// successful AUTH sets it back to zero.
	authFailures int

	// commands counts the commands that the session read. Server.MaxCommands
	// bounds it.
	commands int

	// authenticated says that an AUTH command of this session succeeded. RFC
	// 4954 section 4 gives 503 to every AUTH command after that one.
	//
	// It stands apart from Peer.Username, which an XCLIENT command writes as
	// well: the rule is about the AUTH commands of the session, and a proxy
	// that names the user of the connection ran none.
	authenticated bool

	// redactNext counts the lines after an AUTH command that the server
	// refused before its 334. A client can send its credentials on those
	// lines anyway, and base64 can read as a command of the server, so they
	// reach the log as redacted whatever they read as. See logLine.
	redactNext int

	// proxied says that a PROXY header stood for a client behind the proxy.
	// Everything after such a header comes from that client, and the address
	// of the connection stays that of the proxy, so it says nothing about who
	// sent what follows. An XCLIENT command from there is a client asking for
	// an identity of its own.
	//
	// A header of the LOCAL command leaves this false. The proxy opened that
	// connection for itself, so the proxy is the one that speaks SMTP on it.
	proxied bool

	// readErr holds the error that ended the reading of the connection. A
	// read that failed once fails from then on, in the way that a
	// bufio.Scanner stops for good. Without that, an AUTH command whose
	// continuation line is too long would leave the rest of that line in the
	// reader, and the session would read the credentials of the client as
	// commands.
	readErr error

	// closeErr records the first non-nil I/O error that ended the session
	// - TLS handshake failure, a terminal read error, or an error while the
	// message arrived. Middleware-level rejection errors are not recorded here;
	// they already produced an SMTP reply. Surfaced to Disconnect hooks.
	closeErr error

	// waitMu guards stopping and interrupt, which Shutdown reaches from the
	// goroutine of its caller. The session alone uses every other field.
	waitMu sync.Mutex

	// stopping says that Shutdown runs, so the session takes no new message.
	stopping bool

	// interrupt ends the wait that the session is in. It is nil while the
	// session does work that Shutdown lets finish.
	interrupt func()
}

// stop tells the session that the server shuts down. It ends a wait for the
// client between two messages. Any other work goes on, and the session ends
// before its next such wait.
func (s *session) stop() {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	s.stopping = true
	if s.interrupt != nil {
		s.interrupt()
	}
}

// startWait marks the start of a wait that Shutdown ends through interrupt.
// It reports whether the session can wait, which it cannot when the server
// shuts down already. The caller calls endWait after the wait.
func (s *session) startWait(interrupt func()) bool {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	if s.stopping {
		return false
	}
	s.interrupt = interrupt
	return true
}

// endWait marks the end of the wait that startWait began, and reports whether
// the server shuts down.
func (s *session) endWait() bool {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	s.interrupt = nil
	return s.stopping
}

// interruptRead ends a read of the connection that waits, with a timeout. It
// sets the deadline on rawConn, because STARTTLS writes to conn. The next
// reply sets a new deadline, so a command that arrived first still runs.
func (s *session) interruptRead() {
	_ = s.rawConn.SetReadDeadline(time.Unix(1, 0))
}

// isTimeout reports whether err comes from a deadline of the connection.
func isTimeout(err error) bool {
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}

func (s *session) setErr(err error) {
	if err != nil && s.closeErr == nil {
		s.closeErr = err
	}
}

func (srv *Server) newSession(ctx context.Context, c net.Conn) (context.Context, *session) {

	s := &session{
		server:  srv,
		conn:    c,
		rawConn: c,
		reader:  bufio.NewReader(c),
		writer:  bufio.NewWriter(c),
		peer: Peer{
			Addr:       c.RemoteAddr(),
			ServerName: srv.Hostname,
		},
	}

	ctx = contextWithLogger(ctx, srv.newLogger().With(slog.String("peer", c.RemoteAddr().String())))

	// A TLS listener, such as the one from tls.Listen, gives a TLS connection.
	// The handshake of that connection waits for the client, so it runs in
	// serve, on the goroutine of the session. The accept loop calls this
	// function, so nothing here reads from the connection or writes to it.
	_, s.tls = c.(*tls.Conn)

	return ctx, s

}

// handshake runs the TLS handshake of a connection that came from a TLS
// listener, and puts the state of that connection on the peer. A connection
// of another kind needs no handshake.
//
// Server.ReadTimeout bounds the whole handshake, and not each read of it. A
// client that sends one octet at a time therefore gets no more time than a
// client that sends nothing.
//
// Shutdown ends the handshake as well, because no message can be on its way
// before it. The handshake then closes the connection and returns.
func (s *session) handshake(ctx context.Context) error {
	tlsConn, ok := s.conn.(*tls.Conn)
	if !ok {
		return nil
	}

	_ = s.conn.SetDeadline(time.Now().Add(s.server.ReadTimeout))

	if err := s.runHandshake(ctx, tlsConn); err != nil {
		return err
	}

	// The deadline was for the handshake. Each reply sets the deadlines of
	// the session from here on.
	_ = s.conn.SetDeadline(time.Time{})

	state := tlsConn.ConnectionState()
	s.peer.TLS = &state

	return nil
}

// runHandshake runs the TLS handshake of conn, and ends it when the server
// shuts down.
func (s *session) runHandshake(ctx context.Context, conn *tls.Conn) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if !s.startWait(cancel) {
		cancel()
	}
	defer s.endWait()

	return conn.HandshakeContext(ctx)
}

// maxLineLength bounds one line from the client. RFC 5321 section 4.5.3.1
// gives 512 octets for a command line and 1000 for a line of a message, and
// the bound here is far above both, so that a long AUTH line or a long
// address still gets through.
//
// The session reads the command lines and the chunks of BDAT from one
// reader. Without a bound, a client that never writes a line break makes the
// server hold the memory of a line without end.
const maxLineLength = 64 * 1024

// readLine reads one line from the client, as scanLine does.
//
// Outside a mail transaction, Shutdown ends the wait for the line, and
// readLine then gives ErrServerClosed. A client that began a transaction can
// send the rest of it, so the wait inside one goes on.
func (s *session) readLine() (string, error) {
	if s.envelope != nil || s.readErr != nil {
		return s.scanLine()
	}

	// A command that already stands in the reader does not run either: it can
	// begin a new message.
	if !s.startWait(s.interruptRead) {
		s.readErr = ErrServerClosed
		return "", s.readErr
	}

	line, err := s.scanLine()
	if s.endWait() && isTimeout(err) {
		s.readErr = ErrServerClosed
		return "", s.readErr
	}
	return line, err
}

// scanLine reads one line from the client. It gives the line without the
// line break at the end, in the way that bufio.ScanLines does: a "\n" ends
// the line, and a "\r" before it belongs to the break.
//
// A line longer than maxLineLength ends with bufio.ErrTooLong. The line break
// counts toward that length, because the bound is on what the server holds in
// memory for one line.
//
// A read that failed once fails from then on. The rest of a line that was too
// long is still in the reader, and the session must not read it as commands.
//
// The session reads its lines here and not through a bufio.Scanner, because
// a scanner reads ahead. The octets of a BDAT chunk follow the command line
// on the same stream, and a scanner takes them into a buffer of its own,
// where nothing can read them again.
func (s *session) scanLine() (string, error) {
	if s.readErr != nil {
		return "", s.readErr
	}

	var line []byte

	for {
		part, err := s.reader.ReadSlice('\n')

		if len(line)+len(part) > maxLineLength {
			s.readErr = bufio.ErrTooLong
			return "", s.readErr
		}

		// ReadSlice gives a window into the buffer of the reader, and the
		// next read writes over it.
		line = append(line, part...)

		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}

		if err != nil {
			// A last line without a line break is still a command, which is
			// how the scanner of the standard library reads it.
			if errors.Is(err, io.EOF) && len(line) > 0 {
				return string(trimLineBreak(line)), nil
			}
			s.readErr = err
			return "", err
		}

		return string(trimLineBreak(line)), nil
	}
}

// trimLineBreak takes the line break off the end of a line.
func trimLineBreak(line []byte) []byte {
	line = bytes.TrimSuffix(line, []byte("\n"))
	return bytes.TrimSuffix(line, []byte("\r"))
}

func (s *session) serve(ctx context.Context) {

	// Closure so the deferred close sees the latest ctx after handlers
	// have threaded values through it.
	defer func() { s.close(ctx) }()

	// Registered after the close defer, so it runs before it: the panic
	// becomes a 421 reply while the connection is still open, and the close
	// that follows reports it to the Disconnect hooks.
	defer func() {
		if v := recover(); v != nil {
			ctx = s.recovered(ctx, v)
		}
	}()

	// The handshake comes before everything else. The CheckConnection hooks
	// read Peer.TLS, and a PROXY header on a TLS listener arrives inside the
	// TLS connection.
	if err := s.handshake(ctx); err != nil {
		// The deferred close reports the cause to the Disconnect hooks.
		s.setErr(err)
		return
	}

	logger := LoggerFromContext(ctx)

	if s.server.EnableProxyProtocol {
		// The header comes before the CheckConnection hooks, because it gives
		// the address that they read. A session without one ends here, so no
		// hook runs with the address of the proxy.
		var err error
		ctx, err = s.readProxyHeader(ctx)
		if errors.Is(err, ErrServerClosed) {
			// The address of the client is not known, so nobody gets a reply.
			return
		}
		if err != nil {
			if proxyErr, ok := errors.AsType[ProxyError](err); ok {
				logger.ErrorContext(ctx, "refused a PROXY header",
					slog.String("reason", proxyErr.Reason),
				)
			}

			// The deferred close reports the cause to the Disconnect hooks.
			s.setErr(err)
			return
		}
	}

	ctx = s.welcome(ctx)

	for {
		line, err := s.readLine()
		if err != nil {
			// A session that already finished through QUIT, or through a
			// close from a handler, reads from a closed connection here.
			// That error is not the one that ended the session.
			if s.closed || errors.Is(err, io.EOF) {
				return
			}

			if errors.Is(err, ErrServerClosed) {
				ctx = s.replyEnhanced(ctx, 421, EnhancedCode{4, 3, 2}, "Shutting down, closing the connection")
				return
			}

			s.setErr(err)
			if errors.Is(err, bufio.ErrTooLong) {
				ctx = s.replyEnhanced(ctx, 500, EnhancedCode{5, 5, 2}, "Line too long")
			}
			return
		}

		// logLine counts down the lines of an AUTH exchange that it replaces,
		// so it runs once for the log and the Trace hooks together.
		//
		// The line is no part of a phase yet, so the logger carries none.
		logger = sessionValuesFrom(ctx).sessionLogger()
		text := s.logLine(line)
		logger.DebugContext(ctx, "received", slog.String("line", text))
		s.server.trace(ctx, s.peer, TraceLine{FromClient: true, Text: text})

		// The command over the limit does not run. It gets the reply that
		// ends the session in its place.
		if s.server.tooManyCommands(s.commands) {
			logger.WarnContext(ctx, "closing the session after too many commands",
				slog.Int("commands", s.server.MaxCommands),
				slog.String("remedy", "raise Server.MaxCommands if the client is one that sends mail in bulk"),
			)
			ctx = s.replyEnhanced(ctx, 421, EnhancedCode{4, 7, 0}, "Too many commands, closing the connection")
			s.close(ctx)
			return
		}
		if s.server.MaxCommands > 0 {
			s.commands++
		}

		ctx = s.handle(ctx, line)

		if s.closeAfterCommand {
			ctx = s.close(ctx)
		}
		if s.closed {
			return
		}
	}

}

// reject ends a session that got no slot of Server.MaxConnections.
//
// A connection from a TLS listener closes without a reply. A reply there
// needs the handshake first, and the handshake waits for the client. The
// limit does not count a session that it refused, so nothing bounds how many
// of them wait. Each client that sends nothing keeps a goroutine and a file
// descriptor for that time, and each handshake costs the server a signature.
func (s *session) reject(ctx context.Context) context.Context {
	s.setErr(ErrTooManyConnections)
	if !s.tls {
		ctx = s.replyEnhanced(ctx, 421, EnhancedCode{4, 3, 2}, "Too busy. Try again later.")
	}
	return s.close(ctx)
}

func (s *session) reset(ctx context.Context) context.Context {
	result := s.stopChunk(ctx, errChunkAborted)

	ctx, done := s.reportChunkPanic(ctx, result)
	s.envelope = nil

	// A handler that returned a drop while the transfer ended here gets it.
	// The session closes after the command, so the Reset hooks below still
	// run first.
	if result != nil {
		s.drop(result.err)
	}

	if done {
		// The panic closed the session, and the Disconnect hooks ran with
		// it. A Reset hook after them would come out of order.
		return contextWithoutSender(ctx)
	}

	// A handler that returned on its own gives back a context, and what
	// follows runs in that one. The server stopped any other handler of a
	// transfer that ended here, and cancelled its context, so the session
	// keeps its own.
	if result != nil && !result.stopped && result.ctx != nil {
		ctx = result.ctx
	}

	ctx = s.server.reset(ctx, s.peer)
	return contextWithoutSender(ctx)
}

func (s *session) welcome(ctx context.Context) context.Context {
	var err error
	ctx, err = s.server.checkConnection(ctx, s.peer)
	if err != nil {
		ctx = s.replyError(ctx, err)
		return s.close(ctx)
	}

	// The greeting carries no status code. RFC 2034 takes it out of the
	// extension, and the client has not sent EHLO at this point.
	return s.replyEnhanced(ctx, 220, EnhancedCode{}, s.server.WelcomeMessage)

}

func (s *session) flush(ctx context.Context) context.Context {
	_ = s.conn.SetWriteDeadline(time.Now().Add(s.server.WriteTimeout))
	_ = s.writer.Flush()
	_ = s.conn.SetReadDeadline(time.Now().Add(s.server.ReadTimeout))
	return ctx
}

func (s *session) deliver(ctx context.Context) (context.Context, error) {
	return s.server.deliver(ctx, s.peer, s.envelope)
}

func (s *session) close(ctx context.Context) context.Context {
	if s.closed {
		return ctx
	}
	s.closed = true

	// The session is closed already, so reportChunkPanic writes no reply and
	// the close inside it returns at once. The panic still reaches the log
	// and the Disconnect hooks below.
	ctx, _ = s.reportChunkPanic(ctx, s.stopChunk(ctx, errChunkAborted))

	_ = s.writer.Flush()
	s.notifyDisconnect(ctx)
	_ = s.conn.Close()
	return ctx
}

// recovered turns a panic from a Handler or a phase hook into a PanicError on
// the session and a 421 reply. The connection closes afterwards, so the
// client does not continue on a session whose state is unknown.
func (s *session) recovered(ctx context.Context, v any) context.Context {
	return s.reportPanic(ctx, PanicError{Value: v, Stack: debug.Stack()})
}

// reportPanic writes a panic to the log and tells the client. The handler of
// a chunked message runs on a goroutine of its own and recovers its own
// panic, so it arrives here as a value and not through recover.
func (s *session) reportPanic(ctx context.Context, err PanicError) context.Context {
	s.setErr(err)

	LoggerFromContext(ctx).ErrorContext(ctx, "recovered a panic",
		slog.Any("panic", err.Value),
		slog.String("stack", string(err.Stack)),
	)

	if s.closed {
		return ctx
	}

	return s.replyEnhanced(ctx, 421, EnhancedCode{4, 3, 0}, "Service not available, closing transmission channel")
}

// notifyDisconnect runs the Disconnect hooks. A panic in a hook is contained
// here, because close runs from a deferred call in serve, after the recovery
// around the body of the session.
func (s *session) notifyDisconnect(ctx context.Context) {
	defer func() {
		if v := recover(); v != nil {
			LoggerFromContext(ctx).ErrorContext(ctx, "recovered a panic in a Disconnect hook",
				slog.Any("panic", v),
				slog.String("stack", string(debug.Stack())),
			)
		}
	}()

	s.server.disconnect(ctx, s.peer, s.closeErr)
}
