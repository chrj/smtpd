package smtptest

import (
	"context"
	"fmt"
	"net"

	"github.com/chrj/smtpd/v2"
)

// Session is one connection to a test server that ended.
type Session struct {
	// Peer is the state of the client at the end of the session. It carries
	// the HELO name, the user name after AUTH, and the TLS state.
	Peer smtpd.Peer

	// Err is nil when the session ended between two commands: the client
	// sent QUIT, it closed the connection, or Close ended the session with a
	// 421 reply between two messages. The server reads a close between two
	// commands as a clean end, so Err does not tell whether the client sent
	// QUIT.
	//
	// Otherwise Err holds the cause, such as a read that timed out, a TLS
	// handshake that failed, or a connection that broke during a message.
	// Close closes the connections that are still open after it waited for
	// them, so the session of a client that left a transaction open has an
	// Err that wraps net.ErrClosed.
	Err error

	// Transcript holds each command that the client sent and each line of
	// each reply of the server, in the order of the session, as
	// smtpd.Middleware.Trace gives them. It holds no octets of a message, and
	// the server replaces the credentials of AUTH.
	//
	// The transcript of a session lives in the context of the session. A
	// hook or a handler of the test that returns a context that does not come
	// from the one that it got takes it away, as it takes away the logger of
	// the session, and the transcript of that session is then empty.
	Transcript []smtpd.TraceLine
}

// Commands returns the commands that the client sent, in order. Use it to
// check whether a client sent QUIT, or RSET after an error:
//
//	if !slices.Contains(session.Commands(), "QUIT") {
//		t.Error("the client did not send QUIT")
//	}
func (s Session) Commands() []string {
	var commands []string
	for _, line := range s.Transcript {
		if line.FromClient {
			commands = append(commands, line.Text)
		}
	}
	return commands
}

// Replies returns the lines that the server wrote, in order, from the
// greeting to the last reply. Each line of a multi-line reply, such as the
// reply to EHLO, is an item of its own. Use it to check the reply that a
// client got, such as the last one before the server ended the session:
//
//	replies := session.Replies()
//	if got := replies[len(replies)-1]; got != "421 4.3.2 Closing" {
//		t.Errorf("last reply: got %q", got)
//	}
func (s Session) Replies() []string {
	var replies []string
	for _, line := range s.Transcript {
		if !line.FromClient {
			replies = append(replies, line.Text)
		}
	}
	return replies
}

// Sessions returns a copy of the sessions that ended, in the order that they
// ended. A session that is still open is not in the list.
//
// Use it to check what a client did with its connections: how many it opened,
// whether it used STARTTLS, and whether it closed them. A client that sends
// several messages on one connection gives one session. A client that leaves
// a connection open gives a session only at Close, and its Err wraps
// net.ErrClosed. To count the connections of a client, call Close first:
// after Close, every session ended.
func (s *Server) Sessions() []Session {
	return s.sessions.all()
}

// WaitSessions waits until at least n sessions ended, and returns a copy of
// them, as Sessions does. A session ends after the client is gone, so a test
// that checks a client right after it closed its connection waits for this.
// Other sessions can still be open when it returns, so it does not give the
// final count of the connections of a client. Sessions after Close does.
//
// WaitSessions returns an error when ctx ends first. The error says how many
// sessions ended, and it wraps the error of ctx.
func (s *Server) WaitSessions(ctx context.Context, n int) ([]Session, error) {
	sessions, got, err := s.sessions.wait(ctx, n)
	if err != nil {
		return nil, fmt.Errorf("smtptest: wait for sessions: %d of %d ended before the context ended: %w", got, n, err)
	}
	return sessions, nil
}

// transcriptKey is the context key of the transcript of a session.
type transcriptKey struct{}

// transcript collects the lines of one session. Only the goroutine of the
// session adds to it, and the Disconnect hook reads it on that goroutine at
// the end, so it needs no lock.
type transcript struct {
	lines []smtpd.TraceLine
}

// withTranscript wraps the ConnContext of the test, so that each connection
// gets a transcript of its own in its context. The hooks of a session all
// get a context that comes from this one, also when a CheckConnection hook of
// the test refuses the client.
//
// A ConnContext that returns nil stops the server, because that fault would
// repeat on every connection. The wrapper passes nil on, so that the server
// still stops.
func withTranscript(connContext func(context.Context, net.Conn) context.Context) func(context.Context, net.Conn) context.Context {
	return func(ctx context.Context, conn net.Conn) context.Context {
		if connContext != nil {
			ctx = connContext(ctx, conn)
			if ctx == nil {
				return nil
			}
		}
		return context.WithValue(ctx, transcriptKey{}, &transcript{})
	}
}

// traceSession is the Trace hook that the Start methods add to Config.
func traceSession(ctx context.Context, _ smtpd.Peer, line smtpd.TraceLine) {
	if t, ok := ctx.Value(transcriptKey{}).(*transcript); ok {
		t.lines = append(t.lines, line)
	}
}

// recordSession is the Disconnect hook that the Start methods add to Config.
func (s *Server) recordSession(ctx context.Context, peer smtpd.Peer, err error) {
	session := Session{Peer: peer, Err: err}
	if t, ok := ctx.Value(transcriptKey{}).(*transcript); ok {
		session.Transcript = t.lines
	}
	s.sessions.add(session)
}
