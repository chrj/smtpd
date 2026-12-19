package smtptest

import (
	"context"
	"fmt"

	"github.com/chrj/smtpd/v2"
)

// Session is one connection to a test server that ended.
type Session struct {
	// Peer is the state of the client at the end of the session. It carries
	// the HELO name, the user name after AUTH, and the TLS state.
	Peer smtpd.Peer

	// Err is nil when the session ended between two commands: the client
	// sent QUIT, or it closed the connection. The server reads a close
	// between two commands as a clean end, so Err does not tell whether the
	// client sent QUIT.
	//
	// Otherwise Err holds the cause, such as a read that timed out, a TLS
	// handshake that failed, or a connection that broke during a message.
	// Close closes the connections that are still open after it waited for
	// them, so the session of a client that left its connection open has an
	// Err that wraps net.ErrClosed.
	Err error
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

// recordSession is the Disconnect hook that the Start methods add to Config.
func (s *Server) recordSession(_ context.Context, peer smtpd.Peer, err error) {
	s.sessions.add(Session{Peer: peer, Err: err})
}
