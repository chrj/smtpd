package smtptest_test

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrj/smtpd/v2/smtptest"
)

// TestServerSessions covers what a session records about the client: its
// HELO name, its TLS state, and the cause of an end that was not clean.
func TestServerSessions(t *testing.T) {
	tests := []struct {
		name     string
		start    func() *smtptest.Server
		end      func(t *testing.T, srv *smtptest.Server)
		wantHelo string
		wantTLS  bool
		wantErr  error
	}{
		{
			name:  "QUIT",
			start: func() *smtptest.Server { return smtptest.NewPipeServer(nil) },
			end: func(t *testing.T, srv *smtptest.Server) {
				c := srv.Dial()
				hello(t, c.Hello)
				if err := c.Quit(); err != nil {
					t.Fatalf("QUIT: %v", err)
				}
			},
			wantHelo: "client.example.org",
		},
		{
			// The server ends a session at a close between two commands
			// without an error, as at QUIT.
			name:  "a close without QUIT",
			start: func() *smtptest.Server { return smtptest.NewPipeServer(nil) },
			end: func(t *testing.T, srv *smtptest.Server) {
				c := srv.Dial()
				hello(t, c.Hello)
				if err := c.Close(); err != nil {
					t.Fatalf("close: %v", err)
				}
			},
			wantHelo: "client.example.org",
		},
		{
			// Dial sends EHLO with the name "localhost" before STARTTLS.
			name:  "STARTTLS",
			start: func() *smtptest.Server { return smtptest.NewPipeSTARTTLSServer(nil) },
			end: func(t *testing.T, srv *smtptest.Server) {
				if err := srv.Dial().Quit(); err != nil {
					t.Fatalf("QUIT: %v", err)
				}
			},
			wantHelo: "localhost",
			wantTLS:  true,
		},
		{
			name: "a client that stops sending",
			start: func() *smtptest.Server {
				srv := smtptest.NewUnstartedPipeServer(nil)
				srv.Config.ReadTimeout = time.Minute
				srv.Start()
				return srv
			},
			end: func(t *testing.T, srv *smtptest.Server) {
				c := srv.Dial()
				hello(t, c.Hello)
				time.Sleep(2 * time.Minute)
				_ = c.Close()
			},
			wantHelo: "client.example.org",
			wantErr:  os.ErrDeadlineExceeded,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := tc.start()
				defer srv.Close()

				tc.end(t, srv)

				sessions, err := srv.WaitSessions(t.Context(), 1)
				if err != nil {
					t.Fatalf("WaitSessions: %v", err)
				}
				if len(sessions) != 1 {
					t.Fatalf("sessions: got %d, want 1", len(sessions))
				}

				s := sessions[0]
				if got := s.Peer.HeloName; got != tc.wantHelo {
					t.Errorf("HeloName: got %q, want %q", got, tc.wantHelo)
				}
				if got := s.Peer.TLS != nil; got != tc.wantTLS {
					t.Errorf("TLS set: got %v, want %v", got, tc.wantTLS)
				}
				if tc.wantErr == nil && s.Err != nil {
					t.Errorf("Err: got %v, want nil", s.Err)
				}
				if tc.wantErr != nil && !errors.Is(s.Err, tc.wantErr) {
					t.Errorf("Err: got %v, want an error that wraps %v", s.Err, tc.wantErr)
				}
			})
		})
	}
}

// hello sends EHLO with the name client.example.org.
func hello(t *testing.T, send func(string) error) {
	t.Helper()

	if err := send("client.example.org"); err != nil {
		t.Fatalf("EHLO: %v", err)
	}
}

// TestServerSessionsCountConnections sends three messages, on one connection
// and on a connection each. A client that reuses its connection gives one
// session.
func TestServerSessionsCountConnections(t *testing.T) {
	tests := []struct {
		name        string
		connections int
		perSession  int
	}{
		{name: "three messages on one connection", connections: 1, perSession: 3},
		{name: "one connection for each message", connections: 3, perSession: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rec := &smtptest.Recorder{}
				srv := smtptest.NewPipeServer(rec.Handler)
				defer srv.Close()

				for range tc.connections {
					c := srv.Dial()
					for range tc.perSession {
						if err := c.Mail("sender@example.org"); err != nil {
							t.Fatalf("MAIL FROM: %v", err)
						}
						if err := c.Rcpt("recipient@example.net"); err != nil {
							t.Fatalf("RCPT TO: %v", err)
						}
						w, err := c.Data()
						if err != nil {
							t.Fatalf("DATA: %v", err)
						}
						if _, err := w.Write([]byte("Subject: test\r\n\r\nbody\r\n")); err != nil {
							t.Fatalf("write the body: %v", err)
						}
						if err := w.Close(); err != nil {
							t.Fatalf("close the body: %v", err)
						}
					}
					if err := c.Quit(); err != nil {
						t.Fatalf("QUIT: %v", err)
					}
				}

				sessions, err := srv.WaitSessions(t.Context(), tc.connections)
				if err != nil {
					t.Fatalf("WaitSessions: %v", err)
				}
				if len(sessions) != tc.connections {
					t.Errorf("sessions: got %d, want %d", len(sessions), tc.connections)
				}
				if got := len(rec.Messages()); got != 3 {
					t.Errorf("messages: got %d, want 3", got)
				}
			})
		})
	}
}

// TestServerSessionsOpenUntilClose covers a client that leaves its connection
// open. The session is not in the list until Close ends it, and its error
// then shows that Close closed the connection.
func TestServerSessionsOpenUntilClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := smtptest.NewPipeServer(nil)

		c := srv.Dial()
		defer func() { _ = c.Close() }()
		hello(t, c.Hello)

		synctest.Wait()
		if got := len(srv.Sessions()); got != 0 {
			t.Fatalf("sessions while the connection is open: got %d, want 0", got)
		}

		srv.Close()

		sessions := srv.Sessions()
		if len(sessions) != 1 {
			t.Fatalf("sessions after Close: got %d, want 1", len(sessions))
		}
		if !errors.Is(sessions[0].Err, net.ErrClosed) {
			t.Errorf("Err after Close: got %v, want an error that wraps %v", sessions[0].Err, net.ErrClosed)
		}
	})
}

// TestServerWaitSessionsContextEnds covers a wait for a session that does
// not end. The error says how many sessions ended.
func TestServerWaitSessionsContextEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := smtptest.NewPipeServer(nil)
		defer srv.Close()

		c := srv.Dial()
		defer func() { _ = c.Close() }()

		// The server ends an idle session at ReadTimeout, one minute by
		// default, so the wait ends before that.
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		_, err := srv.WaitSessions(ctx, 1)

		want := "smtptest: wait for sessions: 0 of 1 ended before the context ended: context deadline exceeded"
		if err == nil || err.Error() != want {
			t.Errorf("WaitSessions: got %v, want %q", err, want)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("WaitSessions: got %v, want an error that wraps %v", err, context.DeadlineExceeded)
		}
	})
}
