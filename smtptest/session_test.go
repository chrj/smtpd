package smtptest_test

import (
	"context"
	"errors"
	"net"
	"net/smtp"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrj/smtpd/v2"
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
// open. The session is not in the list until Close ends it. Close ends a
// session between two messages with a 421, and it closes the connection of a
// session inside a transaction after its timeout.
func TestServerSessionsOpenUntilClose(t *testing.T) {
	tests := []struct {
		name      string
		mail      bool
		wantErr   error
		wantReply string
	}{
		{
			name:      "between two messages",
			wantReply: "421 4.3.2 Shutting down, closing the connection",
		},
		{
			name:      "inside a transaction",
			mail:      true,
			wantErr:   net.ErrClosed,
			wantReply: "250 2.1.0 Go ahead",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := smtptest.NewPipeServer(nil)

				c := srv.Dial()
				defer func() { _ = c.Close() }()
				hello(t, c.Hello)
				if tc.mail {
					if err := c.Mail("sender@example.org"); err != nil {
						t.Fatalf("MAIL FROM: %v", err)
					}
				}

				synctest.Wait()
				if got := len(srv.Sessions()); got != 0 {
					t.Fatalf("sessions while the connection is open: got %d, want 0", got)
				}

				srv.Close()

				sessions := srv.Sessions()
				if len(sessions) != 1 {
					t.Fatalf("sessions after Close: got %d, want 1", len(sessions))
				}
				if !errors.Is(sessions[0].Err, tc.wantErr) {
					t.Errorf("Err after Close: got %v, want %v", sessions[0].Err, tc.wantErr)
				}
				replies := sessions[0].Replies()
				if got := replies[len(replies)-1]; got != tc.wantReply {
					t.Errorf("last reply: got %q, want %q", got, tc.wantReply)
				}
			})
		})
	}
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

// TestSessionCommands checks what a client sent, with QUIT and without it.
// Err cannot tell the two apart, and the transcript can.
func TestSessionCommands(t *testing.T) {
	tests := []struct {
		name string
		end  func(c *smtp.Client) error
		want []string
	}{
		{
			name: "QUIT",
			end:  func(c *smtp.Client) error { return c.Quit() },
			want: []string{"EHLO client.example.org", "QUIT"},
		},
		{
			name: "a close without QUIT",
			end:  func(c *smtp.Client) error { return c.Close() },
			want: []string{"EHLO client.example.org"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := smtptest.NewPipeServer(nil)
				defer srv.Close()

				c := srv.Dial()
				hello(t, c.Hello)
				if err := tc.end(c); err != nil {
					t.Fatalf("end the session: %v", err)
				}

				sessions, err := srv.WaitSessions(t.Context(), 1)
				if err != nil {
					t.Fatalf("WaitSessions: %v", err)
				}
				if got := sessions[0].Commands(); !slices.Equal(got, tc.want) {
					t.Errorf("Commands: got %q, want %q", got, tc.want)
				}
			})
		})
	}
}

// TestSessionReplies checks that Replies gives each line that the server
// wrote, in order, with each line of a multi-line reply on its own. The last
// line is the reply that ended the session.
func TestSessionReplies(t *testing.T) {
	greeting := []string{
		"220 localhost ESMTP ready.",
		"250-localhost",
		"250-SIZE 10240000",
		"250-8BITMIME",
		"250-BINARYMIME",
		"250-CHUNKING",
		"250-PIPELINING",
		"250 ENHANCEDSTATUSCODES",
	}

	tests := []struct {
		name   string
		faults []smtptest.Fault
		end    func(c *smtp.Client) error
		want   []string
	}{
		{
			name: "QUIT",
			end:  func(c *smtp.Client) error { return c.Quit() },
			want: append(slices.Clone(greeting), "221 2.0.0 OK, bye"),
		},
		{
			name: "a 421 that ends the session",
			faults: []smtptest.Fault{{
				At:    smtptest.AtMail,
				Reply: smtpd.Error{Code: 421, Enhanced: smtpd.EnhancedCode{4, 3, 2}, Message: "Closing"},
			}},
			end: func(c *smtp.Client) error {
				if err := c.Mail("sender@example.org"); err == nil {
					return errors.New("MAIL FROM: got no error, want the 421")
				}
				return nil
			},
			want: append(slices.Clone(greeting), "421 4.3.2 Closing"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := smtptest.NewUnstartedPipeServer(nil)
				srv.Config.Use(smtptest.Inject(tc.faults...))
				srv.Start()
				defer srv.Close()

				c := srv.Dial()
				defer func() { _ = c.Close() }()
				hello(t, c.Hello)
				if err := tc.end(c); err != nil {
					t.Fatalf("end the session: %v", err)
				}

				sessions, err := srv.WaitSessions(t.Context(), 1)
				if err != nil {
					t.Fatalf("WaitSessions: %v", err)
				}
				if got := sessions[0].Replies(); !slices.Equal(got, tc.want) {
					t.Errorf("Replies: got %q, want %q", got, tc.want)
				}
			})
		})
	}
}

// TestSessionTranscriptAfterARefusal checks that the transcript shows a
// refusal, and what the client did after it.
func TestSessionTranscriptAfterARefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := smtptest.NewUnstartedPipeServer(nil)
		srv.Config.Use(smtptest.Inject(smtptest.Fault{At: smtptest.AtRcpt, Addr: "unknown@example.net", Reply: refusal}))
		srv.Start()
		defer srv.Close()

		c := srv.Dial()
		hello(t, c.Hello)
		if err := c.Mail("sender@example.org"); err != nil {
			t.Fatalf("MAIL FROM: %v", err)
		}
		if err := c.Rcpt("unknown@example.net"); err == nil {
			t.Fatal("RCPT TO: got no error, want the refusal")
		}
		if err := c.Reset(); err != nil {
			t.Fatalf("RSET: %v", err)
		}
		if err := c.Quit(); err != nil {
			t.Fatalf("QUIT: %v", err)
		}

		sessions, err := srv.WaitSessions(t.Context(), 1)
		if err != nil {
			t.Fatalf("WaitSessions: %v", err)
		}

		// The lines from the RCPT TO command on. The ones before it hold the
		// greeting and the reply to EHLO.
		transcript := sessions[0].Transcript
		i := slices.IndexFunc(transcript, func(l smtpd.TraceLine) bool { return l.Text == "RCPT TO:<unknown@example.net>" })
		if i < 0 {
			t.Fatalf("the transcript has no RCPT TO: %+v", transcript)
		}
		want := []smtpd.TraceLine{
			{FromClient: true, Text: "RCPT TO:<unknown@example.net>"},
			{FromClient: false, Text: "554 5.7.1 Injected refusal"},
			{FromClient: true, Text: "RSET"},
			{FromClient: false, Text: "250 2.0.0 Go ahead"},
			{FromClient: true, Text: "QUIT"},
			{FromClient: false, Text: "221 2.0.0 OK, bye"},
		}
		if got := transcript[i:]; !slices.Equal(got, want) {
			t.Errorf("transcript from RCPT TO on:\ngot  %+v\nwant %+v", got, want)
		}
	})
}

// TestSessionTranscriptOfARefusedGreeting covers a CheckConnection hook of the
// test that refuses the client. The hooks that record the session run after
// it, and the transcript still holds the refusal.
func TestSessionTranscriptOfARefusedGreeting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := smtptest.NewUnstartedPipeServer(nil)
		srv.Config.Use(smtpd.Middleware{
			CheckConnection: func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
				return ctx, smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "Go away"}
			},
		})
		srv.Start()
		defer srv.Close()

		conn, err := srv.DialContext(t.Context(), "", "")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer func() { _ = conn.Close() }()

		sessions, err := srv.WaitSessions(t.Context(), 1)
		if err != nil {
			t.Fatalf("WaitSessions: %v", err)
		}
		want := []smtpd.TraceLine{{FromClient: false, Text: "554 Go away"}}
		if got := sessions[0].Transcript; !slices.Equal(got, want) {
			t.Errorf("Transcript: got %+v, want %+v", got, want)
		}
	})
}

// TestServerKeepsTheConnContextOfTheTest checks that the ConnContext of the
// test still runs, and that its values reach the hooks.
func TestServerKeepsTheConnContextOfTheTest(t *testing.T) {
	type key struct{}

	synctest.Test(t, func(t *testing.T) {
		seen := make(chan any, 1)

		srv := smtptest.NewUnstartedPipeServer(nil)
		srv.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, key{}, "set by the test")
		}
		srv.Config.Use(smtpd.Middleware{
			CheckConnection: func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
				seen <- ctx.Value(key{})
				return ctx, nil
			},
		})
		srv.Start()
		defer srv.Close()

		if err := srv.Dial().Quit(); err != nil {
			t.Fatalf("QUIT: %v", err)
		}

		if got := <-seen; got != "set by the test" {
			t.Errorf("CheckConnection read %v, want the value of the ConnContext of the test", got)
		}
		sessions, err := srv.WaitSessions(t.Context(), 1)
		if err != nil {
			t.Fatalf("WaitSessions: %v", err)
		}
		if len(sessions[0].Transcript) == 0 {
			t.Error("the session has no transcript")
		}
	})
}

// TestServerNilConnContextStillStops covers a ConnContext of the test that
// returns nil. The server stops, as it does without the test server, and
// Close reports why.
func TestServerNilConnContextStillStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := smtptest.NewUnstartedPipeServer(nil)
		srv.Config.ConnContext = func(context.Context, net.Conn) context.Context { return nil }
		srv.Start()

		conn, err := srv.DialContext(t.Context(), "", "")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		_ = conn.Close()
		synctest.Wait()

		value := closePanic(srv)
		if text, ok := value.(string); !ok || !strings.Contains(text, "ConnContext") {
			t.Errorf("Close panicked with %v, want the error of Serve about ConnContext", value)
		}
	})
}

// closePanic returns the panic value of Close, or nil.
func closePanic(srv *smtptest.Server) (value any) {
	defer func() { value = recover() }()

	srv.Close()
	return nil
}
