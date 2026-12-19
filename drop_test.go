package smtpd_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

// dropHandler is a Handler that reads the message and then drops the
// connection, as a server that breaks before its reply does.
func dropHandler(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
	if _, err := io.Copy(io.Discard, env.Data); err != nil {
		return ctx, err
	}
	return ctx, smtpd.ErrDropConnection
}

// sessionErr waits for the end of the first session of ts and returns the
// error that the Disconnect hooks got.
func sessionErr(t *testing.T, ts *smtptest.Server) error {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sessions, err := ts.WaitSessions(ctx, 1)
	if err != nil {
		t.Fatalf("wait for the end of the session: %v", err)
	}
	return sessions[0].Err
}

// TestDropConnection covers a hook or a handler that returns
// ErrDropConnection. The server writes no reply to the command and closes
// the connection, and the Disconnect hooks get the error.
func TestDropConnection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		server  *smtpd.Server
		mw      smtpd.Middleware
		lmtp    bool
		session func(t *testing.T, c *rawClient)
	}{
		{
			name:   "RCPT TO",
			server: &smtpd.Server{},
			mw: smtpd.Middleware{
				CheckRecipient: func(ctx context.Context, _ smtpd.Peer, _ string) (context.Context, error) {
					return ctx, smtpd.ErrDropConnection
				},
			},
			session: func(t *testing.T, c *rawClient) {
				c.send("EHLO localhost")
				c.send("MAIL FROM:<sender@example.org>")
				c.write([]byte("RCPT TO:<recipient@example.net>\r\n"))
			},
		},
		{
			name:   "VRFY",
			server: &smtpd.Server{},
			mw: smtpd.Middleware{
				Verify: func(ctx context.Context, _ smtpd.Peer, _ string) (context.Context, smtpd.Verification, error) {
					return ctx, smtpd.Verification{}, fmt.Errorf("an unknown client: %w", smtpd.ErrDropConnection)
				},
			},
			session: func(t *testing.T, c *rawClient) {
				c.send("EHLO localhost")
				c.write([]byte("VRFY joe\r\n"))
			},
		},
		{
			// The handler asked for a drop, and the size of the message does
			// not change that into 552.
			name: "a DATA message that is too large",
			server: &smtpd.Server{
				MaxMessageSize: 10,
				Handler: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
					_, _ = io.Copy(io.Discard, env.Data)
					return ctx, smtpd.ErrDropConnection
				},
			},
			session: func(t *testing.T, c *rawClient) {
				c.send("EHLO localhost")
				c.send("MAIL FROM:<sender@example.org>")
				c.send("RCPT TO:<recipient@example.net>")
				c.send("DATA")
				c.write([]byte(strings.Repeat("a", 50) + "\r\n.\r\n"))
			},
		},
		{
			// The message arrived, and the reply to it did not.
			name:   "the end of a DATA message",
			server: &smtpd.Server{Handler: dropHandler},
			session: func(t *testing.T, c *rawClient) {
				c.send("EHLO localhost")
				c.send("MAIL FROM:<sender@example.org>")
				c.send("RCPT TO:<recipient@example.net>")
				c.send("DATA")
				c.write([]byte("body\r\n.\r\n"))
			},
		},
		{
			name:   "BDAT LAST",
			server: &smtpd.Server{Handler: dropHandler},
			session: func(t *testing.T, c *rawClient) {
				c.send("EHLO localhost")
				c.send("MAIL FROM:<sender@example.org>")
				c.send("RCPT TO:<recipient@example.net>")
				c.write([]byte("BDAT 6 LAST\r\nbody\r\n"))
			},
		},
		{
			// The drop is for the second recipient. The first one gets no
			// 250 before it, so the client sees no success at all.
			name:   "a later LMTP recipient",
			server: &smtpd.Server{Handler: rejectRecipientAt(t, 1, smtpd.ErrDropConnection)},
			lmtp:   true,
			session: func(t *testing.T, c *rawClient) {
				openLMTP(t, c, "one@example.net", "two@example.net")
				c.send("DATA")
				c.write([]byte("body\r\n.\r\n"))
			},
		},
		{
			// No recipient gets a reply.
			name:   "the end of an LMTP message",
			server: &smtpd.Server{Handler: dropHandler},
			lmtp:   true,
			session: func(t *testing.T, c *rawClient) {
				openLMTP(t, c, "one@example.net", "two@example.net")
				c.send("DATA")
				c.write([]byte("body\r\n.\r\n"))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var ts *smtptest.Server
			if tc.lmtp {
				ts = lmtpserver(t, tc.server, tc.mw)
			} else {
				tc.server.Logger = testLogger(t)
				ts = runserver(t, tc.server, tc.mw)
			}

			c := dialRaw(t, ts.Addr)
			tc.session(t, c)
			expectClosed(t, c)

			if err := sessionErr(t, ts); !errors.Is(err, smtpd.ErrDropConnection) {
				t.Errorf("Disconnect got %v, want an error that wraps %v", err, smtpd.ErrDropConnection)
			}
		})
	}
}

// TestDropConnectionAtTheGreeting covers a CheckConnection hook that drops
// the client. The client gets no greeting.
func TestDropConnectionAtTheGreeting(t *testing.T) {
	t.Parallel()

	ts := runserver(t, &smtpd.Server{Logger: testLogger(t)}, smtpd.Middleware{
		CheckConnection: func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
			return ctx, smtpd.ErrDropConnection
		},
	})

	conn, err := net.Dial("tcp", ts.Addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if !errors.Is(err, io.EOF) {
		t.Errorf("read the greeting: got %q and %v, want the end of the connection", line, err)
	}
	if err := sessionErr(t, ts); !errors.Is(err, smtpd.ErrDropConnection) {
		t.Errorf("Disconnect got %v, want an error that wraps %v", err, smtpd.ErrDropConnection)
	}
}

// TestDropConnectionKeepsTheOrderOfTheHooks covers a handler that drops the
// connection at the end of a message. The server ends the transaction before
// the session, so the Reset hooks run before the Disconnect hooks.
func TestDropConnectionKeepsTheOrderOfTheHooks(t *testing.T) {
	t.Parallel()

	var (
		mu    sync.Mutex
		hooks []string
	)
	note := func(name string) {
		mu.Lock()
		defer mu.Unlock()
		hooks = append(hooks, name)
	}

	ts := runserver(t, &smtpd.Server{Logger: testLogger(t), Handler: dropHandler}, smtpd.Middleware{
		Reset: func(ctx context.Context, _ smtpd.Peer) context.Context {
			note("Reset")
			return ctx
		},
		Disconnect: func(context.Context, smtpd.Peer, error) { note("Disconnect") },
	})

	c := dialRaw(t, ts.Addr)
	c.send("EHLO localhost")
	c.send("MAIL FROM:<sender@example.org>")
	c.send("RCPT TO:<recipient@example.net>")
	c.send("DATA")
	c.write([]byte("body\r\n.\r\n"))
	expectClosed(t, c)
	_ = sessionErr(t, ts)

	mu.Lock()
	defer mu.Unlock()
	if want := []string{"Reset", "Disconnect"}; !reflect.DeepEqual(hooks, want) {
		t.Errorf("hooks: got %q, want %q", hooks, want)
	}
}

// TestDropConnectionTracesNoReply covers a drop with a Trace hook. In LMTP,
// the handler drops the connection at the first recipient, and the second
// recipient would get 250. The server sends no reply after the drop, so the
// trace holds none: its last line is the 354 that came before the message.
func TestDropConnectionTracesNoReply(t *testing.T) {
	t.Parallel()

	rec := &traceRecorder{}
	ts := lmtpserver(t, &smtpd.Server{Handler: rejectRecipientAt(t, 0, smtpd.ErrDropConnection)}, rec.middleware())

	c := dialRaw(t, ts.Addr)
	openLMTP(t, c, "one@example.net", "two@example.net")
	if reply := c.send("DATA"); !strings.HasPrefix(reply, "354") {
		t.Fatalf("DATA reply = %q, want 354", reply)
	}
	c.write([]byte("body\r\n.\r\n"))
	expectClosed(t, c)
	_ = sessionErr(t, ts)

	lines := rec.all()
	last := lines[len(lines)-1]
	if last.FromClient || !strings.HasPrefix(last.Text, "354 ") {
		t.Errorf("last trace line: got %+v, want the 354 reply to DATA", last)
	}
}

// TestDropConnectionLogsAJoinedFault covers a hook that drops the connection
// and reports a fault of its own with errors.Join. The drop is no fault and
// stays out of the log, and the other error goes there.
func TestDropConnectionLogsAJoinedFault(t *testing.T) {
	t.Parallel()

	fault := errors.New("the policy database is down")

	tests := []struct {
		name    string
		server  *smtpd.Server
		mw      smtpd.Middleware
		session func(c *rawClient)
	}{
		{
			name:   "RCPT TO",
			server: &smtpd.Server{},
			mw: smtpd.Middleware{
				CheckRecipient: func(ctx context.Context, _ smtpd.Peer, _ string) (context.Context, error) {
					return ctx, errors.Join(smtpd.ErrDropConnection, fault)
				},
			},
			session: func(c *rawClient) {
				c.send("EHLO localhost")
				c.send("MAIL FROM:<sender@example.org>")
				c.write([]byte("RCPT TO:<recipient@example.net>\r\n"))
			},
		},
		{
			name:   "AUTH",
			server: &smtpd.Server{AllowInsecureAuth: true},
			mw: smtpd.Middleware{
				Authenticate: func(ctx context.Context, _ smtpd.Peer, _, _ string) (context.Context, error) {
					return ctx, errors.Join(smtpd.ErrDropConnection, fault)
				},
			},
			session: func(c *rawClient) {
				c.send("EHLO localhost")
				c.write([]byte("AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00joe\x00secret")) + "\r\n"))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var out syncBuffer
			tc.server.Logger = slog.New(slog.NewTextHandler(&out, nil))
			ts := runserver(t, tc.server, tc.mw)

			c := dialRaw(t, ts.Addr)
			tc.session(c)
			expectClosed(t, c)
			_ = sessionErr(t, ts)

			if !strings.Contains(out.String(), fault.Error()) {
				t.Errorf("the log does not hold %q:\n%s", fault, out.String())
			}
		})
	}
}

// TestDropConnectionBDATHandlerAtAnAbort covers a BDAT handler that answers
// the abort of its transfer with a drop. A chunk over MaxMessageSize aborts
// the transfer, and the handler, which waits on its context, returns
// ErrDropConnection. The client gets no 552.
func TestDropConnectionBDATHandlerAtAnAbort(t *testing.T) {
	t.Parallel()

	ts := runserver(t, &smtpd.Server{
		MaxMessageSize: 20,
		Logger:         testLogger(t),
		Handler: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			// The first chunk goes through a pipe with no buffer, so the
			// handler takes it before it waits.
			if _, err := io.ReadFull(env.Data, make([]byte, 5)); err != nil {
				return ctx, err
			}
			<-ctx.Done()
			return ctx, smtpd.ErrDropConnection
		},
	})

	c := dialRaw(t, ts.Addr)
	c.send("EHLO localhost")
	c.send("MAIL FROM:<sender@example.org>")
	c.send("RCPT TO:<recipient@example.net>")
	if reply := bdat(t, c, "hello", false); !strings.HasPrefix(reply, "250") {
		t.Fatalf("first BDAT reply = %q, want 250", reply)
	}
	c.write([]byte("BDAT 50 LAST\r\n" + strings.Repeat("a", 50)))
	expectClosed(t, c)

	if err := sessionErr(t, ts); !errors.Is(err, smtpd.ErrDropConnection) {
		t.Errorf("Disconnect got %v, want an error that wraps %v", err, smtpd.ErrDropConnection)
	}
}

// TestDropConnectionBDATHandlerBetweenCommands covers a BDAT handler that
// returns a drop after the server answered a chunk, while the client sends
// another command. The server finds the drop before it runs that command,
// so RSET gets no 250. The Disconnect hooks get the context of the handler,
// as after a drop at the end of a message.
func TestDropConnectionBDATHandlerBetweenCommands(t *testing.T) {
	t.Parallel()

	type key struct{}

	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		seen := make(chan any, 1)
		ts := runPipeServer(t, &smtpd.Server{
			Logger: testLogger(t),
			Handler: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
				if _, err := io.ReadFull(env.Data, make([]byte, 5)); err != nil {
					return ctx, err
				}
				<-release
				return context.WithValue(ctx, key{}, "from the handler"), smtpd.ErrDropConnection
			},
		}, smtpd.Middleware{
			Disconnect: func(ctx context.Context, _ smtpd.Peer, _ error) {
				seen <- ctx.Value(key{})
			},
		})

		conn := dialPipe(t, ts)
		c := &rawClient{t: t, conn: conn, br: bufio.NewReader(conn)}
		c.banner = c.line()
		c.send("EHLO localhost")
		c.send("MAIL FROM:<sender@example.org>")
		c.send("RCPT TO:<recipient@example.net>")
		if reply := bdat(t, c, "hello", false); !strings.HasPrefix(reply, "250") {
			t.Fatalf("BDAT reply = %q, want 250", reply)
		}

		// The handler returns, and its result waits for the next command.
		close(release)
		synctest.Wait()

		c.write([]byte("RSET\r\n"))
		expectClosed(t, c)

		if err := sessionErr(t, ts); !errors.Is(err, smtpd.ErrDropConnection) {
			t.Errorf("Disconnect got %v, want an error that wraps %v", err, smtpd.ErrDropConnection)
		}
		if got := <-seen; got != "from the handler" {
			t.Errorf("Disconnect read %v from its context, want the value of the handler", got)
		}
	})
}

// TestDropConnectionLogsTheFaultsOfOtherLMTPRecipients covers an LMTP handler
// that drops the connection for one recipient and gives another one a fault.
// The drop comes before the replies, where the errors of the recipients
// reach the log, so the fault must reach it before the drop.
func TestDropConnectionLogsTheFaultsOfOtherLMTPRecipients(t *testing.T) {
	t.Parallel()

	fault := errors.New("the mailbox store is down")

	var out syncBuffer
	ts := runserver(t, &smtpd.Server{
		LMTP:   true,
		Logger: slog.New(slog.NewTextHandler(&out, nil)),
		Handler: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			if err := env.RejectRecipient(0, fault); err != nil {
				return ctx, err
			}
			if err := env.RejectRecipient(1, smtpd.ErrDropConnection); err != nil {
				return ctx, err
			}
			return ctx, nil
		},
	})

	c := dialRaw(t, ts.Addr)
	openLMTP(t, c, "one@example.net", "two@example.net")
	if reply := c.send("DATA"); !strings.HasPrefix(reply, "354") {
		t.Fatalf("DATA reply = %q, want 354", reply)
	}
	c.write([]byte("body\r\n.\r\n"))
	expectClosed(t, c)
	_ = sessionErr(t, ts)

	if !strings.Contains(out.String(), fault.Error()) {
		t.Errorf("the log does not hold %q:\n%s", fault, out.String())
	}
}
