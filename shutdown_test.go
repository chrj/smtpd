package smtpd_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

const shutdownReply = "421 4.3.2 Shutting down, closing the connection"

// startShutdown calls Shutdown on a goroutine and returns when Shutdown told
// every session about it. The channel gives the result of Shutdown.
func startShutdown(ctx context.Context, t *testing.T, ts *smtptest.Server) <-chan error {
	t.Helper()

	result := make(chan error, 1)
	go func() { result <- ts.Config.Shutdown(ctx) }()

	l, ok := ts.Listener.(*net.TCPListener)
	if !ok {
		t.Fatalf("the listener is a %T, want a *net.TCPListener", ts.Listener)
	}

	// SetDeadline fails once the listener closed. A dial would tell the same,
	// but it adds a session that the hooks of the test see.
	deadline := time.Now().Add(3 * time.Second)
	for l.SetDeadline(time.Time{}) == nil {
		if time.Now().After(deadline) {
			t.Fatal("the listener is still open 3s after the call to Shutdown")
		}
		time.Sleep(time.Millisecond)
	}

	// Shutdown holds the lock that Addr takes until every session knows.
	_ = ts.Config.Addr()
	return result
}

// waitShutdown gives the result of Shutdown, and fails the test when there is
// none after three seconds.
func waitShutdown(t *testing.T, result <-chan error) error {
	t.Helper()

	select {
	case err := <-result:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not return within 3s")
		return nil
	}
}

// TestShutdownEndsAnIdleSession verifies that a session between two messages
// ends at once with a 421, and that the Disconnect hooks read a clean end.
func TestShutdownEndsAnIdleSession(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		setup func(c *rawClient)
		want  string
	}{
		{
			// A client that sent no EHLO gets no enhanced status code.
			name:  "after the greeting",
			setup: func(*rawClient) {},
			want:  "421 Shutting down, closing the connection",
		},
		{
			name:  "after EHLO",
			setup: func(c *rawClient) { c.send("EHLO localhost") },
			want:  shutdownReply,
		},
		{
			name: "after STARTTLS",
			setup: func(c *rawClient) {
				c.send("EHLO localhost")
				c.startTLS()
				c.send("EHLO localhost")
			},
			want: shutdownReply,
		},
		{
			name: "after a message",
			setup: func(c *rawClient) {
				c.send("EHLO localhost")
				c.send("MAIL FROM:<sender@example.org>")
				c.send("RCPT TO:<recipient@example.net>")
				c.send("DATA")
				c.send("body\r\n.")
			},
			want: shutdownReply,
		},
		{
			name: "after RSET",
			setup: func(c *rawClient) {
				c.send("EHLO localhost")
				c.send("MAIL FROM:<sender@example.org>")
				c.send("RSET")
			},
			want: shutdownReply,
		},
		{
			name: "inside an AUTH exchange",
			setup: func(c *rawClient) {
				c.send("EHLO localhost")
				c.send("AUTH LOGIN")
			},
			want: shutdownReply,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var rec disconnectRecord
			ts := runsslserver(t, &smtpd.Server{
				Logger:            testLogger(t),
				AllowInsecureAuth: true,
			}, acceptAuth(), disconnectCounter(&rec))

			c := dialRaw(t, ts.Addr)
			tc.setup(c)

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			result := startShutdown(ctx, t, ts)

			if got := c.line(); got != tc.want {
				t.Errorf("reply at Shutdown = %q, want %q", got, tc.want)
			}
			expectClosed(t, c)
			if err := waitShutdown(t, result); err != nil {
				t.Errorf("Shutdown() = %v, want nil", err)
			}
			if _, err := rec.Snapshot(); err != nil {
				t.Errorf("Disconnect err = %v, want nil", err)
			}
		})
	}
}

// TestShutdownLetsAMessageFinish verifies that a client that began a message
// can complete it after the call to Shutdown. The session ends after the reply
// to the message, and the context of the handler stays live until then.
func TestShutdownLetsAMessageFinish(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// before runs ahead of Shutdown, and after runs behind it. after
		// returns the reply to the message.
		before func(c *rawClient)
		after  func(c *rawClient) string
		want   string
	}{
		{
			name:   "before RCPT TO",
			before: func(*rawClient) {},
			after: func(c *rawClient) string {
				c.send("RCPT TO:<recipient@example.net>")
				c.send("DATA")
				return c.send("body\r\n.")
			},
			want: "250 2.0.0 Thank you.",
		},
		{
			name: "inside DATA",
			before: func(c *rawClient) {
				c.send("RCPT TO:<recipient@example.net>")
				c.send("DATA")
			},
			after: func(c *rawClient) string { return c.send("body\r\n.") },
			want:  "250 2.0.0 Thank you.",
		},
		{
			name: "between two chunks",
			before: func(c *rawClient) {
				c.send("RCPT TO:<recipient@example.net>")
				c.send("BDAT 4\r\nbo")
			},
			after: func(c *rawClient) string { return c.send("BDAT 3 LAST\r\ny") },
			want:  "250 2.0.0 Message OK, 7 octets received",
		},
		{
			// The next message does not begin.
			name: "with the next MAIL FROM behind it",
			before: func(c *rawClient) {
				c.send("RCPT TO:<recipient@example.net>")
				c.send("DATA")
			},
			after: func(c *rawClient) string {
				return c.send("body\r\n.\r\nMAIL FROM:<next@example.org>")
			},
			want: "250 2.0.0 Thank you.",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctxErr := make(chan error, 1)
			ts := runserver(t, &smtpd.Server{Logger: testLogger(t)}, smtpd.Middleware{
				Handler: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
					_, err := io.Copy(io.Discard, env.Data)
					ctxErr <- ctx.Err()
					return ctx, err
				},
			})

			c := dialRaw(t, ts.Addr)
			c.send("EHLO localhost")
			c.send("MAIL FROM:<sender@example.org>")
			tc.before(c)

			result := startShutdown(context.Background(), t, ts)

			if got := tc.after(c); got != tc.want {
				t.Errorf("reply to the message = %q, want %q", got, tc.want)
			}
			if err := <-ctxErr; err != nil {
				t.Errorf("the context of the handler ended with %v, want a live context", err)
			}
			if got := c.line(); got != shutdownReply {
				t.Errorf("reply after the message = %q, want %q", got, shutdownReply)
			}
			expectClosed(t, c)
			if err := waitShutdown(t, result); err != nil {
				t.Errorf("Shutdown() = %v, want nil", err)
			}
		})
	}
}

// TestShutdownCancelsAHandlerAtTheDeadline verifies that a handler that still
// runs keeps a live context until the deadline of Shutdown, and that the
// context ends there.
func TestShutdownCancelsAHandlerAtTheDeadline(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	ended := make(chan time.Time, 1)
	ts := runserver(t, &smtpd.Server{Logger: testLogger(t)}, smtpd.Middleware{
		Handler: func(ctx context.Context, _ smtpd.Peer, _ *smtpd.Envelope) (context.Context, error) {
			close(started)
			<-ctx.Done()
			ended <- time.Now()
			return ctx, ctx.Err()
		},
	})

	c := dialRaw(t, ts.Addr)
	c.send("EHLO localhost")
	c.send("MAIL FROM:<sender@example.org>")
	c.send("RCPT TO:<recipient@example.net>")
	c.send("DATA")
	if _, err := fmt.Fprint(c.conn, "body\r\n.\r\n"); err != nil {
		t.Fatalf("write the message: %v", err)
	}
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	deadline, _ := ctx.Deadline()

	if err := waitShutdown(t, startShutdown(ctx, t, ts)); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Shutdown() = %v, want %v", err, context.DeadlineExceeded)
	}
	if at := <-ended; at.Before(deadline) {
		t.Errorf("the context of the handler ended %v before the deadline of Shutdown", deadline.Sub(at))
	}
}

// TestShutdownEndsASessionThatWaitsForAPROXYHeader verifies that Shutdown does
// not wait for a proxy that sends no header. Such a session has no client to
// answer, so it ends without a reply.
func TestShutdownEndsASessionThatWaitsForAPROXYHeader(t *testing.T) {
	t.Parallel()

	accepted := make(chan struct{})
	var rec disconnectRecord
	ts := runserver(t, &smtpd.Server{
		Logger:              testLogger(t),
		EnableProxyProtocol: true,
		TrustedProxies:      []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			select {
			case <-accepted:
			default:
				close(accepted)
			}
			return ctx
		},
	}, disconnectCounter(&rec))

	conn := dialIdle(t, ts.Addr)
	if _, err := fmt.Fprint(conn, "PROXY TCP4 "); err != nil {
		t.Fatalf("write a part of the header: %v", err)
	}
	<-accepted

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := waitShutdown(t, startShutdown(ctx, t, ts)); err != nil {
		t.Errorf("Shutdown() = %v, want nil", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil && !strings.Contains(err.Error(), "reset") {
		t.Errorf("read after Shutdown: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("the server wrote %q, want no reply", got)
	}
	if _, err := rec.Snapshot(); err != nil {
		t.Errorf("Disconnect err = %v, want nil", err)
	}
}

// hookListener gives connections that call beforeDeadline once, ahead of the
// first read deadline. It closes closed when the listener closes.
type hookListener struct {
	net.Listener
	beforeDeadline func()
	closed         chan struct{}
	once           sync.Once
}

func (l *hookListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &hookConn{Conn: conn, beforeDeadline: l.beforeDeadline}, nil
}

func (l *hookListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

type hookConn struct {
	net.Conn
	beforeDeadline func()
	called         atomic.Bool
}

func (c *hookConn) SetReadDeadline(t time.Time) error {
	if c.called.CompareAndSwap(false, true) {
		c.beforeDeadline()
	}
	return c.Conn.SetReadDeadline(t)
}

// TestShutdownBeforeTheDeadlineOfAPROXYHeader calls Shutdown at the moment
// that the session sets the read deadline for the header. That deadline must
// not take the place of the one that ends the wait.
func TestShutdownBeforeTheDeadlineOfAPROXYHeader(t *testing.T) {
	t.Parallel()

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}

	server := &smtpd.Server{
		Logger:              testLogger(t),
		EnableProxyProtocol: true,
		TrustedProxies:      []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	result := make(chan error, 1)
	l := &hookListener{Listener: inner, closed: make(chan struct{})}
	l.beforeDeadline = func() {
		go func() { result <- server.Shutdown(ctx) }()
		<-l.closed

		// Shutdown holds the lock that Addr takes until every session knows.
		_ = server.Addr()
	}

	served := make(chan error, 1)
	go func() { served <- server.Serve(l) }()

	dialIdle(t, inner.Addr().String())

	if err := waitShutdown(t, result); err != nil {
		t.Errorf("Shutdown() = %v, want nil", err)
	}
	if err := <-served; !errors.Is(err, smtpd.ErrServerClosed) {
		t.Errorf("Serve() = %v, want %v", err, smtpd.ErrServerClosed)
	}
}
