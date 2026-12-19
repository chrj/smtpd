package smtpd_test

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"
)

// expectClosed reads from c and wants the end of the connection, with no
// more replies before it.
func expectClosed(t *testing.T, c *rawClient) {
	t.Helper()

	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	rest, err := c.br.ReadString('\n')
	if !errors.Is(err, io.EOF) {
		t.Errorf("read after the reply: got %q and %v, want the end of the connection", rest, err)
	}
}

// TestHook421ClosesTheSession covers a hook or a handler that answers 421.
// RFC 5321 gives 421 the meaning "closing transmission channel", so the
// server ends the session after the reply, as it does for its own 421.
func TestHook421ClosesTheSession(t *testing.T) {
	t.Parallel()

	shutdown := smtpd.Error{Code: 421, Enhanced: smtpd.EnhancedCode{4, 3, 2}, Message: "Shutting down"}
	tempfail := smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 0}, Message: "Try again later"}

	tests := []struct {
		name string
		mw   smtpd.Middleware
		// send writes the commands and returns the replies to them.
		send       func(t *testing.T, c *rawClient) []string
		want       []string
		wantClosed bool
	}{
		{
			name: "421 at RCPT TO",
			mw: smtpd.Middleware{
				CheckRecipient: func(ctx context.Context, _ smtpd.Peer, _ string) (context.Context, error) {
					return ctx, shutdown
				},
			},
			send: func(t *testing.T, c *rawClient) []string {
				return []string{c.send("RCPT TO:<recipient@example.net>")}
			},
			want:       []string{"421 4.3.2 Shutting down"},
			wantClosed: true,
		},
		{
			// Any other code keeps the session open.
			name: "451 at RCPT TO",
			mw: smtpd.Middleware{
				CheckRecipient: func(ctx context.Context, _ smtpd.Peer, _ string) (context.Context, error) {
					return ctx, tempfail
				},
			},
			send: func(t *testing.T, c *rawClient) []string {
				return []string{c.send("RCPT TO:<recipient@example.net>"), c.send("NOOP")}
			},
			want: []string{"451 4.3.0 Try again later", "250 2.0.0 Go ahead"},
		},
		{
			name: "421 from the handler at the end of DATA",
			mw: smtpd.Middleware{
				Handler: func(ctx context.Context, _ smtpd.Peer, _ *smtpd.Envelope) (context.Context, error) {
					return ctx, shutdown
				},
			},
			send: func(t *testing.T, c *rawClient) []string {
				c.send("RCPT TO:<recipient@example.net>")
				c.send("DATA")
				return []string{c.send("body\r\n.")}
			},
			want:       []string{"421 4.3.2 Shutting down"},
			wantClosed: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := runserver(t, &smtpd.Server{Logger: testLogger(t)}, tc.mw)
			c := dialRaw(t, srv.Addr)
			c.send("EHLO localhost")
			c.send("MAIL FROM:<sender@example.org>")

			if got := tc.send(t, c); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("replies: got %q, want %q", got, tc.want)
			}
			if tc.wantClosed {
				expectClosed(t, c)
			}
		})
	}
}

// TestHook421ClosesTheLMTPSessionAfterEveryReply covers a 421 from the handler
// in LMTP. Each recipient gets its reply before the session ends.
func TestHook421ClosesTheLMTPSessionAfterEveryReply(t *testing.T) {
	t.Parallel()

	shutdown := smtpd.Error{Code: 421, Enhanced: smtpd.EnhancedCode{4, 3, 2}, Message: "Shutting down"}

	srv := lmtpserver(t, &smtpd.Server{}, smtpd.Middleware{
		Handler: func(ctx context.Context, _ smtpd.Peer, _ *smtpd.Envelope) (context.Context, error) {
			return ctx, shutdown
		},
	})
	c := dialRaw(t, srv.Addr)
	openLMTP(t, c, "one@example.net", "two@example.net")

	if reply := c.send("DATA"); !strings.HasPrefix(reply, "354") {
		t.Fatalf("DATA reply = %q, want 354", reply)
	}
	c.write([]byte("body\r\n.\r\n"))

	want := []string{"421 4.3.2 Shutting down", "421 4.3.2 Shutting down"}
	if got := c.replies(len(want)); !reflect.DeepEqual(got, want) {
		t.Errorf("replies = %q, want %q", got, want)
	}
	expectClosed(t, c)
}
