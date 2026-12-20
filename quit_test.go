package smtpd_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/chrj/smtpd/v2"
)

// TestQuitHook covers the reply to QUIT for each result of a Quit hook. The
// hook runs before the reply, and the session ends after QUIT whatever the
// hook returns.
func TestQuitHook(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		err       error
		wantReply string
		wantErr   error
	}{
		{
			name:      "no error",
			wantReply: "221 2.0.0 OK, bye",
		},
		{
			name:      "an Error",
			err:       smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 3, 0}, Message: "Not now"},
			wantReply: "554 5.3.0 Not now",
		},
		{
			name:      "an error that is not an Error",
			err:       errors.New("the store is down"),
			wantReply: "451 4.3.0 Requested action aborted: local error in processing",
		},
		{
			name:    "a drop",
			err:     smtpd.ErrDropConnection,
			wantErr: smtpd.ErrDropConnection,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ts := runserver(t, &smtpd.Server{Logger: testLogger(t)}, smtpd.Middleware{
				Quit: func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
					return ctx, tc.err
				},
			})

			c := dialRaw(t, ts.Addr)
			c.send("EHLO localhost")
			c.write([]byte("QUIT\r\n"))
			if tc.wantReply != "" {
				if got := c.line(); got != tc.wantReply {
					t.Errorf("reply to QUIT: got %q, want %q", got, tc.wantReply)
				}
			}
			expectClosed(t, c)

			if err := sessionErr(t, ts); !errors.Is(err, tc.wantErr) {
				t.Errorf("Disconnect got %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestQuitHooksRunInUseOrder checks that the Quit hooks run in Use order and
// that the first error ends the phase. The context that they return reaches
// the Disconnect hooks.
func TestQuitHooksRunInUseOrder(t *testing.T) {
	t.Parallel()

	type key struct{}
	var third atomic.Bool
	got := make(chan any, 1)

	ts := runserver(t, &smtpd.Server{Logger: testLogger(t)},
		smtpd.Middleware{
			Quit: func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
				return context.WithValue(ctx, key{}, "first"), nil
			},
		},
		smtpd.Middleware{
			Quit: func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
				return ctx, smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 3, 0}, Message: ctx.Value(key{}).(string)}
			},
		},
		smtpd.Middleware{
			Quit: func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
				third.Store(true)
				return ctx, nil
			},
			Disconnect: func(ctx context.Context, _ smtpd.Peer, _ error) {
				got <- ctx.Value(key{})
			},
		},
	)

	c := dialRaw(t, ts.Addr)
	c.send("EHLO localhost")
	if reply := c.send("QUIT"); reply != "554 5.3.0 first" {
		t.Errorf("reply to QUIT: got %q, want %q", reply, "554 5.3.0 first")
	}
	expectClosed(t, c)

	if v := <-got; v != "first" {
		t.Errorf("Disconnect read %v from the context, want %q", v, "first")
	}
	if third.Load() {
		t.Error("the Quit hook after the error ran")
	}
}

// TestQuitHookNeedsQuit checks that a session that ends without QUIT runs no
// Quit hook.
func TestQuitHookNeedsQuit(t *testing.T) {
	t.Parallel()

	var ran atomic.Bool
	ts := runserver(t, &smtpd.Server{Logger: testLogger(t)}, smtpd.Middleware{
		Quit: func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
			ran.Store(true)
			return ctx, nil
		},
	})

	c := dialRaw(t, ts.Addr)
	c.send("EHLO localhost")
	_ = c.conn.Close()

	if err := sessionErr(t, ts); err != nil {
		t.Errorf("Disconnect got %v, want nil", err)
	}
	if ran.Load() {
		t.Error("a Quit hook ran for a session without QUIT")
	}
}
