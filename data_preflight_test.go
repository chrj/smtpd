package smtpd_test

import (
	"context"
	"errors"
	"io"
	"net/textproto"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrj/smtpd/v2"
)

// errPolicy is the refusal of the CheckDataPreflight hooks in these tests.
var errPolicy = smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "Policy refused"}

// preflightHook returns a CheckDataPreflight hook that gives back err and
// counts its calls in calls.
func preflightHook(calls *atomic.Int32, err error) smtpd.Middleware {
	return smtpd.Middleware{
		CheckDataPreflight: func(ctx context.Context, _ smtpd.Peer, _ *smtpd.Envelope) (context.Context, error) {
			calls.Add(1)
			return ctx, err
		},
	}
}

// countDeliveries returns a Handler that counts the messages it gets.
func countDeliveries(deliveries *atomic.Int32) smtpd.Handler {
	return func(ctx context.Context, _ smtpd.Peer, _ *smtpd.Envelope) (context.Context, error) {
		deliveries.Add(1)
		return ctx, nil
	}
}

// TestDataPreflightRefusesTheMessage covers a hook that refuses the message.
// The client gets the reply of the hook in the place of 354 for DATA, and
// for every chunk of a BDAT transfer. No handler runs.
func TestDataPreflightRefusesTheMessage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		// send writes the commands that carry the message and returns the
		// replies to them.
		send func(t *testing.T, c *rawClient) []string
		want []string
	}{
		{
			// The transaction stays open, so it takes another recipient.
			name: "DATA with an smtpd.Error",
			err:  errPolicy,
			send: func(t *testing.T, c *rawClient) []string {
				return []string{c.send("DATA"), c.send("RCPT TO:<another@example.net>")}
			},
			want: []string{"554 5.7.1 Policy refused", "250 2.1.5 Go ahead"},
		},
		{
			name: "DATA with an error that is not an smtpd.Error",
			err:  errors.New("the policy database is down"),
			send: func(t *testing.T, c *rawClient) []string {
				return []string{c.send("DATA")}
			},
			want: []string{"451 4.3.0 Requested action aborted: local error in processing"},
		},
		{
			// A chunk that the server took after the first one was refused
			// would start a message that lacks its first part.
			name: "every BDAT chunk of the message",
			err:  errPolicy,
			send: func(t *testing.T, c *rawClient) []string {
				return []string{
					bdat(t, c, "first ", false),
					bdat(t, c, "second ", false),
					bdat(t, c, "last\r\n", true),
					c.send("NOOP"),
				}
			},
			want: []string{
				"554 5.7.1 Policy refused",
				"554 5.7.1 Policy refused",
				"554 5.7.1 Policy refused",
				"250 2.0.0 Go ahead",
			},
		},
		{
			name: "a message in one BDAT LAST",
			err:  errPolicy,
			send: func(t *testing.T, c *rawClient) []string {
				return []string{bdat(t, c, "whole\r\n", true), c.send("NOOP")}
			},
			want: []string{"554 5.7.1 Policy refused", "250 2.0.0 Go ahead"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var calls, deliveries atomic.Int32
			srv := runserver(t, &smtpd.Server{
				Logger:  testLogger(t),
				Handler: countDeliveries(&deliveries),
			}, preflightHook(&calls, tc.err))

			c := dialRaw(t, srv.Addr)
			openTransaction(t, c, "MAIL FROM:<sender@example.org>")

			if got := tc.send(t, c); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("replies = %q, want %q", got, tc.want)
			}
			if got := calls.Load(); got != 1 {
				t.Errorf("the hook ran %d times, want 1", got)
			}
			if got := deliveries.Load(); got != 0 {
				t.Errorf("the handler ran %d times, want 0", got)
			}
		})
	}
}

// TestDataPreflightTakesTheMessage covers a hook that takes the message. It
// runs one time for each message, before the message arrives, and it sees the
// complete envelope. The context that it gives back reaches the handler.
func TestDataPreflightTakesTheMessage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		send func(t *testing.T, c *rawClient) []string
		want []string
	}{
		{
			name: "DATA",
			send: func(t *testing.T, c *rawClient) []string {
				return []string{c.send("DATA"), c.send("body\r\n.")}
			},
			want: []string{
				"354 Go ahead. End your data with <CR><LF>.<CR><LF>",
				"250 2.0.0 Thank you.",
			},
		},
		{
			name: "three BDAT chunks",
			send: func(t *testing.T, c *rawClient) []string {
				return []string{
					bdat(t, c, "first ", false),
					bdat(t, c, "second ", false),
					bdat(t, c, "last\r\n", true),
				}
			},
			want: []string{
				"250 2.0.0 6 octets received",
				"250 2.0.0 7 octets received",
				"250 2.0.0 Message OK, 19 octets received",
			},
		},
	}

	type ctxKey struct{}

	type seen struct {
		sender     string
		recipients []string
		dataIsNil  bool
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32
			hookSaw := make(chan seen, 2)
			handlerRead := make(chan any, 1)

			srv := runserver(t, &smtpd.Server{
				Logger: testLogger(t),
				Handler: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
					handlerRead <- ctx.Value(ctxKey{})
					return ctx, nil
				},
			}, smtpd.Middleware{
				CheckDataPreflight: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
					calls.Add(1)
					hookSaw <- seen{sender: env.Sender, recipients: env.Recipients, dataIsNil: env.Data == nil}
					return context.WithValue(ctx, ctxKey{}, "set by the hook"), nil
				},
			})

			c := dialRaw(t, srv.Addr)
			openTransaction(t, c, "MAIL FROM:<sender@example.org>")
			if reply := c.send("RCPT TO:<second@example.net>"); reply != "250 2.1.5 Go ahead" {
				t.Fatalf("RCPT reply = %q, want 250", reply)
			}

			if got := tc.send(t, c); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("replies = %q, want %q", got, tc.want)
			}

			if got := calls.Load(); got != 1 {
				t.Fatalf("the hook ran %d times, want 1", got)
			}

			want := seen{
				sender:     "sender@example.org",
				recipients: []string{"recipient@example.net", "second@example.net"},
				dataIsNil:  true,
			}
			if got := <-hookSaw; !reflect.DeepEqual(got, want) {
				t.Errorf("the hook saw %+v, want %+v", got, want)
			}

			if got := <-handlerRead; got != "set by the hook" {
				t.Errorf("the handler read %v from its context, want the value of the hook", got)
			}
		})
	}
}

// TestDataPreflightCannotChangeTheTransaction verifies that a hook reads a
// copy of the envelope. A change that it makes reaches neither the next hook
// nor the handler.
func TestDataPreflightCannotChangeTheTransaction(t *testing.T) {
	t.Parallel()

	type seen struct {
		sender    string
		recipient string
		envID     string
		orcpt     string
	}

	read := func(env *smtpd.Envelope) seen {
		return seen{
			sender:    env.Sender,
			recipient: env.Recipients[0],
			envID:     env.DSN.EnvID,
			orcpt:     env.DSN.Recipients[0].OriginalRecipient,
		}
	}

	nextHookSaw := make(chan seen, 1)
	handlerSaw := make(chan seen, 1)

	srv := runserver(t, &smtpd.Server{
		EnableDSN: true,
		Logger:    testLogger(t),
		Handler: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			handlerSaw <- read(env)
			return ctx, nil
		},
	}, smtpd.Middleware{
		CheckDataPreflight: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			env.Sender = "changed@example.org"
			env.Recipients[0] = "changed@example.net"
			env.DSN.EnvID = "changed"
			env.DSN.Recipients[0] = smtpd.RecipientDSN{}
			return ctx, nil
		},
	}, smtpd.Middleware{
		CheckDataPreflight: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			nextHookSaw <- read(env)
			return ctx, nil
		},
	})

	c := dialRaw(t, srv.Addr)
	if reply := c.send("EHLO localhost"); !strings.HasPrefix(reply, "250") {
		t.Fatalf("EHLO reply = %q, want 250", reply)
	}
	if reply := c.send("MAIL FROM:<sender@example.org> ENVID=QQ314159"); !strings.HasPrefix(reply, "250") {
		t.Fatalf("MAIL reply = %q, want 250", reply)
	}
	if reply := c.send("RCPT TO:<recipient@example.net> ORCPT=rfc822;old+40example.net"); !strings.HasPrefix(reply, "250") {
		t.Fatalf("RCPT reply = %q, want 250", reply)
	}
	if reply := c.send("DATA"); !strings.HasPrefix(reply, "354") {
		t.Fatalf("DATA reply = %q, want 354", reply)
	}
	if reply := c.send("body\r\n."); !strings.HasPrefix(reply, "250") {
		t.Fatalf("reply to the message = %q, want 250", reply)
	}

	want := seen{
		sender:    "sender@example.org",
		recipient: "recipient@example.net",
		envID:     "QQ314159",
		orcpt:     "old@example.net",
	}
	if got := <-nextHookSaw; got != want {
		t.Errorf("the next hook saw %+v, want %+v", got, want)
	}
	if got := <-handlerSaw; got != want {
		t.Errorf("the handler saw %+v, want %+v", got, want)
	}
}

// TestDataPreflightRefusalInLMTP covers the replies of LMTP. A refused DATA
// command gets one reply, because no message arrived. A refused BDAT LAST
// ends the message, so every recipient gets a reply.
func TestDataPreflightRefusalInLMTP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		send func(t *testing.T, c *rawClient)
		want []string
	}{
		{
			name: "DATA",
			send: func(t *testing.T, c *rawClient) {
				c.write([]byte("DATA\r\n"))
			},
			want: []string{"554 5.7.1 Policy refused"},
		},
		{
			name: "BDAT LAST",
			send: func(t *testing.T, c *rawClient) {
				c.write([]byte("BDAT 6 LAST\r\nwhole\n"))
			},
			want: []string{"554 5.7.1 Policy refused", "554 5.7.1 Policy refused"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32
			srv := lmtpserver(t, &smtpd.Server{}, preflightHook(&calls, errPolicy))
			c := dialRaw(t, srv.Addr)

			openLMTP(t, c, "one@example.net", "two@example.net")
			tc.send(t, c)

			if got := c.replies(len(tc.want)); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("replies = %q, want %q", got, tc.want)
			}
			if reply := c.send("NOOP"); reply != "250 2.0.0 Go ahead" {
				t.Errorf("NOOP reply = %q, want the answer to that command", reply)
			}
		})
	}
}

// TestDataPreflightSlowHookLeavesTheChunkItsTime covers a CheckDataPreflight
// hook that takes longer than DataTimeout, at the first BDAT chunk. Part of
// the chunk is still on the way when the hook returns. DataTimeout bounds the
// transfer of the chunk and not the hook, so the chunk still arrives.
func TestDataPreflightSlowHookLeavesTheChunkItsTime(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		got := make(chan message, 1)
		ts := runPipeServer(t, &smtpd.Server{
			DataTimeout: time.Minute,
			Logger:      testLogger(t),
			Handler:     captureMessage(got),
		}, smtpd.Middleware{
			CheckDataPreflight: func(ctx context.Context, _ smtpd.Peer, _ *smtpd.Envelope) (context.Context, error) {
				select {
				case <-time.After(2 * time.Minute):
				case <-ctx.Done():
				}
				return ctx, nil
			},
		})

		conn := dialPipe(t, ts)
		defer func() { _ = conn.Close() }()

		tp := textproto.NewConn(conn)
		for _, step := range []struct {
			cmd  string
			code int
		}{
			{"", 220},
			{"EHLO localhost", 250},
			{"MAIL FROM:<sender@example.org>", 250},
			{"RCPT TO:<recipient@example.net>", 250},
		} {
			if step.cmd != "" {
				if err := tp.PrintfLine("%s", step.cmd); err != nil {
					t.Fatalf("send %q: %v", step.cmd, err)
				}
			}
			if _, _, err := tp.ReadResponse(step.code); err != nil {
				t.Fatalf("reply to %q: %v", step.cmd, err)
			}
		}

		// The first half of the chunk comes with the command, and the second
		// half after the hook returned.
		if _, err := io.WriteString(conn, "BDAT 10 LAST\r\n12345"); err != nil {
			t.Fatalf("write the first half: %v", err)
		}
		time.Sleep(2*time.Minute + time.Second)
		if _, err := io.WriteString(conn, "67890"); err != nil {
			t.Fatalf("write the second half: %v", err)
		}

		if _, msg, err := tp.ReadResponse(250); err != nil {
			t.Fatalf("reply to BDAT LAST: %v (%s)", err, msg)
		}
		if m := <-got; m.body != "1234567890" {
			t.Errorf("body = %q, want %q", m.body, "1234567890")
		}
	})
}
