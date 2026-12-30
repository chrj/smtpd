package smtpd_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/chrj/smtpd/v2"
)

// TestContextWithLogAttrs verifies that attributes from a hook are on every
// later line of the session, those of the server included, and that each line
// still has one phase.
func TestContextWithLogAttrs(t *testing.T) {
	t.Parallel()

	var out syncBuffer
	ts := runserver(t, &smtpd.Server{
		MaxCommands: 2,
		Logger:      slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}, smtpd.Middleware{
		CheckConnection: func(ctx context.Context, _ smtpd.Peer) (context.Context, error) {
			return smtpd.ContextWithLogAttrs(ctx, slog.String("session", "s1")), nil
		},
		CheckHelo: func(ctx context.Context, _ smtpd.Peer, name string) (context.Context, error) {
			ctx = smtpd.ContextWithLogAttrs(ctx, slog.String("helo", name))
			smtpd.LoggerFromContext(ctx).InfoContext(ctx, "from the hook")
			return ctx, nil
		},
	})

	c := dialRaw(t, ts.Addr)
	c.send("EHLO client.example.org")
	c.send("NOOP")
	c.send("NOOP")
	_ = sessionErr(t, ts)

	for _, want := range []string{
		`msg="from the hook" peer=` + c.conn.LocalAddr().String() + ` session=s1 phase=ehlo helo=client.example.org`,
		`msg=received peer=` + c.conn.LocalAddr().String() + ` session=s1 helo=client.example.org line=NOOP`,
		` session=s1 helo=client.example.org phase=noop code=250`,
		`msg="closing the session after too many commands" peer=` + c.conn.LocalAddr().String() + ` session=s1 helo=client.example.org`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the log does not hold %q:\n%s", want, out.String())
		}
	}
}

// TestContextWithLogAttrsLeavesTheParent verifies that the attributes are on
// the new context alone.
func TestContextWithLogAttrsLeavesTheParent(t *testing.T) {
	t.Parallel()

	parent := smtpd.ContextWithSender(context.Background(), "alice@example.org")
	before := smtpd.LoggerFromContext(parent).Handler()
	ctx := smtpd.ContextWithLogAttrs(parent, slog.String("session", "s1"))

	if got := smtpd.LoggerFromContext(parent).Handler(); got != before {
		t.Error("the logger of the parent changed")
	}
	if got, ok := smtpd.SenderFromContext(ctx); got != "alice@example.org" || !ok {
		t.Errorf("SenderFromContext() = (%q, %t), want (%q, true)", got, ok, "alice@example.org")
	}
}
