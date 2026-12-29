package smtpd_test

import (
	"context"
	"slices"
	"testing"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

// drain gives the values of a closed channel.
func drain[T any](c <-chan T) []T {
	var out []T
	for v := range c {
		out = append(out, v)
	}
	return out
}

func TestCheckHeloGetsThePeerOfTheGreeting(t *testing.T) {
	t.Parallel()

	type greeting struct {
		helo     string
		protocol smtpd.Protocol
	}
	type command struct {
		line string
		code int
	}

	tests := []struct {
		name       string
		lmtp       bool
		commands   []command
		wantHelo   []greeting
		wantSender []greeting
	}{
		{
			name:       "HELO",
			commands:   []command{{"HELO one.example", 250}, {"MAIL FROM:<>", 250}},
			wantHelo:   []greeting{{"one.example", smtpd.SMTP}},
			wantSender: []greeting{{"one.example", smtpd.SMTP}},
		},
		{
			name:       "EHLO",
			commands:   []command{{"EHLO one.example", 250}, {"MAIL FROM:<>", 250}},
			wantHelo:   []greeting{{"one.example", smtpd.ESMTP}},
			wantSender: []greeting{{"one.example", smtpd.ESMTP}},
		},
		{
			name:       "LHLO",
			lmtp:       true,
			commands:   []command{{"LHLO one.example", 250}, {"MAIL FROM:<>", 250}},
			wantHelo:   []greeting{{"one.example", smtpd.LMTP}},
			wantSender: []greeting{{"one.example", smtpd.LMTP}},
		},
		{
			name:       "second greeting",
			commands:   []command{{"EHLO one.example", 250}, {"HELO two.example", 250}, {"MAIL FROM:<>", 250}},
			wantHelo:   []greeting{{"one.example", smtpd.ESMTP}, {"two.example", smtpd.SMTP}},
			wantSender: []greeting{{"two.example", smtpd.SMTP}},
		},
		{
			name:     "refused greeting",
			commands: []command{{"EHLO refused.example", 550}, {"MAIL FROM:<>", 503}},
			wantHelo: []greeting{{"refused.example", smtpd.ESMTP}},
		},
		{
			name:       "refused second greeting",
			commands:   []command{{"EHLO one.example", 250}, {"HELO refused.example", 550}, {"MAIL FROM:<>", 250}},
			wantHelo:   []greeting{{"one.example", smtpd.ESMTP}, {"refused.example", smtpd.SMTP}},
			wantSender: []greeting{{"one.example", smtpd.ESMTP}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			atHelo := make(chan greeting, len(tt.commands))
			atSender := make(chan greeting, len(tt.commands))

			srv := runserver(t, &smtpd.Server{Logger: testLogger(t), LMTP: tt.lmtp}, smtpd.Middleware{
				CheckHelo: func(ctx context.Context, peer smtpd.Peer, name string) (context.Context, error) {
					atHelo <- greeting{peer.HeloName, peer.Protocol}
					if name == "refused.example" {
						return ctx, smtpd.Error{Code: 550, Message: "Denied"}
					}
					return ctx, nil
				},
				CheckSender: func(ctx context.Context, peer smtpd.Peer, _ string) (context.Context, error) {
					atSender <- greeting{peer.HeloName, peer.Protocol}
					return ctx, nil
				},
			})

			c, _ := dialRawProxy(t, srv.Addr)
			t.Cleanup(func() { _ = c.Close() })
			if _, _, err := c.ReadResponse(220); err != nil {
				t.Fatalf("greeting of the server: %v", err)
			}
			for _, cmd := range tt.commands {
				if err := smtptest.Cmd(c, cmd.code, "%s", cmd.line); err != nil {
					t.Fatalf("%s: %v", cmd.line, err)
				}
			}

			// Each reply comes after its hook, so the channels hold every value.
			close(atHelo)
			close(atSender)
			if got := drain(atHelo); !slices.Equal(got, tt.wantHelo) {
				t.Errorf("CheckHelo got the peers %v, want %v", got, tt.wantHelo)
			}
			if got := drain(atSender); !slices.Equal(got, tt.wantSender) {
				t.Errorf("CheckSender got the peers %v, want %v", got, tt.wantSender)
			}
		})
	}
}
