package smtpd_test

import (
	"context"
	"testing"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

func TestMailParamsFromContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		mail string
		want smtpd.MailParams
	}{
		{
			name: "no parameters",
			mail: "MAIL FROM:<sender@example.org>",
		},
		{
			name: "BODY and SMTPUTF8",
			mail: "MAIL FROM:<sender@example.org> BODY=8BITMIME SMTPUTF8",
			want: smtpd.MailParams{BodyType: smtpd.Body8BitMIME, SMTPUTF8: true},
		},
		{
			name: "RET and ENVID",
			mail: "MAIL FROM:<sender@example.org> RET=HDRS ENVID=QQ+2B1",
			want: smtpd.MailParams{DSNReturn: smtpd.DSNReturnHeaders, DSNEnvID: "QQ+1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			type result struct {
				params smtpd.MailParams
				ok     bool
			}
			atSender := make(chan result, 2)
			atRecipient := make(chan result, 1)

			srv := runserver(t, &smtpd.Server{Logger: testLogger(t), EnableDSN: true, EnableSMTPUTF8: true}, smtpd.Middleware{
				CheckSender: func(ctx context.Context, _ smtpd.Peer, _ string) (context.Context, error) {
					params, ok := smtpd.MailParamsFromContext(ctx)
					atSender <- result{params, ok}
					return ctx, nil
				},
				CheckRecipient: func(ctx context.Context, _ smtpd.Peer, _ string) (context.Context, error) {
					params, ok := smtpd.MailParamsFromContext(ctx)
					atRecipient <- result{params, ok}
					return ctx, nil
				},
			})

			c := srv.Dial()
			if err := c.Hello("localhost"); err != nil {
				t.Fatalf("EHLO failed: %v", err)
			}
			for _, command := range []string{
				tt.mail,
				"RCPT TO:<recipient@example.net>",
				"RSET",
				"MAIL FROM:<sender@example.org>",
			} {
				if err := smtptest.Cmd(c.Text, 250, "%s", command); err != nil {
					t.Fatalf("%q: %v", command, err)
				}
			}
			if err := c.Quit(); err != nil {
				t.Errorf("QUIT failed: %v", err)
			}

			if got := <-atRecipient; got != (result{tt.want, true}) {
				t.Errorf("at RCPT TO: got %+v, want %+v", got, tt.want)
			}
			// The second MAIL FROM comes after RSET, so nothing of the first
			// transaction is left there.
			for _, when := range []string{"before the first MAIL FROM", "after RSET"} {
				if got := <-atSender; got != (result{}) {
					t.Errorf("%s: got %+v, want no parameters", when, got)
				}
			}
		})
	}
}
