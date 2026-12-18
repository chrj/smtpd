package middleware

import (
	"context"
	"errors"
	"testing"

	"github.com/chrj/smtpd/v2"
)

// TestCheckDataPreflight verifies that the adapter sets the CheckDataPreflight
// hook, and not Handler as CheckData does, and that the hook gives the
// envelope to the check and the error of the check to the server.
func TestCheckDataPreflight(t *testing.T) {
	t.Parallel()

	refusal := smtpd.Error{Code: 554, Message: "Policy refused"}

	tests := []struct {
		name    string
		err     error
		wantErr error
	}{
		{name: "the check takes the message", err: nil, wantErr: nil},
		{name: "the check refuses the message", err: refusal, wantErr: refusal},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			env := &smtpd.Envelope{Sender: "sender@example.org"}

			var got *smtpd.Envelope
			mw := CheckDataPreflight(func(_ context.Context, _ smtpd.Peer, e *smtpd.Envelope) error {
				got = e
				return tc.err
			})

			if mw.Handler != nil {
				t.Error("CheckDataPreflight set Handler, want the CheckDataPreflight hook alone")
			}
			if mw.CheckDataPreflight == nil {
				t.Fatal("CheckDataPreflight left the CheckDataPreflight hook nil")
			}

			ctx := context.Background()
			gotCtx, err := mw.CheckDataPreflight(ctx, smtpd.Peer{}, env)

			if !errors.Is(err, tc.wantErr) {
				t.Errorf("error = %v, want %v", err, tc.wantErr)
			}
			if gotCtx != ctx {
				t.Error("the hook gave back another context, want the one that it got")
			}
			if got != env {
				t.Error("the check got another envelope, want the one that the hook got")
			}
		})
	}
}
