// Package middleware provides reusable smtpd middleware and stage adapters
// for composing SMTP-phase checks.
//
// Checks come in three signatures depending on what input they need:
//
//	PeerCheck - peer only (Connect, Helo)
//	AddrCheck - peer + an SMTP address (MailFrom, RcptTo)
//	DataCheck - peer + the Envelope (CheckDataPreflight, CheckData)
//
// Each signature is lifted into an smtpd.Middleware by the matching Check*
// function. The returned Middleware sets only the field for the SMTP phase
// it targets; pass the result to Server.Use to install it.
package middleware

import (
	"context"

	"github.com/chrj/smtpd/v2"
)

// PeerCheck inspects only the peer. Use with CheckConnection or CheckHelo.
type PeerCheck func(ctx context.Context, peer smtpd.Peer) error

// AddrCheck inspects the peer and an SMTP address. Use with CheckSender or CheckRecipient.
type AddrCheck func(ctx context.Context, peer smtpd.Peer, addr string) error

// DataCheck inspects the peer and the envelope. Use with CheckDataPreflight,
// before the message arrives, or with CheckData, where env.Data gives the
// message.
type DataCheck func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) error

// CheckConnection returns a Middleware that runs c when a new connection is
// accepted.
func CheckConnection(c PeerCheck) smtpd.Middleware {
	return smtpd.Middleware{
		CheckConnection: func(ctx context.Context, peer smtpd.Peer) (context.Context, error) {
			return ctx, c(ctx, peer)
		},
	}
}

// CheckHelo returns a Middleware that runs c after HELO/EHLO. peer.HeloName
// is populated.
func CheckHelo(c PeerCheck) smtpd.Middleware {
	return smtpd.Middleware{
		CheckHelo: func(ctx context.Context, peer smtpd.Peer, _ string) (context.Context, error) {
			return ctx, c(ctx, peer)
		},
	}
}

// CheckSender returns a Middleware that runs c after MAIL FROM. addr is the
// sender.
func CheckSender(c AddrCheck) smtpd.Middleware {
	return smtpd.Middleware{
		CheckSender: func(ctx context.Context, peer smtpd.Peer, addr string) (context.Context, error) {
			return ctx, c(ctx, peer, addr)
		},
	}
}

// CheckRecipient returns a Middleware that runs c after each RCPT TO. addr is
// the recipient.
func CheckRecipient(c AddrCheck) smtpd.Middleware {
	return smtpd.Middleware{
		CheckRecipient: func(ctx context.Context, peer smtpd.Peer, addr string) (context.Context, error) {
			return ctx, c(ctx, peer, addr)
		},
	}
}

// CheckDataPreflight returns a Middleware that runs c at the DATA command and
// at the first BDAT chunk, before the message arrives. env holds the sender
// and every recipient, and env.Data is nil. An error refuses the message.
func CheckDataPreflight(c DataCheck) smtpd.Middleware {
	return smtpd.Middleware{
		CheckDataPreflight: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			return ctx, c(ctx, peer, env)
		},
	}
}

// CheckData returns a Middleware that runs c as a Handler stage, before
// Server.Handler. The stage starts when the message starts to arrive, and
// env.Data gives the message as it arrives. A check that reads env.Data to
// the end therefore waits for the whole message. An error refuses the
// message, and the Handler stages after it and Server.Handler do not run.
func CheckData(c DataCheck) smtpd.Middleware {
	return smtpd.Middleware{
		Handler: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			return ctx, c(ctx, peer, env)
		},
	}
}
