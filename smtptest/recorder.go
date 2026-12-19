package smtptest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/mail"
	"slices"

	"github.com/chrj/smtpd/v2"
)

// Message is one message that a Recorder captured.
type Message struct {
	Sender     string
	Recipients []string
	Data       []byte

	// Peer is the state of the client at the moment of delivery. It carries
	// the HELO name, the user name after AUTH, and the TLS state.
	Peer smtpd.Peer
}

// Parse reads Data as an Internet message of RFC 5322, with net/mail. The
// Header of the result gives fields such as Subject and From, and its Body
// reads the body. A message with MIME parts needs mime/multipart as well.
func (m Message) Parse() (*mail.Message, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(m.Data))
	if err != nil {
		return nil, fmt.Errorf("smtptest: parse the message from <%s>: %w", m.Sender, err)
	}
	return msg, nil
}

// Recorder is an smtpd.Handler that keeps the messages that it receives, so
// a test can read back what the client sent. The zero value is ready to use,
// and it is safe for concurrent sessions.
//
// Pass Recorder.Handler to one of the New functions of this package:
//
//	rec := &smtptest.Recorder{}
//	srv := smtptest.NewSTARTTLSServer(rec.Handler)
//	defer srv.Close()
type Recorder struct {
	messages list[Message]
}

// Handler records the envelope and accepts the message. It reads the body
// into memory and then replaces env.Data with an equal stream. A middleware
// stage or a delivery handler that runs after it reads the same bytes.
func (r *Recorder) Handler(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
	data, err := io.ReadAll(env.Data)
	if err != nil {
		return ctx, fmt.Errorf("smtptest: read the message from %v: %w", peer.Addr, err)
	}

	if err := env.Data.Close(); err != nil {
		return ctx, fmt.Errorf("smtptest: close the message from %v: %w", peer.Addr, err)
	}

	env.Data = io.NopCloser(bytes.NewReader(data))

	r.messages.add(Message{
		Sender:     env.Sender,
		Recipients: slices.Clone(env.Recipients),
		Data:       data,
		Peer:       peer,
	})

	return ctx, nil
}

// Messages returns a copy of the messages in the order of delivery.
func (r *Recorder) Messages() []Message {
	return r.messages.all()
}

// Wait waits until the Recorder holds at least n messages, and returns a copy
// of them in the order of delivery. Use it for a client that sends from a
// goroutine of its own, such as a mail queue, in the place of a loop that
// sleeps and looks.
//
// Wait returns an error when ctx ends first. The error says how many messages
// arrived, and it wraps the error of ctx.
//
// Inside a testing/synctest bubble, use the Recorder in that bubble only. The
// channel that Wait waits on is made at the first call that needs it, and a
// bubble controls only the channels that were made inside it.
func (r *Recorder) Wait(ctx context.Context, n int) ([]Message, error) {
	messages, got, err := r.messages.wait(ctx, n)
	if err != nil {
		return nil, fmt.Errorf("smtptest: wait for messages: %d of %d arrived before the context ended: %w", got, n, err)
	}
	return messages, nil
}

// Reset removes every message that the Recorder holds.
func (r *Recorder) Reset() {
	r.messages.reset()
}
