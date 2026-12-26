package smtpd_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

// closeRecorder is a message that says whether it was closed.
type closeRecorder struct {
	io.Reader
	err    error
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return c.err
}

func TestEnvelopePrepend(t *testing.T) {
	t.Parallel()

	broken := errors.New("the message broke")

	tests := []struct {
		name    string
		message io.Reader
		texts   []string
		want    string
		wantErr error
	}{
		{
			name:    "one field",
			message: strings.NewReader("Subject: hello\r\n\r\nbody\r\n"),
			texts:   []string{"X-One: 1\r\n"},
			want:    "X-One: 1\r\nSubject: hello\r\n\r\nbody\r\n",
		},
		{
			name:    "the last field stands first",
			message: strings.NewReader("Subject: hello\r\n"),
			texts:   []string{"X-One: 1\r\n", "X-Two: 2\r\n"},
			want:    "X-Two: 2\r\nX-One: 1\r\nSubject: hello\r\n",
		},
		{
			name:    "an empty text",
			message: strings.NewReader("Subject: hello\r\n"),
			texts:   []string{""},
			want:    "Subject: hello\r\n",
		},
		{
			name:    "a message that breaks",
			message: io.MultiReader(strings.NewReader("Sub"), iotest.ErrReader(broken)),
			texts:   []string{"X-One: 1\r\n"},
			want:    "X-One: 1\r\nSub",
			wantErr: broken,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			env := &smtpd.Envelope{Data: io.NopCloser(tt.message)}
			for _, text := range tt.texts {
				env.Prepend(text)
			}

			got, err := io.ReadAll(env.Data)
			if string(got) != tt.want || !errors.Is(err, tt.wantErr) {
				t.Errorf("the message = %q, %v, want %q, %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// TestEnvelopePrependClosesTheMessage verifies that a message which another
// middleware put in place, such as one from a file, still gets its Close.
func TestEnvelopePrependClosesTheMessage(t *testing.T) {
	t.Parallel()

	failed := errors.New("the file did not close")
	message := &closeRecorder{Reader: strings.NewReader("body"), err: failed}
	env := &smtpd.Envelope{Data: message}
	env.Prepend("X-One: 1\r\n")
	env.Prepend("X-Two: 2\r\n")

	if err := env.Data.Close(); !errors.Is(err, failed) {
		t.Errorf("Close() = %v, want the error of the message", err)
	}
	if !message.closed {
		t.Error("Close did not reach the message")
	}
}

// TestEnvelopePrependWithoutAMessage covers an envelope that a test of a hook
// makes without Data.
func TestEnvelopePrependWithoutAMessage(t *testing.T) {
	t.Parallel()

	var env smtpd.Envelope
	env.Prepend("X-One: 1\r\n")
	env.Prepend("X-Two: 2\r\n")

	got, err := io.ReadAll(env.Data)
	if string(got) != "X-Two: 2\r\nX-One: 1\r\n" || err != nil {
		t.Errorf("the message = %q, %v, want %q", got, err, "X-Two: 2\r\nX-One: 1\r\n")
	}
	if err := env.Data.Close(); err != nil {
		t.Errorf("Close() = %v, want nil", err)
	}
}

// TestEnvelopePrependOnASession verifies that both ways of sending a message
// take the text, and that the text does not count for the largest message.
func TestEnvelopePrependOnASession(t *testing.T) {
	t.Parallel()

	const body = "Subject: hello\r\n\r\nbody\r\n"

	rec := &smtptest.Recorder{}
	srv := runserver(t, &smtpd.Server{Logger: testLogger(t), Handler: rec.Handler, MaxMessageSize: len(body)}, smtpd.Middleware{
		Handler: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			env.Prepend("X-One: 1\r\n")
			return ctx, nil
		},
	})
	c := dialRaw(t, srv.Addr)

	openTransaction(t, c, "MAIL FROM:<sender@example.org>")
	if reply := c.send("DATA"); !strings.HasPrefix(reply, "354") {
		t.Fatalf("DATA reply = %q, want 354", reply)
	}
	// The message ends with a dot, and send adds the <CRLF> after it.
	if reply := c.send("%s", body+"."); !strings.HasPrefix(reply, "250") {
		t.Fatalf("reply to the message = %q, want 250", reply)
	}

	openTransaction(t, c, "MAIL FROM:<sender@example.org>")
	if reply := bdat(t, c, body, true); !strings.HasPrefix(reply, "250") {
		t.Fatalf("BDAT reply = %q, want 250", reply)
	}

	messages := rec.Messages()
	if len(messages) != 2 {
		t.Fatalf("the server delivered %d messages, want 2", len(messages))
	}
	for i, command := range []string{"DATA", "BDAT"} {
		if got, want := string(messages[i].Data), "X-One: 1\r\nSubject: hello\r\n\r\nbody\r\n"; got != want {
			t.Errorf("%s: the message = %q, want %q", command, got, want)
		}
	}
}
