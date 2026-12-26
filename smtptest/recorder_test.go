package smtptest_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

// errReader fails on the first read. It stands for a client that broke the
// connection in the middle of DATA.
type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }
func (r errReader) Close() error             { return nil }

func TestRecorderHandler(t *testing.T) {
	rec := &smtptest.Recorder{}

	recipients := []string{"one@example.net", "two@example.net"}
	env := &smtpd.Envelope{
		Sender:     "sender@example.org",
		Recipients: recipients,
		Data:       io.NopCloser(strings.NewReader("the body")),
	}
	peer := smtpd.Peer{HeloName: "client.example.org", Username: "joe"}

	if _, err := rec.Handler(context.Background(), peer, env); err != nil {
		t.Fatalf("Handler: %v", err)
	}

	messages := rec.Messages()
	if len(messages) != 1 {
		t.Fatalf("recorded %d messages, want 1", len(messages))
	}

	got := messages[0]
	if got.Sender != "sender@example.org" {
		t.Errorf("Sender: got %q, want %q", got.Sender, "sender@example.org")
	}
	if string(got.Data) != "the body" {
		t.Errorf("Data: got %q, want %q", string(got.Data), "the body")
	}
	if got.Peer.Username != "joe" {
		t.Errorf("Username: got %q, want %q", got.Peer.Username, "joe")
	}

	// The handler that runs after the Recorder reads the same bytes.
	rest, err := io.ReadAll(env.Data)
	if err != nil {
		t.Fatalf("read the restored body: %v", err)
	}
	if string(rest) != "the body" {
		t.Errorf("restored body: got %q, want %q", string(rest), "the body")
	}

	// A later change of the envelope does not reach the record.
	recipients[0] = "changed@example.net"
	if got.Recipients[0] != "one@example.net" {
		t.Errorf("Recipients[0]: got %q, want %q", got.Recipients[0], "one@example.net")
	}
}

func TestRecorderHandlerReadError(t *testing.T) {
	rec := &smtptest.Recorder{}
	want := errors.New("connection reset")

	env := &smtpd.Envelope{
		Sender: "sender@example.org",
		Data:   errReader{err: want},
	}

	_, err := rec.Handler(context.Background(), smtpd.Peer{}, env)
	if !errors.Is(err, want) {
		t.Errorf("Handler error: got %v, want %v", err, want)
	}
	if got := rec.Messages(); len(got) != 0 {
		t.Errorf("recorded %d messages after a read error, want 0", len(got))
	}
}

func TestRecorderReset(t *testing.T) {
	rec := &smtptest.Recorder{}
	env := &smtpd.Envelope{Data: io.NopCloser(strings.NewReader(""))}

	if _, err := rec.Handler(context.Background(), smtpd.Peer{}, env); err != nil {
		t.Fatalf("Handler: %v", err)
	}
	if got := len(rec.Messages()); got != 1 {
		t.Fatalf("recorded %d messages, want 1", got)
	}

	rec.Reset()

	if got := len(rec.Messages()); got != 0 {
		t.Errorf("recorded %d messages after Reset, want 0", got)
	}
}

// TestRecorderAsMiddleware makes sure that a delivery handler after the
// Recorder reads the full message body.
func TestRecorderAsMiddleware(t *testing.T) {
	rec := &smtptest.Recorder{}
	delivered := make(chan string, 1)

	srv := smtptest.NewUnstartedServer(
		func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			data, err := io.ReadAll(env.Data)
			if err != nil {
				return ctx, err
			}
			delivered <- string(data)
			return ctx, env.Data.Close()
		},
	)
	srv.Config.Use(smtpd.Middleware{Handler: rec.Handler})
	srv.Start()
	defer srv.Close()

	deliver(t, srv.Dial())

	want := "Subject: test\r\n\r\nThis is the email body\r\n"
	if got := <-delivered; got != want {
		t.Errorf("body at the delivery handler: got %q, want %q", got, want)
	}
	if got := rec.Messages(); len(got) != 1 || string(got[0].Data) != want {
		t.Errorf("recorded messages: got %d, want 1 with the same body", len(got))
	}
}

// TestRecorderWait records messages from a goroutine, at times of the fake
// clock of a synctest bubble, and waits for them.
func TestRecorderWait(t *testing.T) {
	tests := []struct {
		name string
		// arrivals holds the time at which each message arrives.
		arrivals  []time.Duration
		n         int
		timeout   time.Duration
		wantErr   string
		wantN     int
		wantAfter time.Duration
	}{
		{
			name:      "the messages are there already",
			arrivals:  []time.Duration{0, 0},
			n:         2,
			timeout:   time.Minute,
			wantN:     2,
			wantAfter: 0,
		},
		{
			name:      "the messages arrive later",
			arrivals:  []time.Duration{time.Second, time.Minute},
			n:         2,
			timeout:   time.Hour,
			wantN:     2,
			wantAfter: time.Minute,
		},
		{
			name:      "more messages than n",
			arrivals:  []time.Duration{0, 0, 0},
			n:         2,
			timeout:   time.Minute,
			wantN:     3,
			wantAfter: 0,
		},
		{
			name:      "the context ends first",
			arrivals:  []time.Duration{time.Second},
			n:         2,
			timeout:   time.Minute,
			wantErr:   "smtptest: wait for messages: 1 of 2 arrived before the context ended: context deadline exceeded",
			wantAfter: time.Minute,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rec := &smtptest.Recorder{}

				go func() {
					start := time.Now()
					for i, at := range tc.arrivals {
						time.Sleep(at - time.Since(start))
						record(t, rec, fmt.Sprintf("sender%d@example.org", i))
					}
				}()
				synctest.Wait()

				ctx, cancel := context.WithTimeout(t.Context(), tc.timeout)
				defer cancel()

				start := time.Now()
				messages, err := rec.Wait(ctx, tc.n)

				if got := time.Since(start); got != tc.wantAfter {
					t.Errorf("Wait returned after %v, want %v", got, tc.wantAfter)
				}
				if tc.wantErr != "" {
					if err == nil || err.Error() != tc.wantErr {
						t.Fatalf("Wait: got %v, want %q", err, tc.wantErr)
					}
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("Wait: got %v, want an error that wraps %v", err, context.DeadlineExceeded)
					}
					return
				}
				if err != nil {
					t.Fatalf("Wait: %v", err)
				}
				if len(messages) != tc.wantN {
					t.Fatalf("Wait returned %d messages, want %d", len(messages), tc.wantN)
				}
				for i, m := range messages {
					if want := fmt.Sprintf("sender%d@example.org", i); m.Sender != want {
						t.Errorf("message %d: Sender %q, want %q", i, m.Sender, want)
					}
				}
			})
		})
	}
}

// record gives the Recorder one message from sender.
func record(t *testing.T, rec *smtptest.Recorder, sender string) {
	env := &smtpd.Envelope{
		Sender:     sender,
		Recipients: []string{"recipient@example.net"},
		Data:       io.NopCloser(strings.NewReader("Subject: test\r\n\r\nbody\r\n")),
	}
	if _, err := rec.Handler(context.Background(), smtpd.Peer{}, env); err != nil {
		t.Errorf("Handler: %v", err)
	}
}

func TestMessageParse(t *testing.T) {
	m := smtptest.Message{
		Sender: "sender@example.org",
		Data:   []byte("Subject: hello\r\nFrom: Sender <sender@example.org>\r\n\r\nThe body.\r\n"),
	}

	msg, err := m.Parse()
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := msg.Header.Get("Subject"); got != "hello" {
		t.Errorf("Subject: got %q, want %q", got, "hello")
	}
	if got := msg.Header.Get("From"); got != "Sender <sender@example.org>" {
		t.Errorf("From: got %q, want %q", got, "Sender <sender@example.org>")
	}

	body, err := io.ReadAll(msg.Body)
	if err != nil {
		t.Fatalf("read the body: %v", err)
	}
	if string(body) != "The body.\r\n" {
		t.Errorf("body: got %q, want %q", body, "The body.\r\n")
	}
}

func TestMessageParseMalformed(t *testing.T) {
	m := smtptest.Message{Sender: "sender@example.org", Data: []byte("no header here\r\n")}

	_, err := m.Parse()
	want := `smtptest: parse the message from <sender@example.org>: malformed header line: "no header here"`
	if err == nil || err.Error() != want {
		t.Errorf("Parse: got %v, want %q", err, want)
	}
}

// TestRecorderWaitMessageAndEndTogether covers a message that arrives at the
// same time as the end of the context, after Wait looked at the messages and
// before it waits. Both are then ready, and a select takes either at random.
// The message is there, so Wait returns it every time.
func TestRecorderWaitMessageAndEndTogether(t *testing.T) {
	for i := range 100 {
		rec := &smtptest.Recorder{}
		ctx := &arrivingContext{
			Context: context.Background(),
			arrive:  func() { record(t, rec, "sender@example.org") },
			done:    make(chan struct{}),
		}

		messages, err := rec.Wait(ctx, 1)
		if err != nil || len(messages) != 1 {
			t.Fatalf("try %d: Wait returned %d messages and %v, want the message that arrived", i+1, len(messages), err)
		}
	}
}

// arrivingContext ends at the first call of Done, and a message arrives at
// that moment. Wait calls Done after it looked at the messages, so the message
// arrives between that look and the wait.
type arrivingContext struct {
	context.Context
	arrive func()
	done   chan struct{}
	once   sync.Once
	ended  atomic.Bool
}

func (c *arrivingContext) Done() <-chan struct{} {
	c.once.Do(func() {
		c.arrive()
		c.ended.Store(true)
		close(c.done)
	})
	return c.done
}

func (c *arrivingContext) Err() error {
	if c.ended.Load() {
		return context.Canceled
	}
	return nil
}
