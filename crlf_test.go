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

func TestCRLFReader(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "an empty message", in: "", want: ""},
		{name: "lines with LF", in: "a\nb\n", want: "a\r\nb\r\n"},
		{name: "lines with CRLF", in: "a\r\nb\r\n", want: "a\r\nb\r\n"},
		{name: "empty lines", in: "\n\n\r\n\n", want: "\r\n\r\n\r\n\r\n"},
		{name: "a CR that stands alone", in: "a\rb\n", want: "a\rb\r\n"},
		{name: "a CR at the end", in: "a\r", want: "a\r"},
		{name: "two CR before an LF", in: "a\r\r\n", want: "a\r\r\n"},
		{name: "no line break at the end", in: "a\nb", want: "a\r\nb"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// iotest.TestReader reads in pieces of many sizes, so a line
			// break also falls between two reads.
			if err := iotest.TestReader(smtpd.NewCRLFReader(strings.NewReader(tt.in)), []byte(tt.want)); err != nil {
				t.Error(err)
			}
			if err := iotest.TestReader(smtpd.NewCRLFReader(iotest.OneByteReader(strings.NewReader(tt.in))), []byte(tt.want)); err != nil {
				t.Errorf("one octet at a time: %v", err)
			}
		})
	}
}

// TestCRLFReaderGivesTheError verifies that a message that broke off does not
// look whole.
func TestCRLFReaderGivesTheError(t *testing.T) {
	t.Parallel()

	broken := errors.New("the connection broke")
	r := smtpd.NewCRLFReader(io.MultiReader(strings.NewReader("a\n"), iotest.ErrReader(broken)))

	got, err := io.ReadAll(r)
	if string(got) != "a\r\n" || !errors.Is(err, broken) {
		t.Errorf("ReadAll() = %q, %v, want %q and the error of the source", got, err, "a\r\n")
	}
}

// TestCRLFReaderGivesOneFormForDATAAndBDAT verifies that a handler reads the
// same octets, whichever command carried the message.
func TestCRLFReaderGivesOneFormForDATAAndBDAT(t *testing.T) {
	t.Parallel()

	const msg = "Subject: hello\r\n\r\nbody\r\n"

	got := make(chan string, 2)
	srv := runserver(t, &smtpd.Server{
		Logger: testLogger(t),
		Handler: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			body, err := io.ReadAll(smtpd.NewCRLFReader(env.Data))
			got <- string(body)
			return ctx, err
		},
	})

	c := srv.Dial()
	for _, commands := range [][]string{
		{"DATA", msg + "."},
		{"BDAT 24 LAST\r\n" + strings.TrimSuffix(msg, "\r\n")},
	} {
		if err := c.Mail("sender@example.org"); err != nil {
			t.Fatal(err)
		}
		if err := c.Rcpt("recipient@example.net"); err != nil {
			t.Fatal(err)
		}
		for i, command := range commands {
			code := 250
			if i < len(commands)-1 {
				code = 354
			}
			if err := smtptest.Cmd(c.Text, code, "%s", command); err != nil {
				t.Fatalf("%q: %v", command, err)
			}
		}
		if body := <-got; body != msg {
			t.Errorf("%s: got %q, want %q", commands[0][:4], body, msg)
		}
	}
	if err := c.Quit(); err != nil {
		t.Errorf("QUIT failed: %v", err)
	}
}

// TestCRLFReaderOnBareCRBeforeALineBreak covers the octets that differ between
// the two commands. Envelope.Data gives CR CR LF of a DATA message as CR LF,
// which reads as a line break.
func TestCRLFReaderOnBareCRBeforeALineBreak(t *testing.T) {
	t.Parallel()

	got := make(chan string, 2)
	srv := runserver(t, &smtpd.Server{
		Logger: testLogger(t),
		Handler: func(ctx context.Context, _ smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			body, err := io.ReadAll(smtpd.NewCRLFReader(env.Data))
			got <- string(body)
			return ctx, err
		},
	})

	c := dialRaw(t, srv.Addr)

	openTransaction(t, c, "MAIL FROM:<sender@example.org>")
	if reply := c.send("DATA"); !strings.HasPrefix(reply, "354") {
		t.Fatalf("DATA reply = %q, want 354", reply)
	}
	if reply := c.send("a\r\r\nb\r\n."); !strings.HasPrefix(reply, "250") {
		t.Fatalf("reply to the message = %q, want 250", reply)
	}
	if body := <-got; body != "a\r\nb\r\n" {
		t.Errorf("DATA: got %q, want %q", body, "a\r\nb\r\n")
	}

	openTransaction(t, c, "MAIL FROM:<sender@example.org>")
	if reply := bdat(t, c, "a\r\r\nb\r\n", true); !strings.HasPrefix(reply, "250") {
		t.Fatalf("BDAT reply = %q, want 250", reply)
	}
	if body := <-got; body != "a\r\r\nb\r\n" {
		t.Errorf("BDAT: got %q, want %q", body, "a\r\r\nb\r\n")
	}
}
