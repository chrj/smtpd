package smtpd_test

import (
	"errors"
	"io"
	"net/smtp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

// TestDATAEndsAtCRLFDotCRLFAlone verifies that a DATA message ends at
// <CRLF>.<CRLF> and at no other sequence. RFC 5321 section 4.1.1.4 gives that
// one sequence, and it names <LF>.<LF> as one that the server must not take.
//
// A server that ends the message early reads the rest of it as commands. A
// client behind a relay then writes a transaction of its own into the session
// of that relay. The relay never saw the sender of that transaction.
//
// Each case puts one sequence inside a message, and a transaction after it.
// The server must deliver one message, and the transaction must arrive as
// text in the body.
func TestDATAEndsAtCRLFDotCRLFAlone(t *testing.T) {
	t.Parallel()

	// The transaction that follows the sequence, as the client writes it and
	// as the handler reads it when it is text of the body.
	const (
		transaction     = "MAIL FROM:<smuggled@example.org>\r\nRCPT TO:<recipient@example.net>\r\nDATA\r\nsecond"
		transactionText = transaction + "\r\n"
	)

	tests := []struct {
		name string

		// sequence stands inside the message, where a client puts it to end
		// the message early.
		sequence string

		// want is the body that the handler reads.
		want string
	}{
		{
			name:     "LF dot LF",
			sequence: "\n.\n",
			want:     "Subject: outer\r\n\r\nfirst\n.\n" + transactionText,
		},
		{
			name:     "LF dot CRLF",
			sequence: "\n.\r\n",
			want:     "Subject: outer\r\n\r\nfirst\n.\r\n" + transactionText,
		},
		{
			// The dot stands first on a line, so it is the escape of RFC 5321
			// section 4.5.2, and the server takes it off.
			name:     "CRLF dot LF",
			sequence: "\r\n.\n",
			want:     "Subject: outer\r\n\r\nfirst\r\n\n" + transactionText,
		},
		{
			name:     "CR dot CR",
			sequence: "\r.\r",
			want:     "Subject: outer\r\n\r\nfirst\r.\r" + transactionText,
		},
		{
			name:     "CRLF dot CR",
			sequence: "\r\n.\r",
			want:     "Subject: outer\r\n\r\nfirst\r\n\r" + transactionText,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rec := &smtptest.Recorder{}
			ts := runserver(t, &smtpd.Server{Logger: testLogger(t), Handler: rec.Handler})

			c := dialRaw(t, ts.Addr)
			c.send("EHLO relay.example")
			c.send("MAIL FROM:<outer@example.org>")
			c.send("RCPT TO:<recipient@example.net>")
			if reply := c.send("DATA"); !strings.HasPrefix(reply, "354") {
				t.Fatalf("DATA = %q, want 354", reply)
			}

			// The message ends with a dot, and send adds the <CRLF> after it.
			message := "Subject: outer\r\n\r\nfirst" + tt.sequence + transaction + "\r\n."
			if reply := c.send("%s", message); !strings.HasPrefix(reply, "250") {
				t.Fatalf("end of message = %q, want 250", reply)
			}

			// A server that ran the transaction wrote the replies to it first,
			// and the client reads one of those in the place of the 221.
			if reply := c.send("QUIT"); !strings.HasPrefix(reply, "221") {
				t.Fatalf("QUIT = %q, want 221: the server read commands out of the message", reply)
			}

			messages := rec.Messages()
			if len(messages) != 1 {
				t.Fatalf("the server delivered %d messages, want 1", len(messages))
			}
			if got := messages[0].Sender; got != "outer@example.org" {
				t.Errorf("Sender = %q, want %q", got, "outer@example.org")
			}
			if got := string(messages[0].Data); got != tt.want {
				t.Errorf("body = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestDATAThatEndsWithBareLFGetsNoReply verifies what a client sees that ends
// its message with <LF>.<LF>. The server reads no end there, so it waits for
// one until Server.DataTimeout and then closes the connection. The handler
// reads an error in the place of the end, and the server delivers no message.
func TestDATAThatEndsWithBareLFGetsNoReply(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		rec := &smtptest.Recorder{}
		ts := runPipeServer(t, &smtpd.Server{
			DataTimeout: 30 * time.Second,
			Logger:      testLogger(t),
			Handler:     rec.Handler,
		})

		conn := dialPipe(t, ts)
		defer func() { _ = conn.Close() }()

		c, err := smtp.NewClient(conn, "localhost")
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		if err := c.Mail("sender@example.org"); err != nil {
			t.Fatalf("MAIL failed: %v", err)
		}
		if err := c.Rcpt("recipient@example.net"); err != nil {
			t.Fatalf("RCPT failed: %v", err)
		}
		if err := smtptest.Cmd(c.Text, 354, "DATA"); err != nil {
			t.Fatalf("DATA failed: %v", err)
		}

		start := time.Now()

		// Every line break of this message is a bare LF, and so is its end.
		if _, err := io.WriteString(conn, "body\n.\n"); err != nil {
			t.Fatalf("write failed: %v", err)
		}

		if _, _, err := c.Text.ReadResponse(250); !errors.Is(err, io.EOF) {
			t.Fatalf("read after the message = %v, want %v: the server must close without a reply", err, io.EOF)
		}
		if got := time.Since(start); got != 30*time.Second {
			t.Errorf("the server closed after %v, want 30s", got)
		}
		if got := len(rec.Messages()); got != 0 {
			t.Errorf("the server delivered %d messages, want 0", got)
		}
	})
}

// TestDATAOversizeThatTimesOutClosesWithoutAReply drives a message that is
// larger than Server.MaxMessageSize and that stops before its end. The drain
// of the rest of it times out, so the server cannot know how much of the
// message is still on the wire. It closes without a reply, as it does for a
// message that times out.
//
// A 552 there would renew the read deadline as it went out, and the reset
// after it would take the next line of the message as a command.
func TestDATAOversizeThatTimesOutClosesWithoutAReply(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		Logger:         testLogger(t),
		MaxMessageSize: 40,
		DataTimeout:    300 * time.Millisecond,
	})

	c := dialRaw(t, srv.Addr)
	c.send("EHLO client.example")
	c.send("MAIL FROM:<sender@example.org>")
	c.send("RCPT TO:<recipient@example.net>")
	if reply := c.send("DATA"); !strings.HasPrefix(reply, "354") {
		t.Fatalf("DATA reply = %q, want 354", reply)
	}
	c.write([]byte(strings.Repeat("x", 60) + "\r\n"))

	if line, err := c.br.ReadString('\n'); !errors.Is(err, io.EOF) {
		t.Errorf("the server wrote %q after the message timed out, want %v: it must close without a reply", line, io.EOF)
	}
}

// TestDATAGivesTheOctetsOfTheClient verifies that a handler reads the message
// as the client sent it, whichever command carried it.
func TestDATAGivesTheOctetsOfTheClient(t *testing.T) {
	t.Parallel()

	const want = "Subject: hello\r\n\r\na\r\r\nb\nc\rd\r\n"

	got := make(chan message, 2)
	srv := runserver(t, &smtpd.Server{Logger: testLogger(t), Handler: captureMessage(got)})
	c := dialRaw(t, srv.Addr)

	openTransaction(t, c, "MAIL FROM:<sender@example.org>")
	if reply := c.send("DATA"); !strings.HasPrefix(reply, "354") {
		t.Fatalf("DATA reply = %q, want 354", reply)
	}
	// The message ends with a dot, and send adds the <CRLF> after it.
	if reply := c.send("%s", want+"."); !strings.HasPrefix(reply, "250") {
		t.Fatalf("reply to the message = %q, want 250", reply)
	}
	if msg := <-got; msg.body != want || msg.readErr != nil {
		t.Errorf("DATA: got %q, %v, want %q", msg.body, msg.readErr, want)
	}

	openTransaction(t, c, "MAIL FROM:<sender@example.org>")
	if reply := bdat(t, c, want, true); !strings.HasPrefix(reply, "250") {
		t.Fatalf("BDAT reply = %q, want 250", reply)
	}
	if msg := <-got; msg.body != want || msg.readErr != nil {
		t.Errorf("BDAT: got %q, %v, want %q", msg.body, msg.readErr, want)
	}
}
