package smtptest_test

import (
	"context"
	"fmt"
	"log"
	"net/smtp"
	"time"

	"github.com/chrj/smtpd/v2/smtptest"
)

// ExampleServer sends a message to a test server over STARTTLS and reads back
// what arrived. Dial gives a net/smtp client that already sent STARTTLS. A
// client of your own connects to srv.Addr and trusts srv.ClientTLSConfig().
func ExampleServer() {
	rec := &smtptest.Recorder{}
	srv := smtptest.NewSTARTTLSServer(rec.Handler)
	defer srv.Close()

	c := srv.Dial()

	if err := c.Mail("sender@example.org"); err != nil {
		log.Fatalf("MAIL FROM: %v", err)
	}
	if err := c.Rcpt("recipient@example.net"); err != nil {
		log.Fatalf("RCPT TO: %v", err)
	}

	w, err := c.Data()
	if err != nil {
		log.Fatalf("DATA: %v", err)
	}
	if _, err := fmt.Fprint(w, "Subject: hello\r\n\r\nThis is the email body\r\n"); err != nil {
		log.Fatalf("write the body: %v", err)
	}
	if err := w.Close(); err != nil {
		log.Fatalf("close the body: %v", err)
	}
	if err := c.Quit(); err != nil {
		log.Fatalf("QUIT: %v", err)
	}

	message := rec.Messages()[0]
	fmt.Println(message.Sender)
	fmt.Println(message.Recipients)
	fmt.Println(message.Peer.TLS != nil)

	// Output:
	// sender@example.org
	// [recipient@example.net]
	// true
}

// ExampleRecorder_Wait waits for a message that the client sends from a
// goroutine of its own, as a mail queue does, and reads its subject.
func ExampleRecorder_Wait() {
	rec := &smtptest.Recorder{}
	srv := smtptest.NewServer(rec.Handler)
	defer srv.Close()

	go func() {
		err := smtp.SendMail(srv.Addr, nil, "sender@example.org", []string{"recipient@example.net"},
			[]byte("Subject: hello\r\n\r\nThe body.\r\n"))
		if err != nil {
			log.Printf("send the message: %v", err)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	messages, err := rec.Wait(ctx, 1)
	if err != nil {
		log.Fatalf("wait for the message: %v", err)
	}

	msg, err := messages[0].Parse()
	if err != nil {
		log.Fatalf("parse the message: %v", err)
	}
	fmt.Println(msg.Header.Get("Subject"))

	// Output:
	// hello
}
