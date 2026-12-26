package smtptest_test

import (
	"errors"
	"math"
	"net/smtp"
	"net/textproto"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

// refusal is the reply of the faults in these tests.
var refusal = smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: "Injected refusal"}

// startInject starts a pipe server with faults. With tls, it offers STARTTLS,
// so that AUTH is possible.
func startInject(rec *smtptest.Recorder, tls bool, faults ...smtptest.Fault) *smtptest.Server {
	var h smtpd.Handler
	if rec != nil {
		h = rec.Handler
	}

	srv := smtptest.NewUnstartedPipeServer(h)
	srv.Config.Use(smtptest.Inject(faults...))
	if tls {
		srv.StartSTARTTLS()
	} else {
		srv.Start()
	}
	return srv
}

// replyCode returns the code of the SMTP reply in err, or 0 when err holds
// none.
func replyCode(err error) int {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return reply.Code
	}
	return 0
}

// sendMessage sends one message on c and returns the first error.
func sendMessage(c *smtp.Client, to string) error {
	if err := c.Mail("sender@example.org"); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte("Subject: test\r\n\r\nbody\r\n")); err != nil {
		return err
	}
	return w.Close()
}

// TestInjectReply puts a fault with a Reply at each phase. The client gets
// the reply of the fault at that phase, and the server delivers nothing.
func TestInjectReply(t *testing.T) {
	tests := []struct {
		name string
		at   smtptest.Phase
		tls  bool
		// run drives the client up to the phase and returns the error there.
		run func(t *testing.T, srv *smtptest.Server) error
	}{
		{
			name: "AtConnect",
			at:   smtptest.AtConnect,
			run: func(t *testing.T, srv *smtptest.Server) error {
				conn, err := srv.DialContext(t.Context(), "", "")
				if err != nil {
					t.Fatalf("DialContext: %v", err)
				}
				defer func() { _ = conn.Close() }()
				_, _, err = textproto.NewConn(conn).ReadResponse(220)
				return err
			},
		},
		{
			name: "AtHelo",
			at:   smtptest.AtHelo,
			run: func(t *testing.T, srv *smtptest.Server) error {
				c := srv.Dial()
				defer func() { _ = c.Close() }()
				return c.Hello("client.example.org")
			},
		},
		{
			name: "AtAuth",
			at:   smtptest.AtAuth,
			tls:  true,
			run: func(t *testing.T, srv *smtptest.Server) error {
				c := srv.Dial()
				defer func() { _ = c.Close() }()
				return c.Auth(smtp.PlainAuth("", "joe", "secret", srv.Host))
			},
		},
		{
			name: "AtMail",
			at:   smtptest.AtMail,
			run: func(t *testing.T, srv *smtptest.Server) error {
				c := srv.Dial()
				defer func() { _ = c.Close() }()
				return sendMessage(c, "recipient@example.net")
			},
		},
		{
			name: "AtRcpt",
			at:   smtptest.AtRcpt,
			run: func(t *testing.T, srv *smtptest.Server) error {
				c := srv.Dial()
				defer func() { _ = c.Close() }()
				return sendMessage(c, "recipient@example.net")
			},
		},
		{
			name: "AtData",
			at:   smtptest.AtData,
			run: func(t *testing.T, srv *smtptest.Server) error {
				c := srv.Dial()
				defer func() { _ = c.Close() }()
				return sendMessage(c, "recipient@example.net")
			},
		},
		{
			name: "AtMessage",
			at:   smtptest.AtMessage,
			run: func(t *testing.T, srv *smtptest.Server) error {
				c := srv.Dial()
				defer func() { _ = c.Close() }()
				return sendMessage(c, "recipient@example.net")
			},
		},
		{
			name: "AtQuit",
			at:   smtptest.AtQuit,
			run: func(t *testing.T, srv *smtptest.Server) error {
				c := srv.Dial()
				defer func() { _ = c.Close() }()
				return c.Quit()
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rec := &smtptest.Recorder{}
				srv := startInject(rec, tc.tls, smtptest.Fault{At: tc.at, Reply: refusal})
				defer srv.Close()

				err := tc.run(t, srv)

				if got := replyCode(err); got != 554 {
					t.Errorf("reply at %v: got %v, want 554", tc.at, err)
				}
				if got := len(rec.Messages()); got != 0 {
					t.Errorf("messages: got %d, want 0", got)
				}
			})
		})
	}
}

// TestInjectDelay puts a fault with a Delay alone at a phase. The reply at
// that phase comes after exactly the delay of the fake clock, and the message
// arrives. The delay is shorter than the 10 seconds that Dial waits for the
// greeting.
func TestInjectDelay(t *testing.T) {
	tests := []struct {
		name string
		at   smtptest.Phase
	}{
		{name: "AtConnect", at: smtptest.AtConnect},
		{name: "AtRcpt", at: smtptest.AtRcpt},
		{name: "AtData", at: smtptest.AtData},
		{name: "AtMessage", at: smtptest.AtMessage},
		{name: "AtQuit", at: smtptest.AtQuit},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rec := &smtptest.Recorder{}
				srv := startInject(rec, false, smtptest.Fault{At: tc.at, Delay: 5 * time.Second})
				defer srv.Close()

				start := time.Now()

				c := srv.Dial()
				if err := sendMessage(c, "recipient@example.net"); err != nil {
					t.Fatalf("send the message: %v", err)
				}
				if err := c.Quit(); err != nil {
					t.Fatalf("QUIT: %v", err)
				}

				if got := time.Since(start); got != 5*time.Second {
					t.Errorf("the session took %v, want 5s", got)
				}
				messages := rec.Messages()
				if len(messages) != 1 {
					t.Fatalf("messages: got %d, want 1", len(messages))
				}
				// The server gives a DATA message with LF line ends.
				if got := string(messages[0].Data); got != "Subject: test\r\n\r\nbody\r\n" {
					t.Errorf("the handler after the fault read %q, want the whole message", got)
				}
			})
		})
	}
}

// TestInjectTimes refuses the first two messages and takes the third, as a
// client that retries sees from a server with a temporary fault.
func TestInjectTimes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tempfail := smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 0}, Message: "Try again later"}

		rec := &smtptest.Recorder{}
		srv := startInject(rec, false, smtptest.Fault{At: smtptest.AtMessage, Reply: tempfail, Times: 2})
		defer srv.Close()

		var codes []int
		for range 3 {
			c := srv.Dial()
			codes = append(codes, replyCode(sendMessage(c, "recipient@example.net")))
			_ = c.Quit()
		}

		if want := []int{451, 451, 0}; !equalInts(codes, want) {
			t.Errorf("reply codes of the three tries: got %v, want %v (0 is no error)", codes, want)
		}
		if got := len(rec.Messages()); got != 1 {
			t.Errorf("messages: got %d, want 1", got)
		}
	})
}

// TestInjectAfter sends five messages on one connection, as a client that
// keeps its connection does, and checks which ones a fault refuses.
func TestInjectAfter(t *testing.T) {
	tempfail := smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 0}, Message: "Try again later"}

	tests := []struct {
		name  string
		fault smtptest.Fault
		// to holds the recipient of each message.
		to   []string
		want []int
	}{
		{
			name:  "After alone",
			fault: smtptest.Fault{At: smtptest.AtMessage, Reply: tempfail, After: 2},
			to:    []string{"a@example.net", "a@example.net", "a@example.net", "a@example.net", "a@example.net"},
			want:  []int{0, 0, 451, 451, 451},
		},
		{
			name:  "After and Times",
			fault: smtptest.Fault{At: smtptest.AtMessage, Reply: tempfail, After: 2, Times: 1},
			to:    []string{"a@example.net", "a@example.net", "a@example.net", "a@example.net", "a@example.net"},
			want:  []int{0, 0, 451, 0, 0},
		},
		{
			name:  "Times alone",
			fault: smtptest.Fault{At: smtptest.AtMessage, Reply: tempfail, Times: 2},
			to:    []string{"a@example.net", "a@example.net", "a@example.net", "a@example.net", "a@example.net"},
			want:  []int{451, 451, 0, 0, 0},
		},
		{
			// After+Times does not fit in an int, and the fault still applies
			// from the third try on.
			name:  "After with the largest Times",
			fault: smtptest.Fault{At: smtptest.AtMessage, Reply: tempfail, After: 2, Times: math.MaxInt},
			to:    []string{"a@example.net", "a@example.net", "a@example.net", "a@example.net", "a@example.net"},
			want:  []int{0, 0, 451, 451, 451},
		},
		{
			// Only the tries for the address count. If the two tries for a
			// counted, the fourth try would get the refusal.
			name:  "After with Addr",
			fault: smtptest.Fault{At: smtptest.AtRcpt, Addr: "b@example.net", Reply: refusal, After: 2},
			to:    []string{"b@example.net", "a@example.net", "a@example.net", "b@example.net", "b@example.net"},
			want:  []int{0, 0, 0, 0, 554},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := startInject(nil, false, tc.fault)
				defer srv.Close()

				c := srv.Dial()
				defer func() { _ = c.Close() }()

				var got []int
				for _, to := range tc.to {
					// An error without an SMTP reply is a fault of the test,
					// and not a refusal of the server.
					err := sendMessage(c, to)
					code := replyCode(err)
					if err != nil && code == 0 {
						t.Fatalf("send to %s: %v, want an SMTP reply or no error", to, err)
					}
					got = append(got, code)
					if err := c.Reset(); err != nil {
						t.Fatalf("RSET: %v", err)
					}
				}

				if !equalInts(got, tc.want) {
					t.Errorf("reply codes: got %v, want %v (0 is no error)", got, tc.want)
				}
			})
		})
	}
}

// TestInjectAfterAcrossConnections sends one message on each of three
// connections. After counts over all the sessions of the server, as Times
// does, so a new connection does not start the count again: only the second
// message gets the refusal.
func TestInjectAfterAcrossConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tempfail := smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 0}, Message: "Try again later"}

		srv := startInject(nil, false, smtptest.Fault{At: smtptest.AtMessage, Reply: tempfail, After: 1, Times: 1})
		defer srv.Close()

		var got []int
		for range 3 {
			c := srv.Dial()
			err := sendMessage(c, "recipient@example.net")
			_ = c.Quit()

			code := replyCode(err)
			if err != nil && code == 0 {
				t.Fatalf("send: %v, want an SMTP reply or no error", err)
			}
			got = append(got, code)
		}

		if want := []int{0, 451, 0}; !equalInts(got, want) {
			t.Errorf("reply codes of the three connections: got %v, want %v (0 is no error)", got, want)
		}
	})
}

// TestInjectAfterCountsTheTriesThatReachTheFault puts two faults at one
// phase. The first refuses the first message. That try does not reach the
// second fault, so it does not count for the After of the second one: the
// second message passes, and the third gets the refusal of the second fault.
func TestInjectAfterCountsTheTriesThatReachTheFault(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tempfail := smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 3, 0}, Message: "Try again later"}

		srv := startInject(nil, false,
			smtptest.Fault{At: smtptest.AtMessage, Reply: tempfail, Times: 1},
			smtptest.Fault{At: smtptest.AtMessage, Reply: refusal, After: 1},
		)
		defer srv.Close()

		c := srv.Dial()
		defer func() { _ = c.Close() }()

		var got []int
		for range 3 {
			err := sendMessage(c, "recipient@example.net")
			code := replyCode(err)
			if err != nil && code == 0 {
				t.Fatalf("send: %v, want an SMTP reply or no error", err)
			}
			got = append(got, code)
			if err := c.Reset(); err != nil {
				t.Fatalf("RSET: %v", err)
			}
		}

		if want := []int{451, 0, 554}; !equalInts(got, want) {
			t.Errorf("reply codes: got %v, want %v (0 is no error)", got, want)
		}
	})
}

// TestInjectAddr refuses one recipient and takes another one on the same
// message.
func TestInjectAddr(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &smtptest.Recorder{}
		srv := startInject(rec, false, smtptest.Fault{At: smtptest.AtRcpt, Addr: "unknown@example.net", Reply: refusal})
		defer srv.Close()

		c := srv.Dial()
		defer func() { _ = c.Close() }()

		if err := c.Mail("sender@example.org"); err != nil {
			t.Fatalf("MAIL FROM: %v", err)
		}
		if got := replyCode(c.Rcpt("unknown@example.net")); got != 554 {
			t.Errorf("RCPT TO <unknown@example.net>: got code %d, want 554", got)
		}
		if err := c.Rcpt("known@example.net"); err != nil {
			t.Errorf("RCPT TO <known@example.net>: %v", err)
		}
	})
}

// TestInjectCloseEndsADelay closes the server while a fault waits for an hour.
// The delay ends with the session, so Close does not wait for the hour.
func TestInjectCloseEndsADelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := startInject(nil, false, smtptest.Fault{At: smtptest.AtRcpt, Delay: time.Hour})

		c := srv.Dial()
		defer func() { _ = c.Close() }()
		if err := c.Mail("sender@example.org"); err != nil {
			t.Fatalf("MAIL FROM: %v", err)
		}

		done := make(chan error, 1)
		go func() { done <- c.Rcpt("recipient@example.net") }()
		synctest.Wait()

		start := time.Now()
		srv.Close()

		if got := time.Since(start); got >= time.Hour {
			t.Errorf("Close took %v, want less than the delay of 1h0m0s", got)
		}
		if err := <-done; err == nil {
			t.Error("RCPT TO: got no error, want the end of the session")
		}
	})
}

// TestInjectPanics covers the faults that Inject cannot apply.
func TestInjectPanics(t *testing.T) {
	tests := []struct {
		name  string
		fault smtptest.Fault
		want  string
	}{
		{
			name:  "no phase",
			fault: smtptest.Fault{Reply: refusal},
			want:  "smtptest: Inject: fault 0: field At is Phase(0), want a phase from AtConnect to AtQuit",
		},
		{
			name:  "Addr at a phase without an address",
			fault: smtptest.Fault{At: smtptest.AtData, Addr: "unknown@example.net"},
			want:  "smtptest: Inject: fault 0: field Addr applies only at AtMail and AtRcpt, not at AtData",
		},
		{
			name:  "a negative Delay",
			fault: smtptest.Fault{At: smtptest.AtRcpt, Delay: -time.Second},
			want:  "smtptest: Inject: fault 0: field Delay is -1s, want zero or more",
		},
		{
			name:  "a negative Times",
			fault: smtptest.Fault{At: smtptest.AtRcpt, Times: -1},
			want:  "smtptest: Inject: fault 0: field Times is -1, want zero or more",
		},
		{
			name:  "a negative After",
			fault: smtptest.Fault{At: smtptest.AtRcpt, After: -1},
			want:  "smtptest: Inject: fault 0: field After is -1, want zero or more",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := injectPanic(tc.fault); got != tc.want {
				t.Errorf("panic: got %v, want %q", got, tc.want)
			}
		})
	}
}

// injectPanic returns the panic value of Inject, or nil.
func injectPanic(f smtptest.Fault) (value any) {
	defer func() { value = recover() }()

	smtptest.Inject(f)
	return nil
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
