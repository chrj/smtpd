package smtpd_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

func TestSMTP(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		Logger: testLogger(t),
	})

	c := srv.Dial()

	if err := smtptest.Cmd(c.Text, 250, "HELO localhost"); err != nil {
		t.Fatalf("HELO failed: %v", err)
	}

	if supported, _ := c.Extension("AUTH"); supported {
		t.Fatal("AUTH supported before TLS")
	}

	if supported, _ := c.Extension("8BITMIME"); !supported {
		t.Fatal("8BITMIME not supported")
	}

	if supported, _ := c.Extension("STARTTLS"); supported {
		t.Fatal("STARTTLS supported")
	}

	if err := c.Mail("sender@example.org"); err != nil {
		t.Fatalf("Mail failed: %v", err)
	}

	if err := c.Rcpt("recipient@example.net"); err != nil {
		t.Fatalf("Rcpt failed: %v", err)
	}

	if err := c.Rcpt("recipient2@example.net"); err != nil {
		t.Fatalf("Rcpt2 failed: %v", err)
	}

	wc, err := c.Data()
	if err != nil {
		t.Fatalf("Data failed: %v", err)
	}

	_, err = fmt.Fprintf(wc, "This is the email body")
	if err != nil {
		t.Fatalf("Data body failed: %v", err)
	}

	err = wc.Close()
	if err != nil {
		t.Fatalf("Data close failed: %v", err)
	}

	if err := c.Reset(); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}

	// A server without a Verify hook verifies nothing, and RFC 5321 section
	// 7.3 gives 252 for that.
	if err := smtptest.Cmd(c.Text, 252, "VRFY foobar@example.net"); err != nil {
		t.Fatalf("VRFY failed: %v", err)
	}

	if err := smtptest.Cmd(c.Text, 250, "NOOP"); err != nil {
		t.Fatalf("NOOP failed: %v", err)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit failed: %v", err)
	}
}

func TestListenAndServe(t *testing.T) {
	t.Parallel()

	// Stop a running server so that ListenAndServe gets a free address. The
	// second Close from the cleanup of runserver does nothing.
	ts := runserver(t, &smtpd.Server{})
	addr := ts.Addr
	ts.Close()

	server := &smtpd.Server{
		Logger: testLogger(t),
	}

	go func() {
		_ = server.ListenAndServe(addr)
	}()

	// ListenAndServe runs net.Listen in the goroutine above, so we can't
	// assume the socket is open the instant we return. Poll Dial until the
	// server is accepting or the deadline expires.
	c, err := dialUntilReady(addr, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit failed: %v", err)
	}
}

func dialUntilReady(addr string, timeout time.Duration) (*smtp.Client, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		c, err := smtp.Dial(addr)
		if err == nil {
			return c, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSTARTTLS(t *testing.T) {
	t.Parallel()

	srv := runsslserver(t, &smtpd.Server{
		Logger: testLogger(t),
	}, acceptAuth())

	// This test reads the state before and after the upgrade, so it opens a
	// plain connection instead of the one from Dial.
	c, err := smtp.Dial(srv.Addr)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}

	if supported, _ := c.Extension("AUTH"); supported {
		t.Fatal("AUTH supported before TLS")
	}

	if err := c.StartTLS(srv.ClientTLSConfig()); err != nil {
		t.Fatalf("STARTTLS failed: %v", err)
	}

	if err := c.StartTLS(srv.ClientTLSConfig()); err == nil {
		t.Fatal("STARTTLS worked twice")
	}

	if supported, _ := c.Extension("AUTH"); !supported {
		t.Fatal("AUTH not supported after TLS")
	}

	if _, mechs := c.Extension("AUTH"); !strings.Contains(mechs, "PLAIN") {
		t.Fatal("PLAIN AUTH not supported after TLS")
	}

	if _, mechs := c.Extension("AUTH"); !strings.Contains(mechs, "LOGIN") {
		t.Fatal("LOGIN AUTH not supported after TLS")
	}

	if err := c.Auth(smtp.PlainAuth("foo", "foo", "bar", srv.Host)); err != nil {
		t.Fatalf("Auth failed: %v", err)
	}

	if err := c.Mail("sender@example.org"); err != nil {
		t.Fatalf("Mail failed: %v", err)
	}

	if err := c.Rcpt("recipient@example.net"); err != nil {
		t.Fatalf("Rcpt failed: %v", err)
	}

	if err := c.Rcpt("recipient2@example.net"); err != nil {
		t.Fatalf("Rcpt2 failed: %v", err)
	}

	wc, err := c.Data()
	if err != nil {
		t.Fatalf("Data failed: %v", err)
	}

	_, err = fmt.Fprintf(wc, "This is the email body")
	if err != nil {
		t.Fatalf("Data body failed: %v", err)
	}

	err = wc.Close()
	if err != nil {
		t.Fatalf("Data close failed: %v", err)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit failed: %v", err)
	}
}

func TestConnectionCheck(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		Logger: testLogger(t),
	}, rejectConnSMTPErr())

	if _, err := smtp.Dial(srv.Addr); err == nil {
		t.Fatal("Dial succeeded despite ConnectionCheck")
	}

}

func TestConnectionCheckSimpleError(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		Logger: testLogger(t),
	}, rejectConnPlainErr())

	if _, err := smtp.Dial(srv.Addr); err == nil {
		t.Fatal("Dial succeeded despite ConnectionCheck")
	}

}

func TestHELOCheck(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		Logger: testLogger(t),
	}, heloAssert(t))

	c := srv.Dial()

	if err := c.Hello("foobar.local"); err == nil {
		t.Fatal("Unexpected HELO success")
	}

}

func TestSenderCheck(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		Logger: testLogger(t),
	}, rejectSender())

	c := srv.Dial()

	if err := c.Mail("sender@example.org"); err == nil {
		t.Fatal("Unexpected MAIL success")
	}

}

func TestRecipientCheck(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		Logger: testLogger(t),
	}, rejectRecipient())

	c := srv.Dial()

	if err := c.Mail("sender@example.org"); err != nil {
		t.Fatalf("Mail failed: %v", err)
	}

	if err := c.Rcpt("recipient@example.net"); err == nil {
		t.Fatal("Unexpected RCPT success")
	}

}

func TestMAILFromWithESMTPParams(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{Logger: testLogger(t)})

	c := srv.Dial()

	if err := smtptest.Cmd(c.Text, 250, "EHLO localhost"); err != nil {
		t.Fatalf("EHLO failed: %v", err)
	}
	if err := smtptest.Cmd(c.Text, 250, "MAIL FROM:<sender@example.org> SIZE=123 BODY=8BITMIME AUTH=<>"); err != nil {
		t.Fatalf("MAIL with ESMTP params failed: %v", err)
	}
	if err := c.Quit(); err != nil {
		t.Fatalf("Quit failed: %v", err)
	}
}

func TestMAILFromRejectsOversizeDeclaration(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		Logger:         testLogger(t),
		MaxMessageSize: 32,
	})

	c := srv.Dial()

	if err := smtptest.Cmd(c.Text, 250, "EHLO localhost"); err != nil {
		t.Fatalf("EHLO failed: %v", err)
	}
	if err := smtptest.Cmd(c.Text, 552, "MAIL FROM:<sender@example.org> SIZE=33"); err != nil {
		t.Fatalf("MAIL with oversize SIZE didn't 552: %v", err)
	}
	_ = c.Quit()
}

func TestMAILFromRejectsUnknownESMTPParam(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{Logger: testLogger(t)})

	c := srv.Dial()

	if err := smtptest.Cmd(c.Text, 250, "EHLO localhost"); err != nil {
		t.Fatalf("EHLO failed: %v", err)
	}
	if err := smtptest.Cmd(c.Text, 555, "MAIL FROM:<sender@example.org> FROB=1"); err != nil {
		t.Fatalf("MAIL with unknown param didn't 555: %v", err)
	}
	_ = c.Quit()
}

func TestMAILFromRejectsParamsWithoutEHLO(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{Logger: testLogger(t)})

	c := srv.Dial()

	if err := smtptest.Cmd(c.Text, 250, "HELO localhost"); err != nil {
		t.Fatalf("HELO failed: %v", err)
	}
	if err := smtptest.Cmd(c.Text, 555, "MAIL FROM:<sender@example.org> SIZE=1"); err != nil {
		t.Fatalf("MAIL with params after HELO didn't 555: %v", err)
	}
	_ = c.Quit()
}

// senderInRecipient returns a Middleware whose CheckRecipient verifies that
// SenderFromContext returns the MAIL FROM address, and that it is cleared
// after RSET. The recorded "want" values are read through the returned
// pointer so individual subtests can mutate them.
type senderInRecipientWants struct {
	wantSender     string
	wantSenderSeen bool
}

func senderInRecipient(t *testing.T, want *senderInRecipientWants) smtpd.Middleware {
	return smtpd.Middleware{
		CheckRecipient: func(ctx context.Context, _ smtpd.Peer, _ string) (context.Context, error) {
			t.Helper()
			got, ok := smtpd.SenderFromContext(ctx)
			if ok != want.wantSenderSeen {
				t.Errorf("SenderFromContext ok = %v, want %v", ok, want.wantSenderSeen)
			}
			if got != want.wantSender {
				t.Errorf("SenderFromContext = %q, want %q", got, want.wantSender)
			}
			return ctx, nil
		},
	}
}

// resetRecord accumulates Reset-hook invocations from the server goroutine.
// The mutex is required: tests observe Count() concurrently with the server
// writing to it.
type resetRecord struct {
	mu    sync.Mutex
	count int
}

func (r *resetRecord) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

// resetCounter returns a Middleware whose Reset hook bumps r on each call.
func resetCounter(r *resetRecord) smtpd.Middleware {
	return smtpd.Middleware{
		Reset: func(ctx context.Context, _ smtpd.Peer) context.Context {
			r.mu.Lock()
			r.count++
			r.mu.Unlock()
			return ctx
		},
	}
}

// disconnectRecord accumulates Disconnect-hook invocations. Snapshot returns
// both fields under a single lock so callers see a consistent pair.
type disconnectRecord struct {
	mu      sync.Mutex
	count   int
	lastErr error
}

func (r *disconnectRecord) Snapshot() (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count, r.lastErr
}

// disconnectCounter returns a Middleware whose Disconnect hook bumps r.count
// on each call. A non-nil err is recorded into r.lastErr; nil-err calls
// leave r.lastErr untouched.
func disconnectCounter(r *disconnectRecord) smtpd.Middleware {
	return smtpd.Middleware{
		Disconnect: func(_ context.Context, _ smtpd.Peer, err error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.count++
			if err != nil {
				r.lastErr = err
			}
		},
	}
}

// waitDisconnect polls r until the first Disconnect call is observed or the
// timeout elapses, then returns a consistent snapshot.
func waitDisconnect(r *disconnectRecord, timeout time.Duration) (int, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		count, lastErr := r.Snapshot()
		if count > 0 {
			return count, lastErr
		}
		time.Sleep(5 * time.Millisecond)
	}
	return r.Snapshot()
}

func TestResetHook(t *testing.T) {
	t.Parallel()

	var rec resetRecord
	srv := runserver(t, &smtpd.Server{Logger: testLogger(t)}, resetCounter(&rec))

	c := srv.Dial()
	// Explicit RSET.
	if err := c.Reset(); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	// Transaction that ends in DATA - implicit reset after delivery.
	if err := c.Mail("a@example.org"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("b@example.net"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("hello\r\n"))
	_ = w.Close()
	_ = c.Quit()

	// Expect at least one reset from RSET plus one implicit after DATA.
	// HELO/EHLO also fire reset, so exact count is noisy - just require >=2.
	if got := rec.Count(); got < 2 {
		t.Fatalf("expected >= 2 Reset calls, got %d", got)
	}
}

func TestDisconnectHook(t *testing.T) {
	t.Parallel()

	var rec disconnectRecord
	srv := runserver(t, &smtpd.Server{Logger: testLogger(t)}, disconnectCounter(&rec))

	c := srv.Dial()
	_ = c.Quit()

	count, lastErr := waitDisconnect(&rec, time.Second)
	if count != 1 {
		t.Fatalf("expected exactly 1 Disconnect call, got %d", count)
	}
	if lastErr != nil {
		t.Fatalf("expected nil Disconnect err on clean QUIT, got %v", lastErr)
	}
}

// TestDisconnectHookAbruptClose verifies the hook still fires when the client
// drops the TCP connection without sending QUIT. The server's session.serve
// loop defers close regardless of how the scanner exits. A cooperative FIN
// from the client reaches the server as EOF, so err should be nil.
func TestDisconnectHookAbruptClose(t *testing.T) {
	t.Parallel()

	var rec disconnectRecord
	srv := runserver(t, &smtpd.Server{Logger: testLogger(t)}, disconnectCounter(&rec))

	conn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	// Read the 220 banner so we know the session is established, then slam
	// the connection shut without any SMTP exchange.
	buf := make([]byte, 256)
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("reading banner failed: %v", err)
	}
	_ = conn.Close()

	count, lastErr := waitDisconnect(&rec, time.Second)
	if count != 1 {
		t.Fatalf("expected exactly 1 Disconnect call, got %d", count)
	}
	if lastErr != nil {
		t.Fatalf("expected nil Disconnect err on cooperative close, got %v", lastErr)
	}
}

// TestDisconnectHookImplicitTLSHandshakeFail dials a tls.NewListener-wrapped
// server with plain TCP so the handshake of the session fails. The session
// must close and Disconnect must fire with a non-nil err describing the
// handshake failure.
func TestDisconnectHookImplicitTLSHandshakeFail(t *testing.T) {
	var rec disconnectRecord
	srv := runImplicitTLSServer(t, &smtpd.Server{Logger: testLogger(t)}, disconnectCounter(&rec))

	conn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	// Send bytes that are not a TLS ClientHello. The server's HandshakeContext
	// reads them and fails, and the session ends with that error.
	_, _ = conn.Write([]byte("HELO not-a-client-hello\r\n"))
	_ = conn.Close()

	count, lastErr := waitDisconnect(&rec, 2*time.Second)
	if count != 1 {
		t.Fatalf("expected exactly 1 Disconnect call, got %d", count)
	}
	if lastErr == nil {
		t.Fatal("expected non-nil Disconnect err for failed implicit-TLS handshake")
	}
}

// TestDisconnectHookSTARTTLSHandshakeFail dials a STARTTLS-capable server,
// asks for STARTTLS, and then sends non-TLS bytes. The server's
// HandshakeContext must fail, close the session, and fire Disconnect with
// the handshake error.
func TestDisconnectHookSTARTTLSHandshakeFail(t *testing.T) {
	var rec disconnectRecord
	srv := runsslserver(t, &smtpd.Server{Logger: testLogger(t)}, disconnectCounter(&rec))

	// Dial would upgrade the connection, and this test drives STARTTLS
	// itself, so it opens a plain connection.
	c, err := smtp.Dial(srv.Addr)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	if err := c.Hello("localhost"); err != nil {
		t.Fatalf("HELO failed: %v", err)
	}
	// Ask for STARTTLS and get the 220 go-ahead.
	if err := smtptest.Cmd(c.Text, 220, "STARTTLS"); err != nil {
		t.Fatalf("STARTTLS failed: %v", err)
	}
	// Send garbage where a TLS ClientHello is expected.
	_, _ = c.Text.W.WriteString("foobar\r\n")
	_ = c.Text.W.Flush()
	_ = c.Close()

	count, lastErr := waitDisconnect(&rec, 2*time.Second)
	if count != 1 {
		t.Fatalf("expected exactly 1 Disconnect call, got %d", count)
	}
	if lastErr == nil {
		t.Fatal("expected non-nil Disconnect err for failed STARTTLS handshake")
	}
}

// TestDisconnectHookDataInterrupted dials a server, starts a DATA transfer,
// and slams the connection shut before sending the terminating "\r\n.\r\n".
// The server's DATA reader should surface ErrUnexpectedEOF, which must
// propagate to Disconnect.
func TestDisconnectHookDataInterrupted(t *testing.T) {
	var rec disconnectRecord
	readErr := make(chan error, 1)
	srv := runserver(t,
		&smtpd.Server{Logger: testLogger(t)},
		smtpd.Middleware{Handler: interruptServe(readErr)},
		disconnectCounter(&rec),
	)

	conn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	tp := textproto.NewConn(conn)
	if _, _, err := tp.ReadResponse(220); err != nil {
		t.Fatalf("banner: %v", err)
	}
	if err := smtptest.Cmd(tp, 250, "HELO localhost"); err != nil {
		t.Fatalf("HELO: %v", err)
	}
	if err := smtptest.Cmd(tp, 250, "MAIL FROM:<a@example.org>"); err != nil {
		t.Fatalf("MAIL: %v", err)
	}
	if err := smtptest.Cmd(tp, 250, "RCPT TO:<b@example.net>"); err != nil {
		t.Fatalf("RCPT: %v", err)
	}
	if err := smtptest.Cmd(tp, 354, "DATA"); err != nil {
		t.Fatalf("DATA: %v", err)
	}
	// Partial body, then close without the terminating ".\r\n".
	_, _ = conn.Write([]byte("Subject: hi\r\nhalf"))
	_ = conn.Close()

	// Wait for the handler's ReadAll to surface an error.
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("expected non-nil ReadAll error after interrupted DATA")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler didn't return")
	}

	count, lastErr := waitDisconnect(&rec, 2*time.Second)
	if count != 1 {
		t.Fatalf("expected exactly 1 Disconnect call, got %d", count)
	}
	if lastErr == nil {
		t.Fatal("expected non-nil Disconnect err for interrupted DATA")
	}
}

func TestSenderInContext(t *testing.T) {
	t.Parallel()

	wants := &senderInRecipientWants{wantSender: "sender@example.org", wantSenderSeen: true}
	srv := runserver(t, &smtpd.Server{Logger: testLogger(t)}, senderInRecipient(t, wants))

	c := srv.Dial()
	if err := c.Mail("sender@example.org"); err != nil {
		t.Fatalf("Mail failed: %v", err)
	}
	if err := c.Rcpt("a@example.net"); err != nil {
		t.Fatalf("Rcpt failed: %v", err)
	}

	// RSET clears the sender; next RCPT should see no sender. But RCPT
	// without prior MAIL is rejected at the protocol level, so instead issue
	// another MAIL FROM after RSET to confirm the sender is restored fresh.
	if err := c.Reset(); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	wants.wantSender = "other@example.org"
	if err := c.Mail("other@example.org"); err != nil {
		t.Fatalf("Mail failed: %v", err)
	}
	if err := c.Rcpt("b@example.net"); err != nil {
		t.Fatalf("Rcpt failed: %v", err)
	}
	_ = c.Quit()
}

func TestMaxConnections(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		MaxConnections: 1,
		Logger:         testLogger(t),
	})

	c1, err := smtp.Dial(srv.Addr)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}

	_, err = smtp.Dial(srv.Addr)
	if err == nil {
		t.Fatal("Dial succeeded despite MaxConnections = 1")
	}

	_ = c1.Close()
}

func TestNoMaxConnections(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		MaxConnections: -1,
		Logger:         testLogger(t),
	})

	c1, err := smtp.Dial(srv.Addr)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}

	_ = c1.Close()
}

func TestMaxRecipients(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		MaxRecipients: 1,
		Logger:        testLogger(t),
	})

	c := srv.Dial()

	if err := c.Mail("sender@example.org"); err != nil {
		t.Fatalf("MAIL failed: %v", err)
	}

	if err := c.Rcpt("recipient@example.net"); err != nil {
		t.Fatalf("RCPT failed: %v", err)
	}

	if err := c.Rcpt("recipient@example.net"); err == nil {
		t.Fatal("RCPT succeeded despite MaxRecipients = 1")
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("QUIT failed: %v", err)
	}

}

// TestMaxCommands verifies that a session takes MaxCommands commands, and
// that the command after them gets 421 and ends the session. The command
// over the limit does not run.
func TestMaxCommands(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{Logger: testLogger(t), MaxCommands: 3})

	c := dialRaw(t, srv.Addr)
	for i, cmd := range []string{"EHLO client.example", "NOOP", "NOOP"} {
		if reply := c.send("%s", cmd); !strings.HasPrefix(reply, "250") {
			t.Fatalf("command %d, %s = %q, want 250", i+1, cmd, reply)
		}
	}

	if reply, want := c.send("NOOP"), "421 4.7.0 Too many commands, closing the connection"; reply != want {
		t.Fatalf("the command over the limit = %q, want %q", reply, want)
	}
	// The server closed the connection: the read gives EOF and no bytes. A
	// read deadline that runs out gives an error as well, and it would mean
	// a session that is still open.
	if line, err := c.br.ReadString('\n'); line != "" || !errors.Is(err, io.EOF) {
		t.Errorf("the read after the 421 = %q, %v, want %v: the session must be over", line, err, io.EOF)
	}
}

func TestInterruptedDATA(t *testing.T) {
	t.Parallel()

	// With streaming DATA, the handler is invoked as soon as the dot-stream
	// starts, but reading to EOF on an interrupted connection must fail -
	// otherwise the server would commit partial messages.
	readErr := make(chan error, 1)
	srv := runserver(t, &smtpd.Server{
		Logger:  testLogger(t),
		Handler: interruptServe(readErr),
	})

	c := srv.Dial()

	if err := c.Mail("sender@example.org"); err != nil {
		t.Fatalf("MAIL failed: %v", err)
	}

	if err := c.Rcpt("recipient@example.net"); err != nil {
		t.Fatalf("RCPT failed: %v", err)
	}

	wc, err := c.Data()
	if err != nil {
		t.Fatalf("Data failed: %v", err)
	}

	_, err = fmt.Fprintf(wc, "This is the email body")
	if err != nil {
		t.Fatalf("Data body failed: %v", err)
	}

	_ = c.Close()

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("Accepted DATA despite disconnection")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Handler never observed interrupted DATA")
	}
}

// TestTimeoutClose verifies that the read timeout closes an idle session and
// that the closed session releases its slot in MaxConnections.
func TestTimeoutClose(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ts := runPipeServer(t, &smtpd.Server{
			MaxConnections: 1,
			ReadTimeout:    time.Second,
			WriteTimeout:   time.Second,
			Logger:         testLogger(t),
		})

		c1, err := smtp.NewClient(dialPipe(t, ts), "localhost")
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		// Idle past ReadTimeout, so the server closes the first session.
		time.Sleep(time.Second * 2)
		synctest.Wait()

		c2, err := smtp.NewClient(dialPipe(t, ts), "localhost")
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		if err := c1.Mail("sender@example.org"); err == nil {
			t.Fatal("MAIL succeeded despite being timed out.")
		}

		if err := c2.Mail("sender@example.org"); err != nil {
			t.Fatalf("MAIL failed: %v", err)
		}

		if err := c2.Quit(); err != nil {
			t.Fatalf("Quit failed: %v", err)
		}

		_ = c2.Close()
	})
}

// TestTLSTimeout verifies that every command refreshes the read deadline on a
// TLS session. The session outlives ReadTimeout because no single gap between
// two commands reaches it.
func TestTLSTimeout(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ts := runPipeSTARTTLSServer(t, &smtpd.Server{
			ReadTimeout:  time.Second * 2,
			WriteTimeout: time.Second * 2,
			Logger:       testLogger(t),
		})

		conn := dialPipe(t, ts)
		defer func() { _ = conn.Close() }()

		c, err := smtp.NewClient(conn, "localhost")
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		// The session below runs on a TLS connection.
		if err := c.StartTLS(ts.ClientTLSConfig()); err != nil {
			t.Fatalf("STARTTLS failed: %v", err)
		}

		time.Sleep(time.Second)

		if err := c.Mail("sender@example.org"); err != nil {
			t.Fatalf("MAIL failed: %v", err)
		}

		time.Sleep(time.Second)

		if err := c.Rcpt("recipient@example.net"); err != nil {
			t.Fatalf("RCPT failed: %v", err)
		}

		time.Sleep(time.Second)

		if err := c.Rcpt("recipient@example.net"); err != nil {
			t.Fatalf("RCPT failed: %v", err)
		}

		time.Sleep(time.Second)

		if err := c.Quit(); err != nil {
			t.Fatalf("QUIT failed: %v", err)
		}
	})
}

func TestLongLine(t *testing.T) {
	t.Parallel()

	srv := runserver(t, &smtpd.Server{
		Logger: testLogger(t),
	})

	c := srv.Dial()

	if err := c.Mail(fmt.Sprintf("%s@example.org", strings.Repeat("x", 65*1024))); err == nil {
		t.Fatalf("MAIL failed: %v", err)
	}

	// The server closes the connection after "500 Line too long",
	// so subsequent commands are expected to fail.
	if err := c.Quit(); err == nil {
		t.Fatalf("expected Quit to fail after too-long line")
	}

}

func TestTLSListener(t *testing.T) {
	t.Parallel()

	srv := runImplicitTLSServer(t, &smtpd.Server{Logger: testLogger(t)}, tlsAuthAssert(t))

	c := srv.Dial()

	if err := c.Hello("localhost"); err != nil {
		t.Fatalf("HELO failed: %v", err)
	}

	if err := smtptest.Cmd(c.Text, 334, "AUTH PLAIN"); err != nil {
		t.Fatalf("AUTH didn't work: %v", err)
	}

	if err := smtptest.Cmd(c.Text, 235, "%s", authPLAIN("bar", "quux")); err != nil {
		t.Fatalf("AUTH didn't work: %v", err)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit failed: %v", err)
	}

}

// TestShutdownJustAfterAccept calls Shutdown while the server starts the
// session of a connection that it just accepted. That session takes the
// count of live sessions up from zero, and Shutdown waits on the count. The
// count must go up before Shutdown waits on it, or Shutdown can return while
// the session still starts.
//
// The fault this guards against is a data race, so it shows under the race
// detector alone.
func TestShutdownJustAfterAccept(t *testing.T) {
	t.Parallel()

	for range 20 {
		accepted := make(chan struct{})
		ts := smtptest.NewUnstartedServer(nil)
		ts.Config.Logger = testLogger(t)
		ts.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
			close(accepted)
			return ctx
		}
		ts.Start()

		conn, err := net.Dial("tcp", ts.Addr)
		if err != nil {
			t.Fatalf("dial %s: %v", ts.Addr, err)
		}
		<-accepted

		// A deadline this short makes Shutdown close the connection that
		// is still open, so it returns at once.
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
		_ = ts.Config.Shutdown(ctx)
		cancel()

		_ = conn.Close()
		ts.Close()
	}
}

func TestShutdown(t *testing.T) {
	t.Parallel()

	fmt.Println("Starting test")
	server := &smtpd.Server{
		Logger: testLogger(t),
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}

	srvres := make(chan error)
	go func() {
		t.Log("Starting server")
		srvres <- server.Serve(ln)
	}()

	// Connect a client
	c, err := smtp.Dial(ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}

	if err := c.Hello("localhost"); err != nil {
		t.Fatalf("HELO failed: %v", err)
	}
	if err := c.Mail("sender@example.org"); err != nil {
		t.Fatalf("MAIL failed: %v", err)
	}

	// While the client has a transaction open, shut down the server in a
	// goroutine - Shutdown blocks until that transaction ends.
	shutres := make(chan error)
	go func() {
		t.Log("Calling Shutdown")
		shutres <- server.Shutdown(context.Background())
	}()

	// Give Shutdown a moment to close the listener.
	time.Sleep(250 * time.Millisecond)

	// Verify that Shutdown() worked by attempting to connect another client
	_, err = smtp.Dial(ln.Addr().String())
	if err == nil {
		t.Fatalf("Dial did not fail as expected")
	}
	if _, typok := err.(*net.OpError); !typok {
		t.Fatalf("Dial did not return net.OpError as expected: %v (%T)", err, err)
	}

	// Shutdown should not have returned yet due to the open transaction
	select {
	case shuterr := <-shutres:
		t.Fatalf("Shutdown returned early w/ error: %v", shuterr)
	default:
	}

	// Now close the client
	t.Log("Closing client connection")
	if err := c.Quit(); err != nil {
		t.Fatalf("QUIT failed: %v", err)
	}
	_ = c.Close()

	// Wait for Shutdown to return
	t.Log("Waiting for Shutdown to return")
	select {
	case shuterr := <-shutres:
		if shuterr != nil {
			t.Fatalf("Shutdown returned error: %v", shuterr)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("Timed out waiting for Shutdown to return")
	}

	// Wait for Serve() to return
	t.Log("Waiting for Serve() to return")
	select {
	case srverr := <-srvres:
		if srverr != smtpd.ErrServerClosed {
			t.Fatalf("Serve() returned error: %v", srverr)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("Timed out waiting for Serve() to return")
	}
}

// TestServeFailsIfShutdown verifies that a Serve call after Shutdown returns
// ErrServerClosed and closes its listener, so that the port is free again.
func TestServeFailsIfShutdown(t *testing.T) {
	t.Parallel()

	server := &smtpd.Server{}
	if err := server.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown() failed: %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	if err := server.Serve(l); err != smtpd.ErrServerClosed {
		t.Errorf("Serve() = %v, want %v", err, smtpd.ErrServerClosed)
	}
	if err := l.Close(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Close() after Serve = %v, want %v", err, net.ErrClosed)
	}
}
