package smtptest_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

// TestPipeServerDelivery sends a message to a pipe server inside a synctest
// bubble.
func TestPipeServerDelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &smtptest.Recorder{}
		srv := smtptest.NewPipeServer(rec.Handler)
		defer srv.Close()

		deliver(t, srv.Dial())

		messages := rec.Messages()
		if len(messages) != 1 {
			t.Fatalf("messages: got %d, want 1", len(messages))
		}

		m := messages[0]
		if m.Sender != "sender@example.org" {
			t.Errorf("Sender: got %q, want %q", m.Sender, "sender@example.org")
		}
		if got := strings.Join(m.Recipients, ","); got != "recipient@example.net" {
			t.Errorf("Recipients: got %q, want %q", got, "recipient@example.net")
		}
		if got := m.Peer.Addr.Network(); got != "pipe" {
			t.Errorf("Peer.Addr network: got %q, want %q", got, "pipe")
		}
	})
}

// TestPipeServerRefusesTLS verifies that a pipe server panics on a TLS start.
// A TLS session over a pipe cannot close, so a server that started would fail
// the test later, with no reason given.
func TestPipeServerRefusesTLS(t *testing.T) {
	tests := []struct {
		name  string
		start func(*smtptest.Server)
		want  string
	}{
		{
			name:  "StartSTARTTLS",
			start: (*smtptest.Server).StartSTARTTLS,
			want: "smtptest: StartSTARTTLS on a pipe server: a pipe server serves plain SMTP only, " +
				"so call Start, or use NewUnstartedServer for TLS",
		},
		{
			name:  "StartTLS",
			start: (*smtptest.Server).StartTLS,
			want: "smtptest: StartTLS on a pipe server: a pipe server serves plain SMTP only, " +
				"so call Start, or use NewUnstartedServer for TLS",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := smtptest.NewUnstartedPipeServer(nil)
			defer srv.Close()

			if got := startPanic(srv, tt.start); got != tt.want {
				t.Errorf("panic: got %v, want %q", got, tt.want)
			}
		})
	}
}

// startPanic returns the panic value of start, or nil when start did not
// panic.
func startPanic(srv *smtptest.Server, start func(*smtptest.Server)) (value any) {
	defer func() { value = recover() }()

	start(srv)
	return nil
}

// TestPipeServerAddr verifies that a pipe server gives no TCP address.
func TestPipeServerAddr(t *testing.T) {
	srv := smtptest.NewPipeServer(nil)
	defer srv.Close()

	if srv.Addr != "pipe" {
		t.Errorf("Addr: got %q, want %q", srv.Addr, "pipe")
	}
	if srv.Host != "" {
		t.Errorf("Host: got %q, want empty", srv.Host)
	}
	if srv.Port != 0 {
		t.Errorf("Port: got %d, want 0", srv.Port)
	}
}

// TestPipeServerReadTimeout is the use that a pipe server is for: inside a
// synctest bubble, the server closes an idle session at ReadTimeout of the
// fake clock, and the test takes no real time.
func TestPipeServerReadTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := smtptest.NewUnstartedPipeServer(nil)
		srv.Config.ReadTimeout = time.Hour
		srv.Start()
		defer srv.Close()

		conn, err := srv.DialContext(t.Context(), "", "")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer func() { _ = conn.Close() }()

		tp := textproto.NewConn(conn)
		if _, _, err := tp.ReadResponse(220); err != nil {
			t.Fatalf("greeting: %v", err)
		}

		start := time.Now()

		if _, err := tp.ReadLine(); !errors.Is(err, io.EOF) {
			t.Fatalf("read after the greeting: got %v, want %v from a closed session", err, io.EOF)
		}
		if got := time.Since(start); got != time.Hour {
			t.Errorf("the server closed the session after %v, want 1h0m0s", got)
		}
	})
}

// TestDialContextGivesARawConnection verifies that DialContext connects to
// every kind of server and does no handshake: the client starts the TLS
// handshake with an implicit TLS server itself.
func TestDialContextGivesARawConnection(t *testing.T) {
	tests := []struct {
		name  string
		start func(smtpd.Handler) *smtptest.Server
		tls   bool
	}{
		{name: "TCP plain", start: smtptest.NewServer},
		{name: "TCP STARTTLS", start: smtptest.NewSTARTTLSServer},
		{name: "TCP implicit TLS", start: smtptest.NewTLSServer, tls: true},
		{name: "pipe", start: smtptest.NewPipeServer},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := tt.start(nil)
			defer srv.Close()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			// The address is one that a client library passes on. The server
			// ignores it.
			conn, err := srv.DialContext(ctx, "tcp", "mx.example.org:25")
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			defer func() { _ = conn.Close() }()

			if tt.tls {
				conn = tls.Client(conn, srv.ClientTLSConfig())
			}

			tp := textproto.NewConn(conn)
			if _, _, err := tp.ReadResponse(220); err != nil {
				t.Fatalf("greeting: %v", err)
			}
			if err := tp.PrintfLine("QUIT"); err != nil {
				t.Fatalf("send QUIT: %v", err)
			}
			if _, _, err := tp.ReadResponse(221); err != nil {
				t.Fatalf("reply to QUIT: %v", err)
			}
		})
	}
}

func TestDialContextErrors(t *testing.T) {
	tests := []struct {
		name    string
		server  func() *smtptest.Server
		wantErr error
		wantMsg string
	}{
		{
			name:    "TCP server not started",
			server:  func() *smtptest.Server { return smtptest.NewUnstartedServer(nil) },
			wantMsg: "smtptest: dial: the server is not started, so call a Start method first",
		},
		{
			name:    "pipe server not started",
			server:  func() *smtptest.Server { return smtptest.NewUnstartedPipeServer(nil) },
			wantMsg: "smtptest: dial: the server is not started, so call a Start method first",
		},
		{
			name: "pipe server closed",
			server: func() *smtptest.Server {
				srv := smtptest.NewPipeServer(nil)
				srv.Close()
				return srv
			},
			wantErr: net.ErrClosed,
			wantMsg: "smtptest: dial the pipe: the server is closed: use of closed network connection",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := tt.server()
			defer srv.Close()

			conn, err := srv.DialContext(t.Context(), "", "")
			if err == nil {
				_ = conn.Close()
				t.Fatal("DialContext: got a connection, want an error")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("DialContext: got %v, want an error that wraps %v", err, tt.wantErr)
			}
			if err.Error() != tt.wantMsg {
				t.Errorf("DialContext message: got %q, want %q", err.Error(), tt.wantMsg)
			}
		})
	}
}
