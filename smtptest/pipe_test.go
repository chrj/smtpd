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
	"github.com/chrj/smtpd/v2/middleware"
	"github.com/chrj/smtpd/v2/smtptest"
)

// TestPipeServerDelivery sends a message over each transport of a pipe server
// inside a synctest bubble. The TLS cases verify the certificate of the server
// at the clock of the bubble, which starts in the year 2000, and they close
// the TLS session with QUIT and no error.
func TestPipeServerDelivery(t *testing.T) {
	tests := []struct {
		name    string
		start   func(smtpd.Handler) *smtptest.Server
		wantTLS bool
	}{
		{name: "plain", start: smtptest.NewPipeServer, wantTLS: false},
		{name: "STARTTLS", start: smtptest.NewPipeSTARTTLSServer, wantTLS: true},
		{name: "implicit TLS", start: smtptest.NewPipeTLSServer, wantTLS: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rec := &smtptest.Recorder{}
				srv := tt.start(rec.Handler)
				defer srv.Close()

				start := time.Now()

				deliver(t, srv.Dial())

				if got := time.Since(start); got != 0 {
					t.Errorf("the session took %v of the fake clock, want no time", got)
				}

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
				if got := m.Peer.TLS != nil; got != tt.wantTLS {
					t.Errorf("Peer.TLS set: got %v, want %v", got, tt.wantTLS)
				}
				if got := m.Peer.Addr.Network(); got != "pipe" {
					t.Errorf("Peer.Addr network: got %q, want %q", got, "pipe")
				}
			})
		})
	}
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
		{name: "pipe plain", start: smtptest.NewPipeServer},
		{name: "pipe STARTTLS", start: smtptest.NewPipeSTARTTLSServer},
		{name: "pipe implicit TLS", start: smtptest.NewPipeTLSServer, tls: true},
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
			name: "TCP server with a peer address",
			server: func() *smtptest.Server {
				srv := smtptest.NewServer(nil)
				srv.PeerAddr = &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 2525}
				return srv
			},
			wantMsg: "smtptest: dial: PeerAddr needs a pipe server, because a TCP connection gets the address of the client from the system",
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

// TestPipeServerPipelining sends MAIL FROM and RCPT TO in two writes before it
// reads a reply, as a client with PIPELINING can. The server writes the reply
// to MAIL FROM while the client still writes RCPT TO. The pipe holds that
// reply, so neither side waits for the other.
func TestPipeServerPipelining(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := smtptest.NewPipeServer(nil)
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
		if err := tp.PrintfLine("EHLO localhost"); err != nil {
			t.Fatalf("send EHLO: %v", err)
		}
		if _, _, err := tp.ReadResponse(250); err != nil {
			t.Fatalf("reply to EHLO: %v", err)
		}

		start := time.Now()

		commands := []string{"MAIL FROM:<sender@example.org>", "RCPT TO:<recipient@example.net>"}
		for _, command := range commands {
			if err := tp.PrintfLine("%s", command); err != nil {
				t.Fatalf("send %s: %v", command, err)
			}
		}
		for _, command := range commands {
			if _, _, err := tp.ReadResponse(250); err != nil {
				t.Errorf("reply to %s: %v", command, err)
			}
		}

		if got := time.Since(start); got != 0 {
			t.Errorf("the pipelined commands took %v of the fake clock, want no time", got)
		}
	})
}

// TestPipeServerPeerAddr verifies that the server reads PeerAddr as the
// address of the client, and that each connection keeps the address that the
// field held when it opened. A later change to the address in the field does
// not reach a connection that is open.
func TestPipeServerPeerAddr(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &smtptest.Recorder{}
		srv := smtptest.NewPipeServer(rec.Handler)
		defer srv.Close()

		first := srv.Dial()
		addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 2525}
		srv.PeerAddr = addr
		second := srv.Dial()
		addr.IP[len(addr.IP)-1] = 11
		addr.Port = 2526

		deliver(t, first)
		deliver(t, second)

		messages := rec.Messages()
		if len(messages) != 2 {
			t.Fatalf("messages: got %d, want 2", len(messages))
		}

		want := []string{"pipe pipe", "tcp 192.0.2.10:2525"}
		for i, m := range messages {
			if got := m.Peer.Addr.Network() + " " + m.Peer.Addr.String(); got != want[i] {
				t.Errorf("message %d: Peer.Addr: got %q, want %q", i, got, want[i])
			}
		}
	})
}

// TestPipeServerPeerAddrTrust verifies that the server trusts a pipe with
// PeerAddr as it trusts a TCP connection from that address. A pipe without
// it is a local transport, which the server trusts to send XCLIENT. But
// XCLIENT changes a TCP address, and such a pipe has none.
func TestPipeServerPeerAddrTrust(t *testing.T) {
	tests := []struct {
		name     string
		peerAddr net.Addr
		wantCode int
	}{
		{name: "pipe", peerAddr: nil, wantCode: 502},
		{name: "loopback", peerAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2525}, wantCode: 220},
		{name: "other address", peerAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 2525}, wantCode: 550},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := smtptest.NewUnstartedPipeServer(nil)
				srv.Config.EnableXCLIENT = true
				srv.PeerAddr = tt.peerAddr
				srv.Start()
				defer srv.Close()

				c := srv.Dial()
				defer func() { _ = c.Close() }()

				if err := smtptest.Cmd(c.Text, tt.wantCode, "XCLIENT ADDR=203.0.113.5"); err != nil {
					t.Error(err)
				}
			})
		})
	}
}

// TestPipeServerPeerAddrGreylist shows the use of PeerAddr for a middleware
// that goes by the IP address of the client. middleware.Greylist refuses the
// first try, and accepts a try after its delay. Inside a synctest bubble, the
// test waits out the delay on the fake clock and takes no real time.
func TestPipeServerPeerAddrGreylist(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := smtptest.NewUnstartedPipeServer(nil)
		srv.Config.Use(middleware.CheckRecipient(middleware.Greylist().RecipientCheck))
		srv.PeerAddr = &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 2525}
		srv.Start()
		defer srv.Close()

		first := srv.Dial()
		defer func() { _ = first.Close() }()

		var reply *textproto.Error
		err := smtptest.Send(first, "sender@example.org", []string{"recipient@example.net"}, "Subject: test\r\n\r\nbody\r\n")
		if !errors.As(err, &reply) || reply.Code != 450 {
			t.Fatalf("first try: got %v, want a 450 reply", err)
		}

		time.Sleep(5 * time.Minute)

		if err := smtptest.Send(srv.Dial(), "sender@example.org", []string{"recipient@example.net"}, "Subject: test\r\n\r\nbody\r\n"); err != nil {
			t.Fatalf("try after the delay: %v", err)
		}
	})
}
