package smtpd_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

func TestReceived(t *testing.T) {
	t.Parallel()

	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	client := &net.TCPAddr{IP: net.ParseIP("192.0.2.7"), Port: 40000}
	tls13 := &tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256}

	tests := []struct {
		name     string
		received smtpd.Received
		want     string
	}{
		{
			name: "every value",
			received: smtpd.Received{
				Peer:       smtpd.Peer{HeloName: "mail.example.org", ServerName: "mx.example.net", Protocol: smtpd.ESMTP, Addr: client, TLS: tls13},
				ClientName: "out.example.org", ID: "4F2A", Recipient: "user@example.net", Time: at,
			},
			want: "Received: from mail.example.org (out.example.org [192.0.2.7])\r\n" +
				"\tby mx.example.net with ESMTPS id 4F2A\r\n" +
				"\t(version=TLS1.3 cipher=TLS_AES_128_GCM_SHA256)\r\n" +
				"\tfor <user@example.net>;\r\n" +
				"\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
		},
		{
			name: "only a peer with an IPv6 address",
			received: smtpd.Received{
				Peer: smtpd.Peer{HeloName: "h", ServerName: "mx.example.net", Protocol: smtpd.SMTP, Addr: &net.TCPAddr{IP: net.ParseIP("2001:db8::1")}},
				Time: at,
			},
			want: "Received: from h (unknown [IPv6:2001:db8::1])\r\n\tby mx.example.net with SMTP;\r\n\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
		},
		{
			name: "a unix socket",
			received: smtpd.Received{
				Peer: smtpd.Peer{HeloName: "h", ServerName: "mx.example.net", Protocol: smtpd.LMTP, Addr: &net.UnixAddr{Name: "/run/lmtp"}},
				Time: at,
			},
			want: "Received: from h (unknown)\r\n\tby mx.example.net with LMTP;\r\n\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
		},
		{
			name: "a HELO name that writes an address of its own",
			received: smtpd.Received{
				Peer: smtpd.Peer{HeloName: "x(y[8.8.8.8])\r\nX: z", ServerName: "mx.example.net", Protocol: smtpd.ESMTP, Addr: client},
				Time: at,
			},
			want: "Received: from x?y?8.8.8.8????X:?z (unknown [192.0.2.7])\r\n\tby mx.example.net with ESMTP;\r\n\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.received.String(); got != tt.want {
				t.Errorf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// TestReceivedProtocol covers the names of RFC 3848 and of RFC 6531.
func TestReceivedProtocol(t *testing.T) {
	t.Parallel()

	tests := []struct {
		protocol smtpd.Protocol
		tls      bool
		user     string
		utf8     bool
		want     string
	}{
		{protocol: smtpd.SMTP, tls: true, want: "SMTP"},
		{protocol: smtpd.ESMTP, want: "ESMTP"},
		{protocol: smtpd.ESMTP, tls: true, want: "ESMTPS"},
		{protocol: smtpd.ESMTP, user: "u", want: "ESMTPA"},
		{protocol: smtpd.ESMTP, tls: true, user: "u", want: "ESMTPSA"},
		{protocol: smtpd.ESMTP, tls: true, user: "u", utf8: true, want: "UTF8SMTPSA"},
		{protocol: smtpd.LMTP, tls: true, want: "LMTPS"},
		{protocol: smtpd.LMTP, utf8: true, want: "UTF8LMTP"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()

			peer := smtpd.Peer{ServerName: "mx.example.net", Protocol: tt.protocol, Username: tt.user}
			if tt.tls {
				peer.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
			}
			got := smtpd.Received{Peer: peer, SMTPUTF8: tt.utf8, ID: "1"}.String()
			if !strings.Contains(got, " with "+tt.want+" id 1") {
				t.Errorf("got %q, want the protocol %s", got, tt.want)
			}
		})
	}
}

// TestReceivedOnAMessage writes the field in a middleware, as the README
// shows, and reads the message back.
func TestReceivedOnAMessage(t *testing.T) {
	t.Parallel()

	rec := &smtptest.Recorder{}
	srv := runserver(t, &smtpd.Server{Logger: testLogger(t), Hostname: "mx.example.net", Handler: rec.Handler}, smtpd.Middleware{
		Handler: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			received := smtpd.Received{Peer: peer, SMTPUTF8: env.SMTPUTF8}
			env.Data = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(strings.NewReader(received.String()), env.Data), env.Data}
			return ctx, nil
		},
	})

	c := srv.Dial()
	if err := smtptest.Send(c, "sender@example.org", []string{"recipient@example.net"}, "Subject: hello\r\n\r\nbody\r\n"); err != nil {
		t.Fatal(err)
	}

	msg, err := rec.Messages()[0].Parse()
	if err != nil {
		t.Fatal(err)
	}
	if got := msg.Header.Get("Subject"); got != "hello" {
		t.Errorf("Subject = %q, want hello", got)
	}
	received := msg.Header.Get("Received")
	if !strings.HasPrefix(received, "from localhost (unknown [127.0.0.1]) by mx.example.net with ESMTP; ") {
		t.Errorf("Received = %q", received)
	}
	date := strings.TrimSpace(received[strings.LastIndexByte(received, ';')+1:])
	if _, err := mail.ParseDate(date); err != nil {
		t.Errorf("the date %q does not read: %v", date, err)
	}
}
