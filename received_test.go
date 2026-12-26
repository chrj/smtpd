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
			name: "an IPv4 address of four octets",
			received: smtpd.Received{
				Peer: smtpd.Peer{HeloName: "h", ServerName: "mx.example.net", Protocol: smtpd.SMTP, Addr: &net.TCPAddr{IP: net.IP{192, 0, 2, 7}}},
				Time: at,
			},
			want: "Received: from h (unknown [192.0.2.7])\r\n\tby mx.example.net with SMTP;\r\n\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
		},
		{
			name: "an IPv4 address in the IPv6 form",
			received: smtpd.Received{
				Peer: smtpd.Peer{HeloName: "h", ServerName: "mx.example.net", Protocol: smtpd.SMTP, Addr: &net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.7")}},
				Time: at,
			},
			want: "Received: from h (unknown [192.0.2.7])\r\n\tby mx.example.net with SMTP;\r\n\tFri, 25 Dec 2026 10:00:00 +0000\r\n",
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

// TestReceivedTakesNoTextOfTheClient covers the characters that a client puts
// into a value. A field outside a message of SMTPUTF8 holds US-ASCII alone.
func TestReceivedTakesNoTextOfTheClient(t *testing.T) {
	t.Parallel()

	const rest = "\r\n\tby mx.example.net with ESMTP"

	tests := []struct {
		name     string
		received smtpd.Received
		want     string
	}{
		{
			name:     "octets that are not UTF-8",
			received: smtpd.Received{Peer: smtpd.Peer{HeloName: "a\xff\xfeb"}},
			want:     "from a??b (unknown)" + rest,
		},
		{
			name:     "a HELO name of Unicode",
			received: smtpd.Received{Peer: smtpd.Peer{HeloName: "bücher.example"}, SMTPUTF8: true},
			want:     "from b?cher.example (unknown)",
		},
		{
			name:     "control characters, spaces and a direction override",
			received: smtpd.Received{Peer: smtpd.Peer{HeloName: "a\x7f\u0085\u00a0\u2028\u202eb"}},
			want:     "from a?????b (unknown)" + rest,
		},
		{
			name:     "the reverse name and the ID",
			received: smtpd.Received{Peer: smtpd.Peer{HeloName: "h"}, ClientName: "ü.example", ID: "1\u20282"},
			want:     "from h (?.example)" + rest + " id 1?2",
		},
		{
			name:     "a recipient of Unicode without SMTPUTF8",
			received: smtpd.Received{Peer: smtpd.Peer{HeloName: "h"}, Recipient: "jörg@example.net"},
			want:     "\r\n\tfor <j?rg@example.net>;",
		},
		{
			name:     "a recipient of Unicode with SMTPUTF8",
			received: smtpd.Received{Peer: smtpd.Peer{HeloName: "h"}, Recipient: "jörg@bücher.example", SMTPUTF8: true},
			want:     "\r\n\tfor <jörg@bücher.example>;",
		},
		{
			name:     "a recipient with SMTPUTF8 and characters that do not print",
			received: smtpd.Received{Peer: smtpd.Peer{HeloName: "h"}, Recipient: "a>\xff\u0085\u00a0\u2028\u202eb@example.net", SMTPUTF8: true},
			want:     "\r\n\tfor <a??????b@example.net>;",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tt.received.Peer.ServerName = "mx.example.net"
			tt.received.Peer.Protocol = smtpd.ESMTP
			if got := tt.received.String(); !strings.Contains(got, tt.want) {
				t.Errorf("got %q, want it to contain %q", got, tt.want)
			}
		})
	}
}

// TestReceivedKeepsItsLinesShort verifies that no value of a client makes a
// line longer than the 998 octets of RFC 5322 section 2.1.1.
func TestReceivedKeepsItsLinesShort(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("a", 60000)
	got := smtpd.Received{
		Peer: smtpd.Peer{
			HeloName: long, ServerName: long, Protocol: smtpd.ESMTP,
			Addr: &net.TCPAddr{IP: net.ParseIP("2001:db8:1111:2222:3333:4444:5555:6666")},
		},
		ClientName: long,
		ID:         long,
		Recipient:  long + "@example.net",
	}.String()

	for line := range strings.SplitSeq(got, "\r\n") {
		if len(line) > 998 {
			t.Errorf("a line of %d octets that begins with %q, want 998 at most", len(line), line[:40])
		}
	}
	if want := "from " + strings.Repeat("a", 255) + " ("; !strings.Contains(got, want) {
		t.Error("the field does not hold the first 255 octets of the HELO name")
	}
	// A part of an address is the address of someone else.
	if strings.Contains(got, "for <") {
		t.Error("the field holds a recipient that is too long for an address")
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
	srv := smtptest.NewUnstartedPipeServer(rec.Handler)
	t.Cleanup(srv.Close)
	srv.PeerAddr = &net.TCPAddr{IP: net.ParseIP("192.0.2.7"), Port: 40000}
	srv.Config.Logger = testLogger(t)
	srv.Config.Hostname = "mx.example.net"
	srv.Config.Use(smtpd.Middleware{
		Handler: func(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) (context.Context, error) {
			received := smtpd.Received{Peer: peer, SMTPUTF8: env.SMTPUTF8}
			env.Data = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(strings.NewReader(received.String()), env.Data), env.Data}
			return ctx, nil
		},
	})
	srv.Start()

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
	if !strings.HasPrefix(received, "from localhost (unknown [192.0.2.7]) by mx.example.net with ESMTP; ") {
		t.Errorf("Received = %q", received)
	}
	date := strings.TrimSpace(received[strings.LastIndexByte(received, ';')+1:])
	if _, err := mail.ParseDate(date); err != nil {
		t.Errorf("the date %q does not read: %v", date, err)
	}
}
