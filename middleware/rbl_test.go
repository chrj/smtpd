package middleware

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/textproto"
	"slices"
	"strings"
	"testing"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

type mockResolver struct {
	blockedHosts map[string]bool
	txtRecords   map[string][]string
}

func (r *mockResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	if r.blockedHosts[host] {
		return []string{"127.0.0.2"}, nil
	}
	return nil, errors.New("not found")
}

func (r *mockResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if txt, ok := r.txtRecords[name]; ok {
		return txt, nil
	}
	return nil, errors.New("not found")
}

func TestRBLCheck(t *testing.T) {
	t.Parallel()

	resolver := &mockResolver{
		blockedHosts: map[string]bool{
			"4.3.2.1.bl.example.com": true,
			"1.1.1.1.bl.example.com": true,
		},
		txtRecords: map[string][]string{
			"1.1.1.1.bl.example.com": {"reason: spammer"},
		},
	}
	rbl := RBL([]string{"bl.example.com"}, WithRBLResolver(resolver))

	tests := []struct {
		ip             string
		blocked        bool
		messageContain string
	}{
		{"1.2.3.4", true, "IP 1.2.3.4 listed in bl.example.com"},
		{"5.6.7.8", false, ""},
		{"1.1.1.1", true, "IP 1.1.1.1 listed in bl.example.com: reason: spammer"},
	}

	for _, tt := range tests {
		peer := smtpd.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(tt.ip)}}
		err := rbl.ConnectionCheck(context.Background(), peer)
		if tt.blocked && err == nil {
			t.Errorf("expected IP %s to be blocked", tt.ip)
		}
		if !tt.blocked && err != nil {
			t.Errorf("expected IP %s not to be blocked, got err: %v", tt.ip, err)
		}
		if tt.blocked && err != nil && !strings.Contains(err.Error(), tt.messageContain) {
			t.Errorf("expected message to contain %q, got %q", tt.messageContain, err.Error())
		}
	}
}

// TestRBLAtStages verifies the same PeerCheck lifts cleanly into each SMTP
// phase via the Check* adapters.
func TestRBLAtStages(t *testing.T) {
	t.Parallel()

	resolver := &mockResolver{
		blockedHosts: map[string]bool{"4.3.2.1.bl.example.com": true},
	}
	peer := smtpd.Peer{Addr: &net.TCPAddr{IP: net.ParseIP("1.2.3.4")}}
	rbl := RBL([]string{"bl.example.com"}, WithRBLResolver(resolver))

	t.Run("CheckConnection", func(t *testing.T) {
		t.Parallel()

		mw := CheckConnection(rbl.ConnectionCheck)
		if _, err := mw.CheckConnection(context.Background(), peer); err == nil {
			t.Fatal("expected block")
		}
	})

	t.Run("CheckHelo", func(t *testing.T) {
		t.Parallel()

		mw := CheckHelo(rbl.ConnectionCheck)
		if _, err := mw.CheckHelo(context.Background(), peer, "x"); err == nil {
			t.Fatal("expected block")
		}
	})

	t.Run("CheckSender", func(t *testing.T) {
		t.Parallel()

		// Lift PeerCheck into AddrCheck by ignoring the addr.
		ignore := func(ctx context.Context, p smtpd.Peer, _ string) error { return rbl.ConnectionCheck(ctx, p) }
		mw := CheckSender(ignore)
		if _, err := mw.CheckSender(context.Background(), peer, "x@example.com"); err == nil {
			t.Fatal("expected block")
		}
	})

	t.Run("CheckRecipient", func(t *testing.T) {
		t.Parallel()

		ignore := func(ctx context.Context, p smtpd.Peer, _ string) error { return rbl.ConnectionCheck(ctx, p) }
		mw := CheckRecipient(ignore)
		if _, err := mw.CheckRecipient(context.Background(), peer, "x@example.com"); err == nil {
			t.Fatal("expected block")
		}
	})

	t.Run("CheckData", func(t *testing.T) {
		t.Parallel()

		ignore := func(ctx context.Context, p smtpd.Peer, _ *smtpd.Envelope) error { return rbl.ConnectionCheck(ctx, p) }
		mw := CheckData(ignore)
		if _, err := mw.Handler(context.Background(), peer, &smtpd.Envelope{}); err == nil {
			t.Fatal("expected block")
		}
	})
}

func TestReverseIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		ip       string
		expected string
	}{
		{"1.2.3.4", "4.3.2.1"},
		{"127.0.0.1", "1.0.0.127"},
		{"::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0"},
	}

	for _, tt := range tests {
		ip := net.ParseIP(tt.ip)
		var reversedIP string
		if ip4 := ip.To4(); ip4 != nil {
			reversedIP = fmt.Sprintf("%d.%d.%d.%d", ip4[3], ip4[2], ip4[1], ip4[0])
		} else {
			var sb strings.Builder
			for _, b := range slices.Backward(ip) {
				fmt.Fprintf(&sb, "%x.%x.", b&0xf, b>>4)
			}
			reversedIP = strings.TrimSuffix(sb.String(), ".")
		}

		if reversedIP != tt.expected {
			t.Errorf("expected %s, got %s", tt.expected, reversedIP)
		}
	}
}

// answerResolver gives the same answer to every lookup of a host.
type answerResolver struct {
	addrs []string
	err   error
}

func (r answerResolver) LookupHost(context.Context, string) ([]string, error) {
	return r.addrs, r.err
}

func (r answerResolver) LookupTXT(context.Context, string) ([]string, error) {
	return nil, nil
}

// TestRBLReadsTheAnswer verifies that only an answer of RFC 5782 is a
// listing, and that the log says when a list gave no usable answer.
func TestRBLReadsTheAnswer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		resolver   answerResolver
		wantListed bool
		wantLog    bool
	}{
		{name: "a listing", resolver: answerResolver{addrs: []string{"127.0.0.2"}}, wantListed: true},
		{name: "two listings", resolver: answerResolver{addrs: []string{"127.0.0.4", "127.0.0.10"}}, wantListed: true},
		{name: "a refused query", resolver: answerResolver{addrs: []string{"127.255.255.254"}}, wantLog: true},
		{name: "an address outside 127.0.0.0/8", resolver: answerResolver{addrs: []string{"203.0.113.1"}}},
		{name: "an IPv6 address", resolver: answerResolver{addrs: []string{"2001:db8::1"}}},
		{name: "a name that does not exist", resolver: answerResolver{err: &net.DNSError{Err: "no such host", IsNotFound: true}}},
		{name: "a resolver that fails", resolver: answerResolver{err: &net.DNSError{Err: "server misbehaving", IsTemporary: true}}, wantLog: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var log bytes.Buffer
			srv := smtptest.NewUnstartedServer(nil)
			srv.Config.Logger = slog.New(slog.NewTextHandler(&log, nil))
			srv.Config.Use(CheckConnection(RBL([]string{"bl.example.com"}, WithRBLResolver(tt.resolver)).ConnectionCheck))
			srv.Start()

			conn, err := srv.DialContext(context.Background(), "tcp", "")
			if err != nil {
				t.Fatal(err)
			}
			wantCode := 220
			if tt.wantListed {
				wantCode = 554
			}
			if _, _, err := textproto.NewConn(conn).ReadResponse(wantCode); err != nil {
				t.Errorf("greeting: %v, want %d", err, wantCode)
			}
			_ = conn.Close()
			srv.Close()

			if got := strings.Contains(log.String(), "RBL lookup failed"); got != tt.wantLog {
				t.Errorf("the log reports a failed lookup: %v, want %v\n%s", got, tt.wantLog, &log)
			}
		})
	}
}
