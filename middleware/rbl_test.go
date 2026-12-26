package middleware

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"net/textproto"
	"reflect"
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
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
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
		reversedIP := reverseIP(net.ParseIP(tt.ip))
		if reversedIP != tt.expected {
			t.Errorf("expected %s, got %s", tt.expected, reversedIP)
		}
	}
}

// TestRBLCheckGivesEveryListing verifies that Check goes through all lists.
func TestRBLCheckGivesEveryListing(t *testing.T) {
	t.Parallel()

	resolver := answerResolver{
		"4.3.2.1.one.example": {addrs: []string{"127.0.0.2"}, txt: []string{"open", "proxy"}},
		// An address outside 127.0.0.0/8 is no code of the list.
		"4.3.2.1.three.example": {addrs: []string{"127.0.0.4", "203.0.113.1", "::ffff:127.0.0.10"}},
	}
	rbl := RBL([]string{"one.example", "two.example", "three.example"}, WithRBLResolver(resolver))

	tests := []struct {
		name string
		addr net.Addr
		want []RBLListing
	}{
		{
			name: "two listings",
			addr: &net.TCPAddr{IP: net.ParseIP("1.2.3.4")},
			want: []RBLListing{
				{List: "one.example", Codes: []netip.Addr{netip.MustParseAddr("127.0.0.2")}, Text: "open proxy"},
				{List: "three.example", Codes: []netip.Addr{netip.MustParseAddr("127.0.0.4"), netip.MustParseAddr("127.0.0.10")}},
			},
		},
		{name: "no listing", addr: &net.TCPAddr{IP: net.ParseIP("5.6.7.8")}},
		{name: "a unix socket", addr: &net.UnixAddr{Name: "/run/smtp"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := rbl.Check(context.Background(), smtpd.Peer{Addr: tt.addr}); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Check() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// answerResolver gives the answer that it holds for a query. A query that it
// does not hold gives a name that does not exist.
type answerResolver map[string]rblAnswer

type rblAnswer struct {
	addrs []string
	txt   []string
	err   error
}

func (r answerResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if answer, ok := r[host]; ok {
		return answer.addrs, answer.err
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (r answerResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return r[name].txt, nil
}

// TestRBLReadsTheAnswer verifies that only an answer of RFC 5782 is a
// listing, that the log says when a list gave no usable answer, and that the
// check then goes on with the next list.
func TestRBLReadsTheAnswer(t *testing.T) {
	t.Parallel()

	const (
		first  = "1.0.0.127.first.example"
		second = "1.0.0.127.second.example"
	)
	broken := &net.DNSError{Err: "server misbehaving", IsTemporary: true}

	tests := []struct {
		name     string
		resolver answerResolver

		// wantList is the list that the reply names. It is empty for a
		// client that the server takes.
		wantList string

		// wantLog is the cause that the log gives for a list without a
		// usable answer. It is empty when the log reports no such list.
		wantLog string
	}{
		{name: "a name that does not exist", resolver: answerResolver{}},
		{
			name:     "a listing",
			resolver: answerResolver{first: {addrs: []string{"127.0.0.2"}}},
			wantList: "first.example",
		},
		{
			name:     "two listings",
			resolver: answerResolver{first: {addrs: []string{"127.0.0.4", "127.0.0.10"}}},
			wantList: "first.example",
		},
		{
			name:     "a listing in the IPv6 form",
			resolver: answerResolver{first: {addrs: []string{"::ffff:127.0.0.2"}}},
			wantList: "first.example",
		},
		{
			name:     "a listing next to an address outside the range",
			resolver: answerResolver{first: {addrs: []string{"2001:db8::1", "127.0.0.2"}}},
			wantList: "first.example",
		},
		{
			name:     "a refused query",
			resolver: answerResolver{first: {addrs: []string{"127.255.255.254"}}},
			wantLog:  "127.255.255.254",
		},
		{
			name:     "a refused query in the IPv6 form",
			resolver: answerResolver{first: {addrs: []string{"::ffff:127.255.255.254"}}},
			wantLog:  "127.255.255.254",
		},
		{
			name:     "a refused query after a listing",
			resolver: answerResolver{first: {addrs: []string{"127.0.0.2", "127.255.255.254"}}},
			wantLog:  "127.255.255.254",
		},
		{
			name:     "a refused query before a listing",
			resolver: answerResolver{first: {addrs: []string{"127.255.255.254", "127.0.0.2"}}},
			wantLog:  "127.255.255.254",
		},
		{
			name:     "an address outside 127.0.0.0/8",
			resolver: answerResolver{first: {addrs: []string{"203.0.113.1"}}},
			wantLog:  "203.0.113.1",
		},
		{
			name:     "an IPv6 address",
			resolver: answerResolver{first: {addrs: []string{"2001:db8::1"}}},
			wantLog:  "2001:db8::1",
		},
		{
			name:     "an answer that is no address",
			resolver: answerResolver{first: {addrs: []string{"nonsense"}}},
			wantLog:  "nonsense",
		},
		{
			name:     "a resolver that fails",
			resolver: answerResolver{first: {err: broken}},
			wantLog:  "server misbehaving",
		},
		{
			name: "a refused query, and a listing in the next list",
			resolver: answerResolver{
				first:  {addrs: []string{"127.255.255.254"}},
				second: {addrs: []string{"127.0.0.2"}},
			},
			wantList: "second.example",
			wantLog:  "127.255.255.254",
		},
		{
			name: "a failed lookup, and a listing in the next list",
			resolver: answerResolver{
				first:  {err: broken},
				second: {addrs: []string{"127.0.0.2"}},
			},
			wantList: "second.example",
			wantLog:  "server misbehaving",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var log bytes.Buffer
			rbl := RBL([]string{"first.example", "second.example"}, WithRBLResolver(tt.resolver))
			srv := smtptest.NewUnstartedServer(nil)
			t.Cleanup(srv.Close)
			srv.Config.Logger = slog.New(slog.NewTextHandler(&log, nil))
			srv.Config.Use(CheckConnection(rbl.ConnectionCheck))
			srv.Start()

			conn, err := srv.DialContext(context.Background(), "tcp", "")
			if err != nil {
				t.Fatal(err)
			}
			wantCode := 220
			if tt.wantList != "" {
				wantCode = 554
			}
			_, reply, err := textproto.NewConn(conn).ReadResponse(wantCode)
			if err != nil {
				t.Errorf("greeting: %v, want %d", err, wantCode)
			}
			if !strings.Contains(reply, tt.wantList) {
				t.Errorf("greeting: %q, want one with %q", reply, tt.wantList)
			}
			_ = conn.Close()

			// Close waits for the session, so nothing writes to the log
			// after it.
			srv.Close()

			var failed string
			for line := range strings.Lines(log.String()) {
				if strings.Contains(line, "RBL lookup failed") {
					failed += line
				}
			}
			if (failed != "") != (tt.wantLog != "") || !strings.Contains(failed, tt.wantLog) {
				t.Errorf("the log reports %q as a failed lookup, want %q", failed, tt.wantLog)
			}
		})
	}
}
