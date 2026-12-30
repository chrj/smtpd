package smtpd_test

import (
	"net"
	"net/netip"
	"testing"

	"github.com/chrj/smtpd/v2"
)

func TestPeerIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		addr   net.Addr
		want   netip.Addr
		wantOK bool
	}{
		{name: "IPv4", addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1).To4()}, want: netip.MustParseAddr("192.0.2.1"), wantOK: true},
		{name: "IPv4 in the IPv6 form", addr: &net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.1")}, want: netip.MustParseAddr("192.0.2.1"), wantOK: true},
		{name: "IPv6", addr: &net.TCPAddr{IP: net.ParseIP("2001:db8::1")}, want: netip.MustParseAddr("2001:db8::1"), wantOK: true},
		{name: "a unix socket", addr: &net.UnixAddr{Name: "/run/smtpd.sock", Net: "unix"}},
		{name: "a TCP address without an IP", addr: &net.TCPAddr{}},
		{name: "no address"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, ok := smtpd.Peer{Addr: tc.addr}.IP()
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("IP() = (%v, %t), want (%v, %t)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}
