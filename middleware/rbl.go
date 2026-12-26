package middleware

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/chrj/smtpd/v2"
)

// DNSResolver is the subset of net.Resolver used by RBLChecker. It is
// abstracted so tests can inject a fake. net.DefaultResolver satisfies it.
type DNSResolver interface {
	LookupHost(ctx context.Context, host string) (addrs []string, err error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// RBLChecker performs lookups against one or more Real-time Blackhole Lists.
// Use ConnectionCheck as a PeerCheck at CheckConnection:
//
//	rbl := middleware.RBL([]string{"bl.example.com"})
//	srv.Handler = smtpd.Chain(base).
//	    Use(middleware.CheckConnection(rbl.ConnectionCheck)).
//	    Handler()
type RBLChecker struct {
	lists    []string
	resolver DNSResolver
}

// RBLOption configures an RBLChecker at construction time. Pass options
// to RBL.
type RBLOption func(*RBLChecker)

// WithRBLResolver sets a custom DNS resolver for the RBL check.
func WithRBLResolver(resolver DNSResolver) RBLOption {
	return func(r *RBLChecker) { r.resolver = resolver }
}

// RBL constructs a checker against the given DNSBLs.
func RBL(lists []string, opts ...RBLOption) *RBLChecker {
	r := &RBLChecker{
		lists:    lists,
		resolver: net.DefaultResolver,
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// ConnectionCheck is a PeerCheck. It returns a 554 error when the peer's IP
// is listed.
//
// Only an answer in 127.0.0.0/8 is a listing, as RFC 5782 says. An answer in
// 127.255.255.0/24 is a list that refused the query. Such a list counts as
// clean, and so does one that gave an address outside 127.0.0.0/8, or whose
// lookup failed. Each of them goes to the log.
func (r *RBLChecker) ConnectionCheck(ctx context.Context, peer smtpd.Peer) error {
	logger := smtpd.LoggerFromContext(ctx)

	tcpAddr, ok := peer.Addr.(*net.TCPAddr)
	if !ok {
		return nil
	}

	ip := tcpAddr.IP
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

	for _, list := range r.lists {
		query := fmt.Sprintf("%s.%s", reversedIP, list)
		listed, err := r.listed(ctx, query)
		if err != nil {
			logger.WarnContext(ctx, "RBL lookup failed, the list counts as clean",
				slog.String("ip", ip.String()),
				slog.String("list", list),
				slog.String("error", err.Error()),
			)
			continue
		}
		if !listed {
			continue
		}

		msg := fmt.Sprintf("IP %s listed in %s", ip, list)
		if txt, err := r.resolver.LookupTXT(ctx, query); err == nil && len(txt) > 0 {
			msg = fmt.Sprintf("%s: %s", msg, strings.Join(txt, " "))
		}
		logger.WarnContext(ctx, "IP listed in RBL",
			slog.String("ip", ip.String()),
			slog.String("list", list),
			slog.String("msg", msg),
		)
		return smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: msg}
	}

	return nil
}

// listed looks query up in its list. A name that does not exist means that
// the list does not hold the address.
func (r *RBLChecker) listed(ctx context.Context, query string) (bool, error) {
	addrs, err := r.resolver.LookupHost(ctx, query)
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return isListing(addrs)
}

var (
	// rblListings is the range of the answers of a list, from RFC 5782
	// section 2.1.
	rblListings = netip.MustParsePrefix("127.0.0.0/8")

	// rblRefusals is the range that Spamhaus and other lists answer with when
	// they refuse a query, such as one through a public resolver, one over the
	// limit, or one for a name of a list that is not right. The answer is the
	// same for every client, so it says nothing about the address.
	rblRefusals = netip.MustParsePrefix("127.255.255.0/24")
)

// isListing reads the answer of a list. A refusal counts before a listing in
// the same answer.
//
// An answer with no address in 127.0.0.0/8 is an error, because a list gives
// no address at all for a client that it does not hold. Such an answer comes
// from a domain that expired, for example, or from a resolver that answers for
// names that do not exist. The list then finds no client any more.
func isListing(addrs []string) (bool, error) {
	listed := false
	for _, a := range addrs {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			return false, fmt.Errorf("read the answer of the list: %w", err)
		}
		addr = addr.Unmap()
		if rblRefusals.Contains(addr) {
			return false, fmt.Errorf("the list refused the query with %s", addr)
		}
		if rblListings.Contains(addr) {
			listed = true
		}
	}
	if !listed && len(addrs) > 0 {
		return false, fmt.Errorf("the answer %s has no address in %s", strings.Join(addrs, ", "), rblListings)
	}
	return listed, nil
}

// Compile-time check that ConnectionCheck satisfies PeerCheck.
var _ PeerCheck = (*RBLChecker)(nil).ConnectionCheck
