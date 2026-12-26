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

// RBLListing is a list that holds the address of a client.
type RBLListing struct {
	// List is the name of the list, as RBL got it.
	List string

	// Codes are the addresses in 127.0.0.0/8 that the list answered with. A
	// list that joins others tells with them which one holds the address: in
	// zen.spamhaus.org, 127.0.0.2 is a source of spam, and 127.0.0.10 is an
	// address of an end user. The operator of the list gives the meaning.
	Codes []netip.Addr

	// Text is the TXT record of the listing, which often gives the reason. It
	// is empty when the list has none.
	Text string
}

// Check looks the peer's IP up in every list, and returns the listings in the
// order of the lists. It refuses nothing. Use it where a listing does not end
// the session, such as to tag the message or to add a score.
//
// Only an answer in 127.0.0.0/8 is a listing, as RFC 5782 says. An answer in
// 127.255.255.0/24 is a list that refused the query. Such a list counts as
// clean, and so does one that gave an address outside 127.0.0.0/8, or whose
// lookup failed. Each of them goes to the log.
func (r *RBLChecker) Check(ctx context.Context, peer smtpd.Peer) []RBLListing {
	tcpAddr, ok := peer.Addr.(*net.TCPAddr)
	if !ok {
		return nil
	}

	reversedIP := reverseIP(tcpAddr.IP)

	var listings []RBLListing
	for _, list := range r.lists {
		if listing, ok := r.lookup(ctx, tcpAddr.IP, reversedIP, list); ok {
			listings = append(listings, listing)
		}
	}
	return listings
}

// ConnectionCheck is a PeerCheck. It returns a 554 error when the peer's IP
// is listed. It stops at the first listing, and it reads an answer as Check
// does.
func (r *RBLChecker) ConnectionCheck(ctx context.Context, peer smtpd.Peer) error {
	tcpAddr, ok := peer.Addr.(*net.TCPAddr)
	if !ok {
		return nil
	}

	reversedIP := reverseIP(tcpAddr.IP)

	for _, list := range r.lists {
		listing, ok := r.lookup(ctx, tcpAddr.IP, reversedIP, list)
		if !ok {
			continue
		}

		msg := fmt.Sprintf("IP %s listed in %s", tcpAddr.IP, listing.List)
		if listing.Text != "" {
			msg = fmt.Sprintf("%s: %s", msg, listing.Text)
		}
		smtpd.LoggerFromContext(ctx).WarnContext(ctx, "IP listed in RBL",
			slog.String("ip", tcpAddr.IP.String()),
			slog.String("list", listing.List),
			slog.String("msg", msg),
		)
		return smtpd.Error{Code: 554, Enhanced: smtpd.EnhancedCode{5, 7, 1}, Message: msg}
	}

	return nil
}

// lookup looks ip up in one list. ok is false for an address that the list
// does not hold, and for a list that gave no usable answer. reversedIP is the
// form of ip that reverseIP gives.
func (r *RBLChecker) lookup(ctx context.Context, ip net.IP, reversedIP, list string) (listing RBLListing, ok bool) {
	query := fmt.Sprintf("%s.%s", reversedIP, list)

	codes, err := r.codes(ctx, query)
	if err != nil {
		smtpd.LoggerFromContext(ctx).WarnContext(ctx, "RBL lookup failed, the list counts as clean",
			slog.String("ip", ip.String()),
			slog.String("list", list),
			slog.String("error", err.Error()),
		)
		return RBLListing{}, false
	}
	if len(codes) == 0 {
		return RBLListing{}, false
	}

	listing = RBLListing{List: list, Codes: codes}
	if txt, err := r.resolver.LookupTXT(ctx, query); err == nil {
		listing.Text = strings.Join(txt, " ")
	}
	return listing, true
}

// reverseIP writes ip as RFC 5782 asks for: the octets of IPv4 or the nibbles
// of IPv6, the last one first.
func reverseIP(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d", ip4[3], ip4[2], ip4[1], ip4[0])
	}

	var sb strings.Builder
	for _, b := range slices.Backward(ip) {
		fmt.Fprintf(&sb, "%x.%x.", b&0xf, b>>4)
	}
	return strings.TrimSuffix(sb.String(), ".")
}

// codes looks query up in its list. A name that does not exist means that the
// list does not hold the address, and it gives no codes.
func (r *RBLChecker) codes(ctx context.Context, query string) ([]netip.Addr, error) {
	addrs, err := r.resolver.LookupHost(ctx, query)
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return listingCodes(addrs)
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

// listingCodes gives the addresses of an answer that are a listing. A refusal
// counts before a listing in the same answer.
//
// An answer with no address in 127.0.0.0/8 is an error, because a list gives
// no address at all for a client that it does not hold. Such an answer comes
// from a domain that expired, for example, or from a resolver that answers for
// names that do not exist. The list then finds no client any more.
func listingCodes(addrs []string) ([]netip.Addr, error) {
	var codes []netip.Addr
	for _, a := range addrs {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			return nil, fmt.Errorf("read the answer of the list: %w", err)
		}
		addr = addr.Unmap()
		if rblRefusals.Contains(addr) {
			return nil, fmt.Errorf("the list refused the query with %s", addr)
		}
		if rblListings.Contains(addr) {
			codes = append(codes, addr)
		}
	}
	if len(codes) == 0 && len(addrs) > 0 {
		return nil, fmt.Errorf("the answer %s has no address in %s", strings.Join(addrs, ", "), rblListings)
	}
	return codes, nil
}

// Compile-time check that ConnectionCheck satisfies PeerCheck.
var _ PeerCheck = (*RBLChecker)(nil).ConnectionCheck
