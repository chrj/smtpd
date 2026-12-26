package middleware

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"unicode/utf8"

	"blitiri.com.ar/go/spf"
	"github.com/chrj/smtpd/v2"
	"golang.org/x/net/idna"
)

// SPFChecker performs Sender Policy Framework checks. The same checker can be
// used at HELO, MAIL FROM, or DATA - pick the phase by lifting the matching
// method through a Check* adapter:
//
//	s := middleware.SPF()
//	srv.Handler = smtpd.Chain(base).
//	    Use(middleware.CheckHelo(s.HeloCheck)).       // PeerCheck
//	    Use(middleware.CheckSender(s.SenderCheck)).   // AddrCheck
//	    Use(middleware.CheckData(s.DataCheck)).       // DataCheck
//	    Handler()
type SPFChecker struct {
	resolver spf.DNSResolver
}

// SPFOption configures an SPFChecker at construction time. Pass options
// to SPF.
type SPFOption func(*SPFChecker)

// WithSPFResolver sets a custom DNS resolver for the SPF check.
func WithSPFResolver(resolver spf.DNSResolver) SPFOption {
	return func(s *SPFChecker) { s.resolver = resolver }
}

// SPF constructs an SPF checker.
func SPF(opts ...SPFOption) *SPFChecker {
	s := &SPFChecker{}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// HeloCheck is a PeerCheck. It checks SPF using peer.HeloName as the identity
// and no sender - useful for early rejection at HELO/EHLO.
func (s *SPFChecker) HeloCheck(ctx context.Context, peer smtpd.Peer) error {
	return s.check(ctx, peer, "")
}

// SenderCheck is an AddrCheck. It checks SPF using peer.HeloName and the
// sender from MAIL FROM.
func (s *SPFChecker) SenderCheck(ctx context.Context, peer smtpd.Peer, addr string) error {
	return s.check(ctx, peer, addr)
}

// DataCheck is a DataCheck. It checks SPF using peer.HeloName and env.Sender
// after DATA - useful when MAIL FROM rejection isn't acceptable but you still
// want to drop the message before delivery.
func (s *SPFChecker) DataCheck(ctx context.Context, peer smtpd.Peer, env *smtpd.Envelope) error {
	return s.check(ctx, peer, env.Sender)
}

// SPFResult is the result of an SPF check.
type SPFResult struct {
	// Result is one of the results of RFC 7208, such as spf.Pass.
	Result spf.Result

	// Domain is the domain that the result is for, in the A-label form. It is
	// the domain of the sender, or the HELO name for a sender without one,
	// such as the null sender. A domain without an A-label form stands there
	// as it came.
	Domain string
}

// Check does the SPF check and refuses nothing. The sender is the address of
// MAIL FROM, and a sender without a domain checks peer.HeloName. Use it where
// the result does not end the transaction, such as for DMARC, to tag the
// message, or to write an Authentication-Results field.
//
// A peer without an IP address, such as one on a unix socket, gives spf.None.
func (s *SPFChecker) Check(ctx context.Context, peer smtpd.Peer, sender string) SPFResult {
	logger := smtpd.LoggerFromContext(ctx)

	helo, heloErr := asciiDomain(peer.HeloName)
	if heloErr != nil {
		helo = peer.HeloName
	}
	checkSender, senderErr := spfSender(sender)
	if senderErr != nil {
		checkSender = sender
	}
	domain := spfDomain(helo, checkSender)

	tcpAddr, ok := peer.Addr.(*net.TCPAddr)
	if !ok {
		return SPFResult{Result: spf.None, Domain: domain}
	}

	// RFC 7208 section 4.3 gives none for a domain that is not well formed,
	// and a domain without an A-label form is one.
	if senderErr != nil {
		logger.InfoContext(ctx, "SPF check gave none, because the domain of the sender has no A-label form",
			slog.String("sender", sender), slog.String("error", senderErr.Error()))
		return SPFResult{Result: spf.None, Domain: domain}
	}

	// The library reads the HELO name for the %{h} macro, and as the domain
	// to check when the sender has none. A name without an A-label form goes
	// to the library as it came, and the DNS holds no name of that form.
	//
	// Such a name does not end the check as a sender does. The check of a
	// sender reads the HELO name too, and a client would otherwise send a
	// name of that kind to get past the policy of its sender.
	if heloErr != nil {
		logger.DebugContext(ctx, "the HELO name has no A-label form, and the SPF check reads it as it came",
			slog.String("helo", helo), slog.String("error", heloErr.Error()))
	}

	opts := []spf.Option{spf.WithContext(ctx)}
	if s.resolver != nil {
		opts = append(opts, spf.WithResolver(s.resolver))
	}

	// The error says which part of the policy matched, also for a pass.
	result, _ := spf.CheckHostWithSender(tcpAddr.IP, helo, checkSender, opts...)
	return SPFResult{Result: result, Domain: domain}
}

func (s *SPFChecker) check(ctx context.Context, peer smtpd.Peer, sender string) error {
	switch s.Check(ctx, peer, sender).Result {
	case spf.Fail:
		smtpd.LoggerFromContext(ctx).WarnContext(ctx, "SPF check failed",
			slog.String("sender", sender), slog.String("helo", peer.HeloName))
		return smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 23}, Message: "SPF check failed"}
	case spf.TempError:
		return smtpd.Error{Code: 451, Enhanced: smtpd.EnhancedCode{4, 7, 24}, Message: "SPF check temporary error"}
	case spf.PermError:
		return smtpd.Error{Code: 550, Enhanced: smtpd.EnhancedCode{5, 7, 24}, Message: "SPF check permanent error"}
	}
	return nil
}

// spfDomain gives the domain that the SPF library checks. The library takes the
// HELO name for a sender without an "@" and for one with nothing after it.
func spfDomain(helo, sender string) string {
	if at := strings.LastIndexByte(sender, '@'); at >= 0 && at+1 < len(sender) {
		return sender[at+1:]
	}
	return helo
}

// spfSender gives the sender in the form that the SPF library reads.
//
// The library takes the domain after the first "@" of the sender, and the
// local part before it for the %{l} macro. RFC 5321 lets a quoted local part
// carry an "@" of its own, as in `"x@attacker.example"@victim.example`. The
// library would then check a name that does not exist, get none, and let a
// sender of every domain past the policy of that domain.
//
// The domain therefore comes from the last "@", in the A-label form. The
// library has no way to carry an "@" in the local part, so it becomes "%40".
// The %{l} and %{s} macros then read "x@y" as they read "x%40y". The DNS
// client of Go refuses a name with a "%" or an "@" before it sends a query,
// so the two forms meet the same records through it. A resolver from
// WithSPFResolver that looks such a name up reads the two as one.
func spfSender(sender string) (string, error) {
	at := strings.LastIndexByte(sender, '@')
	if at < 0 {
		return sender, nil
	}

	domain, err := asciiDomain(sender[at+1:])
	if err != nil {
		return "", err
	}

	local := strings.ReplaceAll(sender[:at], "@", "%40")
	return local + "@" + domain, nil
}

// spfIDNA converts a label of Unicode to its A-label. It maps the label as
// idna.Lookup does, such as to lower case, and it refuses a label without an
// A-label form.
//
// Unlike idna.Lookup, it takes the characters of US-ASCII that the DNS holds,
// such as an underscore, and a hyphen in any place. The URL Standard of the
// WHATWG reads a domain for a lookup with the same two rules.
var spfIDNA = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.StrictDomainName(false),
	idna.CheckHyphens(false),
)

// spfLabelSeparators replaces the three characters that IDNA maps to a full
// stop. RFC 3490 section 3.1 reads each of them as a dot between two labels.
// TestSPFLabelSeparatorsAreComplete holds that spfIDNA maps no other one.
var spfLabelSeparators = strings.NewReplacer(
	"\u3002", ".", // IDEOGRAPHIC FULL STOP
	"\uFF0E", ".", // FULLWIDTH FULL STOP
	"\uFF61", ".", // HALFWIDTH IDEOGRAPHIC FULL STOP
)

// asciiDomain gives a domain in the A-label form, which RFC 6531 section 3.2
// asks for before a lookup in the DNS.
//
// A label in US-ASCII stays as it came, in a domain of Unicode as well. The
// rules of IDNA read a domain as a whole, and they refuse labels in US-ASCII
// that the DNS holds, such as "xn--zz", or "1abc" beside a label of
// right-to-left text. A check that gave none for such a domain would let a
// sender past a policy that the A-label spelling of the domain meets.
//
// The domain splits at every character that IDNA reads as a full stop, and
// not at the full stop alone. A label in US-ASCII after an ideographic full
// stop would otherwise reach spfIDNA together with the label before it.
func asciiDomain(domain string) (string, error) {
	labels := strings.Split(spfLabelSeparators.Replace(domain), ".")
	for i, label := range labels {
		if isASCII(label) {
			continue
		}

		ascii, err := spfIDNA.ToASCII(label)
		if err != nil {
			return "", fmt.Errorf("the label %q of the domain %q has no A-label form: %w", label, domain, err)
		}
		labels[i] = ascii
	}

	return strings.Join(labels, "."), nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// Compile-time interface assertions.
var (
	_ PeerCheck = (*SPFChecker)(nil).HeloCheck
	_ AddrCheck = (*SPFChecker)(nil).SenderCheck
	_ DataCheck = (*SPFChecker)(nil).DataCheck
)
