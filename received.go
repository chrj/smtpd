package smtpd

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// Received holds the values of a Received header field, which each server on
// the way of a message puts at the top. RFC 5321 section 4.4 gives its form.
//
// Envelope.Prepend puts it in front of a message:
//
//	env.Prepend(smtpd.Received{Peer: peer, SMTPUTF8: env.SMTPUTF8}.String())
//
// Peer is the only field that must be set.
type Received struct {
	// Peer is the client. The field holds its HELO name, its address, its
	// protocol and its TLS state, and ServerName as the name of this server.
	// It does not hold the user name.
	Peer Peer

	// ClientName is the name that a reverse lookup of the address gave. The
	// empty string gives "unknown". The server does no lookup itself.
	ClientName string

	// ID identifies the message in the log of this server.
	ID string

	// Recipient is the address of the "for" clause. Leave it empty for a
	// message with more than one recipient: the field reaches all of them,
	// and it can show a Bcc.
	Recipient string

	// SMTPUTF8 says that the client sent the SMTPUTF8 parameter. Take it from
	// Envelope.SMTPUTF8.
	SMTPUTF8 bool

	// Time is when the message arrived. The zero value gives the time of the
	// call to String.
	Time time.Time
}

// String gives the whole header field, with its name and a CRLF at the end:
//
//	Received: from mail.example.org (out.example.org [192.0.2.7])
//		by mx.example.net with ESMTPS id 4F2A
//		(version=TLS1.3 cipher=TLS_AES_128_GCM_SHA256)
//		for <user@example.net>;
//		Fri, 25 Dec 2026 10:00:00 +0000
//
// The client chooses its HELO name. In every value, String therefore writes a
// question mark for each character that has a meaning in the field, and for
// each one outside printable US-ASCII. With SMTPUTF8, Recipient keeps the
// printable characters of Unicode.
//
// No line is longer than RFC 5322 permits. String cuts each value after 255
// octets, which is the longest domain. It leaves out a Recipient that is too
// long for an address.
//
// The address of the connection is the only one that stands in brackets, also when
// the HELO name is an address literal. A filter that reads the address of the
// client from the field thus never reads one that the client wrote.
func (r Received) String() string {
	var b strings.Builder

	fmt.Fprintf(&b, "Received: from %s (%s", receivedToken(r.Peer.HeloName), receivedToken(r.ClientName))
	if literal := addressLiteral(r.Peer.Addr); literal != "" {
		fmt.Fprintf(&b, " [%s]", literal)
	}
	fmt.Fprintf(&b, ")\r\n\tby %s with %s", receivedToken(r.Peer.ServerName), r.protocol())
	if r.ID != "" {
		fmt.Fprintf(&b, " id %s", receivedToken(r.ID))
	}
	if r.Peer.TLS != nil {
		version := strings.ReplaceAll(tls.VersionName(r.Peer.TLS.Version), " ", "")
		fmt.Fprintf(&b, "\r\n\t(version=%s cipher=%s)", version, tls.CipherSuiteName(r.Peer.TLS.CipherSuite))
	}
	if r.Recipient != "" && len(r.Recipient) <= maxReceivedRecipient {
		fmt.Fprintf(&b, "\r\n\tfor <%s>", receivedText(r.Recipient, r.SMTPUTF8))
	}

	at := r.Time
	if at.IsZero() {
		at = time.Now()
	}
	fmt.Fprintf(&b, ";\r\n\t%s\r\n", at.Format(time.RFC1123Z))
	return b.String()
}

// protocol gives the value of the "with" clause. RFC 3848 adds an S for TLS
// and an A for AUTH to ESMTP and to LMTP, and RFC 6531 section 4.3 gives the
// names for SMTPUTF8. Plain SMTP has no such names.
func (r Received) protocol() string {
	var name string
	switch r.Peer.Protocol {
	case ESMTP:
		name = "ESMTP"
		if r.SMTPUTF8 {
			name = "UTF8SMTP"
		}
	case LMTP:
		name = "LMTP"
		if r.SMTPUTF8 {
			name = "UTF8LMTP"
		}
	default:
		return "SMTP"
	}

	if r.Peer.TLS != nil {
		name += "S"
	}
	if r.Peer.Username != "" {
		name += "A"
	}
	return name
}

// addressLiteral gives the address in the form of RFC 5321 section 4.1.3,
// without the brackets. It gives the empty string for an address without an
// IP, such as the one of a unix socket.
func addressLiteral(addr net.Addr) string {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return ""
	}
	ip, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok {
		return ""
	}

	ip = ip.Unmap()
	if ip.Is6() {
		return "IPv6:" + ip.String()
	}
	return ip.String()
}

const (
	// maxReceivedToken is the length of the longest domain, from RFC 5321
	// section 4.5.3.1.2.
	maxReceivedToken = 255

	// maxReceivedRecipient is the length of the longest address: a local part
	// of 64 octets, an "@" and a domain.
	maxReceivedRecipient = 64 + 1 + maxReceivedToken
)

// receivedToken gives s in the form of one word of a Received field.
func receivedToken(s string) string {
	if s == "" {
		return "unknown"
	}
	s = receivedText(s, false)
	return s[:min(len(s), maxReceivedToken)]
}

// receivedText replaces each character of s that is not safe inside a Received
// field, and each octet that is not UTF-8. The text is US-ASCII unless utf8 is
// set.
func receivedText(s string, utf8 bool) string {
	return strings.Map(func(c rune) rune {
		switch {
		case strings.ContainsRune(`()<>[]"\;,`, c), c == ' ', c == unicode.ReplacementChar:
			return '?'
		case c > unicode.MaxASCII && !utf8:
			return '?'
		case !unicode.IsPrint(c):
			return '?'
		}
		return c
	}, s)
}
