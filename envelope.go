package smtpd

import (
	"io"
	"slices"
	"strings"
)

// BodyType is the value of the BODY parameter of MAIL FROM. RFC 1652 gives
// the first two values, and RFC 3030 adds the third.
type BodyType string

const (
	// Body7Bit is a message of 7-bit text, which is what a client that sends
	// no BODY parameter means.
	Body7Bit BodyType = "7BIT"

	// Body8BitMIME is a message of 8-bit text with lines.
	Body8BitMIME BodyType = "8BITMIME"

	// BodyBinaryMIME is a message of octets without a line structure. RFC
	// 3030 gives it to BDAT alone: the server answers 503 to a DATA command
	// for such a message, because the dot that ends a DATA message has no
	// meaning in binary content.
	BodyBinaryMIME BodyType = "BINARYMIME"
)

// Envelope holds a message. Data is a streaming body that the handler
// must fully read and Close. The server drains and closes it on return
// from the handler regardless, to keep the SMTP protocol in sync.
//
// A message that arrives in BDAT chunks gives Data the chunks as they come,
// so a handler that reads it to the end waits for the last chunk. Close on
// such a body does nothing: the session owns the stream, because it still has
// to read the rest of the message off the wire.
type Envelope struct {
	Sender string

	// Recipients holds one address for each RCPT TO that the server took, in
	// the order that they came. In LMTP, the server writes one reply for each
	// address at the end of the message, and RejectRecipient takes an index
	// into the list. A handler of an LMTP server must therefore not add,
	// remove or reorder its addresses.
	Recipients []string

	// Data gives the message as the client sent it, with <CRLF> at the end of
	// each line. For a DATA message, the server takes off only the dot that
	// ends the message and the dots that escape a dot at the start of a line.
	Data io.ReadCloser

	// BodyType is the value of the BODY parameter of MAIL FROM. The empty
	// string means that the client sent no BODY parameter, which RFC 1652
	// reads as a message of 7-bit text.
	//
	// A message of BodyBinaryMIME arrives through BDAT, and Data gives its
	// octets as they came. Such a message carries no line structure, so a
	// handler that writes it on must keep it whole.
	BodyType BodyType

	// SMTPUTF8 says that the client sent the SMTPUTF8 parameter of RFC 6531
	// with MAIL FROM. Such a transaction takes an address of Unicode in
	// UTF-8 in Sender and Recipients, and the message carries headers in
	// UTF-8 as well.
	//
	// A server without Server.EnableSMTPUTF8 offers the extension to no
	// client, so the parameter never arrives and the field is always false
	// there. Such a server reads an address as it did before the extension,
	// which leaves a value of Unicode possible in Sender and Recipients.
	//
	// A handler that hands the message to another server must send the
	// parameter on, and must find a server that offers the extension. A
	// server without it takes none of these addresses.
	SMTPUTF8 bool

	// DSN holds the delivery status notification parameters of RFC 3461
	// that came with the transaction. It is nil when the server runs
	// without Server.EnableDSN, and nil when the client sent none of the
	// parameters.
	DSN *DSN

	// recipientErrs holds the answer that each recipient of an LMTP delivery
	// gets, as RejectRecipient recorded it. Index i belongs to address i of
	// Recipients, and nil there gives that recipient the reply of the
	// message.
	recipientErrs []error
}

// Prepend puts text in front of the message, such as a header field. The text
// must end with <CRLF>. A later call puts its text in front of the earlier one.
//
// Call it from a hook that has the message: CheckData, or the Handler of a
// middleware. In CheckDataPreflight the message is not there yet, and the text
// does not reach it. The text does not count for Server.MaxMessageSize.
//
// On an envelope without Data, the text becomes the whole message.
//
// Prepend changes no character of text. A value of the client inside it, such
// as Peer.HeloName, can hold characters that have a meaning in a header field.
// Received makes such a value safe for its own field.
func (e *Envelope) Prepend(text string) {
	if e.Data == nil {
		e.Data = io.NopCloser(strings.NewReader(text))
		return
	}

	e.Data = prependedData{
		Reader: io.MultiReader(strings.NewReader(text), e.Data),
		Closer: e.Data,
	}
}

// prependedData is a message with text in front of it. Close goes to the
// message itself.
type prependedData struct {
	io.Reader
	io.Closer
}

// preflightCopy gives the envelope that a CheckDataPreflight hook reads. It
// shares no slice and no pointer with e, so a change to it does not reach the
// transaction. Data is nil, because the message is not there yet.
func (e *Envelope) preflightCopy() Envelope {
	c := *e
	c.Recipients = slices.Clone(e.Recipients)
	c.Data = nil
	c.recipientErrs = nil

	if e.DSN != nil {
		dsn := *e.DSN
		dsn.Recipients = slices.Clone(e.DSN.Recipients)
		c.DSN = &dsn
	}

	return c
}
