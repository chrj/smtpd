package smtpd

import (
	"bufio"
	"io"
)

// NewCRLFReader returns a reader that gives the text of r with a CRLF at the
// end of each line. It writes a CR before each LF that has none, and it
// leaves everything else as it is.
//
// Envelope.Data gives the line breaks of a DATA message as LF, and those of a
// BDAT message as the client sent them. Use this reader where the octets
// count, such as for a DKIM signature, which covers the form with CRLF, or for
// a hash of the message:
//
//	body, err := io.ReadAll(smtpd.NewCRLFReader(env.Data))
//
// A DATA message does not show whether an LF was a line break or stood alone,
// so an LF that stood alone gets a CR as well. The writer of Client.Data in
// net/smtp does the same. For the same reason, a CR that stood alone right
// before a line break of a DATA message is lost: CR CR LF gives CR LF. RFC
// 5322 permits neither of the two in a message.
//
// Do not use the reader for a message of BodyBinaryMIME, which has no lines.
//
// The reader reads ahead, so do not read from r after it.
func NewCRLFReader(r io.Reader) io.Reader {
	return &crlfReader{r: bufio.NewReader(r)}
}

type crlfReader struct {
	r *bufio.Reader

	// last is the octet before the next one.
	last byte

	// pendingLF says that the CR of a line break is out and its LF is not.
	pendingLF bool
}

func (c *crlfReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if c.pendingLF {
			c.pendingLF = false
			c.last = '\n'
			p[n] = '\n'
			n++
			continue
		}

		// The next octet can take a while to arrive on a connection, so the
		// caller first gets what is here.
		if n > 0 && c.r.Buffered() == 0 {
			return n, nil
		}

		b, err := c.r.ReadByte()
		if err != nil {
			return n, err
		}
		if b == '\n' && c.last != '\r' {
			b = '\r'
			c.pendingLF = true
		}
		c.last = b
		p[n] = b
		n++
	}
	return n, nil
}
