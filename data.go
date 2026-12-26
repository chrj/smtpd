package smtpd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
)

func (s *session) handleDATA(ctx context.Context, cmd *command) context.Context {
	ctx, _ = phasedLoggerFromContext(ctx, "data")

	// RFC 3030 keeps the two ways of sending a message apart. The dot that
	// ends a DATA message has no meaning in the octets of a chunk, and a
	// message that already arrived in chunks is not a DATA message.
	//
	// This stands before the envelope, and not after it: the handler of a
	// chunked message runs on a goroutine of its own and can write to the
	// envelope, so the session reads nothing out of it while that lasts.
	if s.chunk != nil {
		return s.replyEnhanced(ctx, 503, EnhancedCode{5, 5, 1}, "DATA cannot follow BDAT in the same transaction")
	}

	if s.envelope == nil || len(s.envelope.Recipients) == 0 {
		return s.replyEnhanced(ctx, 503, EnhancedCode{5, 5, 1}, "Missing RCPT TO command.")
	}

	if s.envelope.BodyType == BodyBinaryMIME {
		return s.replyEnhanced(ctx, 503, EnhancedCode{5, 5, 1}, "A BINARYMIME message needs BDAT")
	}

	ctx, err := s.server.checkDataPreflight(ctx, s.peer, s.envelope)
	if err != nil {
		return s.replyError(ctx, err)
	}

	ctx = s.reply(ctx, 354, "Go ahead. End your data with <CR><LF>.<CR><LF>")
	_ = s.conn.SetDeadline(time.Now().Add(s.server.DataTimeout))

	body := &dataReader{
		r:   &dotReader{r: s.reader},
		max: s.server.MaxMessageSize,
	}
	s.envelope.Data = body

	ctx, deliverErr := s.deliver(ctx)

	// Always drain+close so the SMTP stream stays in sync even if the
	// handler bailed out early or forgot to close.
	_ = body.Close()

	// The error of the handler goes to the log here, whatever the reply. A
	// 552 or a broken connection stands in the place of the reply to it.
	logHandlerError(ctx, deliverErr, body.cause())

	// A read of the message that failed leaves the session without a place
	// in the stream: it cannot know how much of the message is still on the
	// wire, and the next line that it reads can be one of the message. The
	// session closes, without a reply, as the README gives for a message that
	// times out. This comes before the size, because a 552 resets the
	// transaction and goes on. The Disconnect hooks read the cause.
	if body.readErr != nil && !errors.Is(body.readErr, io.EOF) {
		s.setErr(body.readErr)
		return s.close(ctx)
	}

	// A handler that asked for a drop gets it, also for a message that was
	// too large. The reset comes first, and the session closes after the
	// command, so the Reset hooks run before the Disconnect hooks.
	if errors.Is(deliverErr, ErrDropConnection) {
		return s.reset(s.replyDeliveryError(ctx, deliverErr))
	}

	if body.tooBig {
		ctx = s.replyDeliveryError(ctx, Error{
			Code:     552,
			Enhanced: EnhancedCode{5, 3, 4},
			Message: fmt.Sprintf(
				"Message exceeded max message size of %d bytes",
				s.server.MaxMessageSize,
			),
		})

		// The client was still sending when the drain gave up, so the rest
		// of the message is on the wire. Reading it costs without bound, and
		// leaving it would make the session read the body of the message as
		// SMTP commands. Close instead.
		if body.abandoned {
			return s.close(ctx)
		}

		return s.reset(ctx)
	}

	if deliverErr != nil {
		return s.reset(s.replyDeliveryError(ctx, deliverErr))
	}

	return s.reset(s.replyDelivery(ctx, "Thank you."))

}

// dataReader wraps the DATA dot-stream. Read returns errMessageTooLarge
// once the body crosses MaxMessageSize; Close drains whatever the handler
// didn't read so the next SMTP command lands on a clean boundary.
type dataReader struct {
	r   io.Reader
	max int

	n         int
	tooBig    bool
	abandoned bool
	readErr   error
	closed    bool
}

func (d *dataReader) Read(p []byte) (int, error) {
	if d.closed {
		return 0, io.EOF
	}
	if d.tooBig {
		return 0, errMessageTooLarge
	}

	// A read that failed leaves the connection in a state that nothing
	// knows, so every read after it gives the same error. The handler and
	// the session then see one cause: a second read of a connection that
	// timed out gives a new error that is not equal to the first one.
	if d.readErr != nil {
		return 0, d.readErr
	}

	n, err := d.r.Read(p)

	// The read error is kept before the size is read, so that a read that
	// fails and crosses the limit as well does not hide it. The session ends
	// after any read that failed.
	if err != nil && !errors.Is(err, io.EOF) {
		d.readErr = err
	}

	// The count holds every octet that the reader took off the stream, so
	// that the drain in Close reads no more than its limit in all. The caller
	// gets no octet past max, and never a count below zero, also for a max
	// below zero. The room is taken before the count grows, and the count
	// stops at the largest int, so that neither wraps.
	room := max(d.max-d.n, 0)
	d.n += min(n, math.MaxInt-d.n)
	if n > room {
		d.tooBig = true
		return room, errMessageTooLarge
	}
	return n, err
}

// cause gives the error that the body gave the handler, or nil. Read gives
// errMessageTooLarge for a message that is too large, and the error of the
// connection for a read that failed. Call it after Close, which reads the
// rest of the message.
func (d *dataReader) cause() error {
	if d.tooBig {
		return errMessageTooLarge
	}
	return d.readErr
}

func (d *dataReader) Close() error {
	if d.closed {
		return nil
	}
	d.closed = true

	// A read that failed ends the session, so the rest of the message is not
	// read, and the error stays the one that the handler saw.
	if d.readErr != nil {
		return d.readErr
	}

	// Keep draining to detect oversize even if the handler stopped reading
	// early, and to re-sync the protocol past <CRLF>.<CRLF>. Reading stops
	// at twice the limit: that reaches the end of a message that is a little
	// over it, and it bounds the work for a client that keeps sending. The
	// caller closes the connection when the message does not end by then.
	//
	// The count of the reader is an int, so the limit stops at the largest
	// int: 2 GiB on a 32-bit platform.
	limit := int(min(drainLimit(int64(d.max)), math.MaxInt))

	buf := make([]byte, 4096)
	for d.n < limit {
		want := min(len(buf), limit-d.n)
		n, err := d.r.Read(buf[:want])
		d.n += n
		if d.n > d.max {
			d.tooBig = true
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				d.readErr = err
				return err
			}
			return nil
		}
	}

	// The drain reached its limit, and the message is whole only when its end
	// comes next. Any octet before the end means that the rest of the message
	// is still on the wire. That octet takes the message past max as well: at
	// a max of the largest int, the limit is max itself, so a message that
	// reached it was not too large yet.
	n, err := d.r.Read(buf[:1])
	if n == 0 && errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil && !errors.Is(err, io.EOF) {
		d.readErr = err
		return err
	}

	d.tooBig = true
	d.abandoned = true
	return nil
}

var errMessageTooLarge = errors.New("smtpd: message exceeded max size")

// drainLimit gives the number of octets that the server reads of input that
// it does not take: twice max, the largest message. That reaches the end of a
// message that is a little over the limit, and it bounds the work for a
// client that keeps sending. The DATA drain and a refused chunk of BDAT read
// it.
//
// The double is in int64, so a 32-bit platform keeps it past the largest int.
// It stops at the largest int64, so a large max does not wrap to a negative
// limit that no input fits below.
func drainLimit(max int64) int64 {
	if max > math.MaxInt64/2 {
		return math.MaxInt64
	}
	return 2 * max
}

// dotState says where in a line a dotReader stands, and which octets it took
// off the stream and did not give to the caller yet.
type dotState int

const (
	// dotLineStart: nothing. The next octet is the first one of a line.
	dotLineStart dotState = iota

	// dotLeading: a dot, as the first octet of a line.
	dotLeading

	// dotLeadingCR: a dot and a CR, as the first two octets of a line.
	dotLeadingCR

	// dotCR: nothing. The last octet was a CR, and the octet after it says
	// whether a line break stands here.
	dotCR

	// dotInLine: nothing. The next octet is one inside a line.
	dotInLine

	// dotEnd: the line that ends the message.
	dotEnd
)

// dotReader reads the body of a DATA message and takes the framing of RFC
// 5321 section 4.5.2 off it. A line that holds one dot and nothing else ends
// the message, and a longer line that begins with a dot loses that dot.
//
// <CRLF> is the one line break that the reader knows. RFC 5321 section 2.3.8
// gives no other one, and section 4.1.1.4 names <LF>.<LF> as a sequence that
// must not end a message. A CR or an LF that stands alone is therefore an
// octet of the line it stands in. No line begins after it, so a dot after it
// does not end the message, and it stays in the body.
//
// The end of the message is where the session starts to read commands again.
// A reader that finds it too early gives the rest of the message to the
// command loop. A client behind a relay then writes commands of its own into
// the session of that relay. textproto.Reader.DotReader does that: it takes a
// bare LF as a line break, so it cannot stand here.
//
// Read gives every other octet as it came, also the <CRLF> of each line.
type dotReader struct {
	r     *bufio.Reader
	state dotState
}

// Read gives io.EOF at the end of the message, and io.ErrUnexpectedEOF for a
// stream that stops before it.
func (d *dotReader) Read(p []byte) (int, error) {
	n := 0

	for n < len(p) && d.state != dotEnd {
		c, err := d.r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return n, err
		}

		switch d.state {
		case dotLineStart:
			if c == '.' {
				d.state = dotLeading
				continue
			}
			d.state = afterOctet(c)

		case dotLeading:
			if c == '\r' {
				d.state = dotLeadingCR
				continue
			}
			// The line goes on after the dot, so the dot was the escape.
			d.state = afterOctet(c)

		case dotLeadingCR:
			if c == '\n' {
				d.state = dotEnd
				continue
			}
			// The line goes on after the dot, so the dot was the escape. The
			// CR goes to the caller, and c goes back to the stream. The next
			// turn reads c as the octet after that CR.
			if err := d.r.UnreadByte(); err != nil {
				return n, fmt.Errorf("smtpd: put an octet of the message back on the stream: %w", err)
			}
			c = '\r'
			d.state = dotCR

		case dotCR:
			if c == '\n' {
				d.state = dotLineStart
			} else {
				d.state = afterOctet(c)
			}

		case dotInLine:
			d.state = afterOctet(c)
		}

		p[n] = c
		n++
	}

	if d.state == dotEnd {
		return n, io.EOF
	}
	return n, nil
}

// afterOctet gives the state after c, an octet that goes to the caller and
// that does not end a line.
func afterOctet(c byte) dotState {
	if c == '\r' {
		return dotCR
	}
	return dotInLine
}
