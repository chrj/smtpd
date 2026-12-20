package smtptest

import (
	"bytes"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// pipeBufferSize is the number of bytes that one direction of a pipe holds
// before a write waits for the other end to read.
//
// The buffer makes a pipe act as a TCP socket does at the end of a TLS
// session. Both ends write a close_notify alert there, and neither end reads.
// Without a buffer, each write waits for the other until a deadline ends
// both.
const pipeBufferSize = 64 << 10

// newPipe returns the two ends of an in-memory connection. It works as
// net.Pipe does, but each direction holds up to pipeBufferSize bytes.
//
// The deadlines use timers of the goroutine that sets them. Inside a
// testing/synctest bubble, the fake clock of the bubble controls them.
func newPipe() (*pipeConn, *pipeConn) {
	toA := newPipeBuffer()
	toB := newPipeBuffer()

	a := &pipeConn{
		in:            toA,
		out:           toB,
		local:         pipeAddr{},
		remote:        pipeAddr{},
		readDeadline:  newPipeDeadline(),
		writeDeadline: newPipeDeadline(),
		writing:       make(chan struct{}, 1),
		closed:        make(chan struct{}),
	}
	b := &pipeConn{
		in:            toB,
		out:           toA,
		local:         pipeAddr{},
		remote:        pipeAddr{},
		readDeadline:  newPipeDeadline(),
		writeDeadline: newPipeDeadline(),
		writing:       make(chan struct{}, 1),
		closed:        make(chan struct{}),
	}

	return a, b
}

// pipeConn is one end of a connection from newPipe.
//
// A write after the other end closed returns no error, and the data is lost.
// The first write to a TCP socket that the peer closed acts in the same way.
type pipeConn struct {
	in  *pipeBuffer // what this end reads
	out *pipeBuffer // what the other end reads

	// local and remote are the addresses of the two ends. Both are the
	// address of the pipe, unless dial set the address of a client.
	local  net.Addr
	remote net.Addr

	readDeadline  *pipeDeadline
	writeDeadline *pipeDeadline

	// writing holds a token while a Write runs. A Write keeps it for all of
	// p, so that the data of two Writes does not mix, as on a TCP socket.
	// It is a channel and not a mutex, because a synctest bubble does not
	// count a goroutine that waits for a mutex as blocked. A Write that
	// waits for the token also stops at its deadline and at Close.
	writing chan struct{}

	once   sync.Once
	closed chan struct{}
}

// Read reads what the other end wrote. It returns io.EOF after the other end
// closed, once this end read everything that the other end wrote before.
func (c *pipeConn) Read(p []byte) (int, error) {
	for {
		if err := c.check(c.readDeadline); err != nil {
			return 0, err
		}
		if len(p) == 0 {
			return 0, nil
		}

		n, changed, err := c.in.read(p)
		if n > 0 || err != nil {
			return n, err
		}

		if err := c.wait(changed, c.readDeadline); err != nil {
			return 0, err
		}
	}
}

// Write puts p in the buffer of the other end. It waits while the buffer is
// full, and while another Write runs.
func (c *pipeConn) Write(p []byte) (int, error) {
	// The select below takes a ready case at random. The check comes first,
	// so that an end that closed reports the close, as Read does.
	if err := c.check(c.writeDeadline); err != nil {
		return 0, err
	}

	select {
	case c.writing <- struct{}{}:
	case <-c.writeDeadline.expired():
		return 0, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, net.ErrClosed
	}
	defer func() { <-c.writing }()

	written := 0
	for {
		if err := c.check(c.writeDeadline); err != nil {
			return written, err
		}

		n, changed, err := c.out.write(p[written:])
		written += n
		if err != nil {
			return written, err
		}
		if written == len(p) {
			return written, nil
		}
		if n > 0 {
			continue
		}

		if err := c.wait(changed, c.writeDeadline); err != nil {
			return written, err
		}
	}
}

// check returns net.ErrClosed after Close, and os.ErrDeadlineExceeded after
// the deadline d. A closed end reports the close first.
func (c *pipeConn) check(d *pipeDeadline) error {
	if isClosed(c.closed) {
		return net.ErrClosed
	}
	if isClosed(d.expired()) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

// wait waits until changed closes. It returns an error when this end closes
// or the deadline d passes first.
func (c *pipeConn) wait(changed <-chan struct{}, d *pipeDeadline) error {
	select {
	case <-changed:
		return nil
	case <-d.expired():
		return os.ErrDeadlineExceeded
	case <-c.closed:
		return net.ErrClosed
	}
}

// Close closes this end. A Read and a Write that wait on this end return
// net.ErrClosed. The other end reads what this end wrote, and then io.EOF.
// The second call and every call after it does nothing.
func (c *pipeConn) Close() error {
	c.once.Do(func() {
		close(c.closed)
		c.in.closeReader()
		c.out.closeWriter()
	})
	return nil
}

func (c *pipeConn) LocalAddr() net.Addr  { return c.local }
func (c *pipeConn) RemoteAddr() net.Addr { return c.remote }

func (c *pipeConn) SetDeadline(t time.Time) error {
	if isClosed(c.closed) {
		return net.ErrClosed
	}
	c.readDeadline.set(t)
	c.writeDeadline.set(t)
	return nil
}

func (c *pipeConn) SetReadDeadline(t time.Time) error {
	if isClosed(c.closed) {
		return net.ErrClosed
	}
	c.readDeadline.set(t)
	return nil
}

func (c *pipeConn) SetWriteDeadline(t time.Time) error {
	if isClosed(c.closed) {
		return net.ErrClosed
	}
	c.writeDeadline.set(t)
	return nil
}

// pipeBuffer holds one direction of a pipe: what one end wrote and the other
// end did not read yet.
type pipeBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer

	// writerClosed is true after the writing end closed. The reader gets
	// io.EOF when data is empty.
	writerClosed bool

	// readerClosed is true after the reading end closed. A write then
	// discards its data.
	readerClosed bool

	// changed closes at the next change of the buffer, and a new channel
	// takes its place. A Read and a Write that wait, wait on it.
	changed chan struct{}
}

func newPipeBuffer() *pipeBuffer {
	return &pipeBuffer{changed: make(chan struct{})}
}

// read moves data into p. When there is no data, it returns the channel to
// wait on.
func (b *pipeBuffer) read(p []byte) (int, <-chan struct{}, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.data.Len() > 0 {
		n, _ := b.data.Read(p)
		b.signal()
		return n, nil, nil
	}
	if b.writerClosed {
		return 0, nil, io.EOF
	}
	return 0, b.changed, nil
}

// write moves as much of p into the buffer as fits. When nothing fits, it
// returns the channel to wait on.
//
// It returns net.ErrClosed after the writing end closed. A Write can pass its
// check just before Close of its end, and the reader can have read io.EOF
// already, so no data must come after that.
func (b *pipeBuffer) write(p []byte) (int, <-chan struct{}, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.writerClosed {
		return 0, nil, net.ErrClosed
	}
	if b.readerClosed {
		return len(p), nil, nil
	}

	n := min(len(p), pipeBufferSize-b.data.Len())
	if n == 0 {
		return 0, b.changed, nil
	}

	b.data.Write(p[:n])
	b.signal()
	return n, nil, nil
}

// closeReader discards the data, and every write after it.
func (b *pipeBuffer) closeReader() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.readerClosed = true
	b.data.Reset()
	b.signal()
}

// closeWriter makes the reader get io.EOF after the data.
func (b *pipeBuffer) closeWriter() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.writerClosed = true
	b.signal()
}

// signal wakes every Read and Write that waits. The caller holds mu.
func (b *pipeBuffer) signal() {
	close(b.changed)
	b.changed = make(chan struct{})
}

// pipeDeadline is the deadline of one direction of a pipeConn. Its channel
// closes when the deadline passes.
type pipeDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func newPipeDeadline() *pipeDeadline {
	return &pipeDeadline{cancel: make(chan struct{})}
}

// set moves the deadline to t. The zero time removes it.
//
// A Read or a Write that waits keeps the channel that it got. The channel
// stays the same until the deadline passes, so a wait sees the new deadline
// too.
func (d *pipeDeadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	// When Stop fails, the timer fired. Its function closes cancel, so wait
	// for that before cancel changes.
	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel
	}
	d.timer = nil

	if isClosed(d.cancel) {
		d.cancel = make(chan struct{})
	}

	if t.IsZero() {
		return
	}

	wait := time.Until(t)
	if wait <= 0 {
		close(d.cancel)
		return
	}

	cancel := d.cancel
	d.timer = time.AfterFunc(wait, func() { close(cancel) })
}

// expired returns the channel that closes when the deadline passes.
func (d *pipeDeadline) expired() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.cancel
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
