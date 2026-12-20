package smtptest

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync"

	"github.com/chrj/smtpd/v2"
)

// NewPipeServer starts a server that accepts plain connections over an
// in-memory pipe. The caller must call Close when the test is complete.
//
// See NewUnstartedPipeServer for the use of a pipe server.
func NewPipeServer(h smtpd.Handler) *Server {
	s := NewUnstartedPipeServer(h)
	s.Start()
	return s
}

// NewPipeSTARTTLSServer starts a server that accepts plain connections over
// an in-memory pipe and advertises STARTTLS. The caller must call Close when
// the test is complete.
func NewPipeSTARTTLSServer(h smtpd.Handler) *Server {
	s := NewUnstartedPipeServer(h)
	s.StartSTARTTLS()
	return s
}

// NewPipeTLSServer starts a server that expects TLS from the first byte of a
// connection over an in-memory pipe. The caller must call Close when the test
// is complete.
func NewPipeTLSServer(h smtpd.Handler) *Server {
	s := NewUnstartedPipeServer(h)
	s.StartTLS()
	return s
}

// NewUnstartedPipeServer returns a server that accepts connections over an
// in-memory pipe and gives the messages to h. Change Config and TLS, then
// call one of the Start methods.
//
// Use a pipe server to test a timeout inside a testing/synctest bubble. A
// pipe applies its deadlines in Go, so the fake clock of the bubble controls
// them, and a test that waits for Config.ReadTimeout takes no real time. A
// TCP deadline comes from the operating system, which keeps the real clock.
//
//	synctest.Test(t, func(t *testing.T) {
//		srv := smtptest.NewUnstartedPipeServer(nil)
//		srv.Config.ReadTimeout = time.Minute
//		srv.Start()
//		defer srv.Close()
//
//		c := srv.Dial()
//		defer c.Close()
//
//		time.Sleep(2 * time.Minute)
//		// The server closed the session, and no real time went by.
//	})
//
// Make the server inside the bubble. A bubble controls only the channels and
// the timers that were made inside it.
//
// Dial and DialContext open the connections. A pipe has no address, so Addr
// is "pipe", and Host and Port stay empty and zero. A client library that
// needs an address can take DialContext as its dialer. The server ignores the
// address, so give the library any value, such as "localhost:25".
//
// A pipe carries no IP address. Peer.Addr is the address of the pipe, and
// the server trusts the connection to send XCLIENT and a PROXY header, as it
// trusts a unix socket. Set PeerAddr to give the connections the address of
// a client, such as a TCP address. The server then treats each connection as
// a TCP connection from that address. XCLIENT changes a TCP address, so a
// test of XCLIENT needs PeerAddr.
//
// Each direction of a pipe holds 64 KiB, and a write waits while that buffer
// is full, as a write to a TCP socket does. A write after the other end
// closed returns no error, and the data is lost.
func NewUnstartedPipeServer(h smtpd.Handler) *Server {
	return newServer(newPipeListener(), h)
}

// pipeListener is a net.Listener that keeps its connections in memory. Each
// call to dial makes a pipe with newPipe. Accept returns one end of the pipe,
// and dial returns the other end.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

// Accept waits for the next call to dial and returns the server end of its
// pipe. It returns net.ErrClosed after Close.
func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close makes a waiting Accept and a waiting dial return. The connections
// that Accept returned stay open. The second call and every call after it
// does nothing.
func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// Addr returns the address of a pipe, with the network "pipe".
func (l *pipeListener) Addr() net.Addr {
	return pipeAddr{}
}

// dial makes a pipe and waits until Accept takes the server end of it. It
// returns the client end. A peer that is not nil becomes the address of the
// client on both ends: the remote address of the server end, and the local
// address of the client end. Each end gets a copy of a *net.TCPAddr of its
// own, so a later change to peer does not reach the connection.
func (l *pipeListener) dial(ctx context.Context, peer net.Addr) (net.Conn, error) {
	// A select takes a ready case at random, and a waiting Accept makes the
	// hand-over ready. A closed listener and an ended context must fail the
	// dial every time, so they are looked at first.
	if err := l.dialErr(ctx); err != nil {
		return nil, err
	}

	client, server := newPipe()
	if peer != nil {
		client.local = copyAddr(peer)
		server.remote = copyAddr(peer)
	}

	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
	case <-ctx.Done():
	}

	_ = client.Close()
	_ = server.Close()
	return nil, l.dialErr(ctx)
}

// dialErr returns the error of a dial that cannot complete, because the
// listener is closed or ctx ended. It returns nil while a dial can complete.
func (l *pipeListener) dialErr(ctx context.Context) error {
	select {
	case <-l.closed:
		return fmt.Errorf("smtptest: dial the pipe: the server is closed: %w", net.ErrClosed)
	default:
	}

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("smtptest: dial the pipe: the server accepted no connection before the context ended: %w", err)
	}
	return nil
}

// copyAddr returns a copy of addr that a change to addr does not reach. A
// *net.TCPAddr holds its IP in a slice, so the copy gets a slice of its own.
// An address of another type comes back as it is.
func copyAddr(addr net.Addr) net.Addr {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return addr
	}
	c := *tcp
	c.IP = slices.Clone(tcp.IP)
	return &c
}

// pipeAddr is the address of the listener and of both ends of a pipe.
type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }
