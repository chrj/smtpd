// Package smtptest provides utilities for SMTP testing. It runs a real
// smtpd.Server on the loopback interface, so a test can drive an SMTP client
// end to end: over a plain connection, over STARTTLS, or over implicit TLS.
//
// A pipe server runs the same server over an in-memory pipe in place of TCP.
// Use it to test a timeout inside a testing/synctest bubble.
//
// The package follows net/http/httptest. A Server starts on a port that the
// system chooses, and it presents a self-signed certificate for "localhost"
// when the test supplies none. A setup error that a test cannot correct,
// such as a loopback interface that refuses a listener, causes a panic.
//
// Use a Recorder as the handler to read back the messages that the client
// sent. For a test that needs a client and not a client library, Dial
// returns a net/smtp client that already completed the handshake.
package smtptest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"time"

	"github.com/chrj/smtpd/v2"
)

// handshakeTimeout bounds the part of Dial that runs before the test does:
// the connection, the greeting, and the TLS handshake of a transport that
// needs one.
//
// A server that takes a connection and answers nothing holds the client for
// as long as the test runs, and the test then fails on the timeout of the
// whole run, with no line to name the cause. A listener that nobody accepts
// on does that: the connection reaches the queue of the listener and waits
// there.
//
// The deadline comes off once the handshake is over, so a test that drives a
// slow session keeps its own pace.
// A test of the package shortens it, so this is a variable.
var handshakeTimeout = 10 * time.Second

// shutdownTimeout is the time that Close gives the messages in progress
// before it closes their connections.
const shutdownTimeout = 5 * time.Second

// Server is an SMTP server that listens on a port of the loopback interface
// that the system chooses. Use it in end-to-end tests of an SMTP client.
type Server struct {
	// Addr is the "host:port" address of the listener. It is empty until a
	// Start method returns.
	Addr string

	// Host and Port are the two parts of Addr. Host is also the name that
	// smtp.PlainAuth expects. They stay empty and zero for a pipe server, and
	// when the test replaced Listener with a listener that is not TCP.
	Host string
	Port int

	// Listener is the listener that the server accepts on: a TCP listener on
	// the loopback interface, or an in-memory pipe for a pipe server. Replace
	// it before a Start method to serve on a listener of your own.
	Listener net.Listener

	// PeerAddr is the address of the client on each connection of a pipe
	// server. The server reads it as Peer.Addr, so the hooks that check the
	// client go by it, such as middleware.IPAddressRateLimit. The trust of
	// the server in a proxy goes by it too. Nil, the default, gives the
	// address of the pipe, which carries no IP address.
	//
	// Set it before Dial or DialContext. Each connection keeps the address
	// that the field held when it opened, and it keeps a copy of a
	// *net.TCPAddr. So a test can change the field, or the TCP address in
	// it, between two connections. A TCP connection gets the address of the
	// client from the system, so a dial to a TCP server fails while the
	// field is set.
	PeerAddr net.Addr

	// TLS is the TLS configuration of the server. Set it before a Start
	// method to present your own certificate. When it is nil, StartTLS and
	// StartSTARTTLS take Config.TLSConfig, such as one that the code under
	// test built. They add the self-signed certificate for "localhost" only
	// when the configuration holds no certificate of its own. TLS stays nil
	// after a plain Start.
	TLS *tls.Config

	// Config is the server under test. Change its fields and register
	// middleware with Use before a Start method. StartTLS and StartSTARTTLS
	// set Config.TLSConfig to TLS, and they take the TLSConfig that Config
	// already holds when TLS is nil.
	// They also add a Trace hook and a Disconnect hook, after the
	// middleware of the test, that record each session for Sessions, and
	// they wrap ConnContext to give each session a transcript of its own.
	// The ConnContext of the test still runs first.
	Config *smtpd.Server

	// transport records the choice of the Start method, so that Dial can
	// complete the same handshake as the server expects.
	transport transport

	// serveErr carries the result of Serve back to Close. It is nil until a
	// Start method runs, and Close sets it back to nil.
	serveErr chan error

	// sessions holds the sessions that ended, for Sessions.
	sessions list[Session]
}

// transport is the way a client reaches the server.
type transport int

const (
	// plain is SMTP without TLS.
	plain transport = iota
	// starttls is SMTP that a client upgrades with the STARTTLS command.
	starttls
	// implicitTLS is SMTP behind a TLS handshake, as SMTPS on port 465.
	implicitTLS
)

// NewServer starts a server that accepts plain connections and gives the
// messages to h. The caller must call Close when the test is complete.
func NewServer(h smtpd.Handler) *Server {
	s := NewUnstartedServer(h)
	s.Start()
	return s
}

// NewSTARTTLSServer starts a server that accepts plain connections and
// advertises STARTTLS. The caller must call Close when the test is complete.
func NewSTARTTLSServer(h smtpd.Handler) *Server {
	s := NewUnstartedServer(h)
	s.StartSTARTTLS()
	return s
}

// NewTLSServer starts a server that expects TLS from the first byte, as an
// SMTPS service on port 465 does. The caller must call Close when the test
// is complete.
func NewTLSServer(h smtpd.Handler) *Server {
	s := NewUnstartedServer(h)
	s.StartTLS()
	return s
}

// NewUnstartedServer opens a loopback listener and returns a server that
// gives the messages to h. Change Config and TLS, then call one of the Start
// methods.
func NewUnstartedServer(h smtpd.Handler) *Server {
	return newServer(newLocalListener(), h)
}

// newServer returns a server that accepts on l and gives the messages to h.
func newServer(l net.Listener, h smtpd.Handler) *Server {
	return &Server{
		Listener: l,
		Config: &smtpd.Server{
			Hostname: "localhost",
			Handler:  h,
		},
	}
}

// Start serves plain SMTP on the listener. The server does not offer
// STARTTLS.
func (s *Server) Start() {
	s.transport = plain
	s.serve(s.Listener)
}

// StartSTARTTLS serves plain SMTP on the listener and advertises STARTTLS in
// the reply to EHLO.
func (s *Server) StartSTARTTLS() {
	s.Config.TLSConfig = s.tlsConfig()
	s.transport = starttls
	s.serve(s.Listener)
}

// StartTLS wraps the listener in TLS, so the handshake comes before the SMTP
// greeting. This is the SMTPS deployment on port 465.
//
// The server does not advertise STARTTLS on such a connection, because it is
// already secure.
func (s *Server) StartTLS() {
	s.Config.TLSConfig = s.tlsConfig()
	s.transport = implicitTLS
	s.serve(tls.NewListener(s.Listener, s.Config.TLSConfig))
}

// Dial opens a connection to the server and returns a client that is ready
// for MAIL FROM. It completes the handshake that the transport of the server
// needs: it sends STARTTLS to a STARTTLS server, and it does the TLS
// handshake before the greeting for an implicit TLS server.
//
// Each call opens one connection. The caller must call Quit or Close on the
// client.
//
// Dial needs a TCP listener or the pipe of a pipe server. A test that
// replaced Listener must open the connection itself.
func (s *Server) Dial() *smtp.Client {
	if s.Addr == "" {
		panic("smtptest: the server is not started")
	}

	// Serve reports a fault of the accept loop on this channel. Without this
	// check, a server that stopped gives a dial error and hides the reason.
	select {
	case err := <-s.serveErr:
		s.serveErr <- err // Close still needs the value.
		panic(fmt.Sprintf("smtptest: the server on %s stopped: %v", s.Addr, err))
	default:
	}

	// One deadline covers the part of the session that comes before the test:
	// the connection, the greeting, and the STARTTLS handshake below. A
	// server that answers nothing would hold the client until the whole test
	// run times out.
	deadline := time.Now().Add(handshakeTimeout)

	conn := s.dialConn(deadline)
	_ = conn.SetDeadline(deadline)

	c, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		_ = conn.Close()
		panic(fmt.Sprintf("smtptest: read the greeting of %s: %v", s.Addr, err))
	}

	if s.transport == starttls {
		if err := c.StartTLS(s.ClientTLSConfig()); err != nil {
			_ = c.Close()
			panic(fmt.Sprintf("smtptest: STARTTLS on %s: %v", s.Addr, err))
		}
	}

	// The handshake is over, and the test drives the session from here at a
	// pace of its own.
	_ = conn.SetDeadline(time.Time{})

	return c
}

// dialConn opens the connection that Dial reads the greeting on. An implicit
// TLS server needs the handshake first, and the deadline covers the
// connection and that handshake.
//
// The deadline comes from the caller, because the greeting after this takes
// what is left of it.
func (s *Server) dialConn(deadline time.Time) net.Conn {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	conn, err := s.DialContext(ctx, "", "")
	if err != nil {
		panic(err.Error())
	}

	if s.transport != implicitTLS {
		return conn
	}

	tlsConn := tls.Client(conn, s.ClientTLSConfig())
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		panic(fmt.Sprintf("smtptest: TLS handshake with %s: %v", s.Addr, err))
	}
	return tlsConn
}

// DialContext opens a raw connection to the server. It has the signature of
// net.Dialer.DialContext, so a client library under test can take it as its
// dialer. It ignores network and addr: the connection always goes to this
// server, over TCP to Addr or over the pipe of a pipe server.
//
// The connection is raw. The client sends STARTTLS to a STARTTLS server, and
// it starts the TLS handshake with an implicit TLS server. The caller must
// close the connection.
//
// On a pipe server, DialContext waits until the server accepts the
// connection or ctx ends. After Close, it returns an error that wraps
// net.ErrClosed.
func (s *Server) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.Addr == "" {
		return nil, errors.New("smtptest: dial: the server is not started, so call a Start method first")
	}

	if l, ok := s.Listener.(*pipeListener); ok {
		return l.dial(ctx, s.PeerAddr)
	}

	if s.PeerAddr != nil {
		return nil, errors.New("smtptest: dial: PeerAddr needs a pipe server, because a TCP connection gets the address of the client from the system")
	}

	var d net.Dialer

	conn, err := d.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return nil, fmt.Errorf("smtptest: dial %s: %w", s.Addr, err)
	}
	return conn, nil
}

// Close stops the server. A session between two messages ends at once with a
// 421 reply. Close waits five seconds for a message in progress, and it then
// cancels the context of its handler and closes the connection. The second
// call and every call after it does nothing.
func (s *Server) Close() {
	serveErr := s.serveErr
	s.serveErr = nil

	if serveErr == nil {
		// The server never started, so only the listener holds a resource.
		// A close error on an unused listener tells a test nothing.
		_ = s.Listener.Close()
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	switch err := s.Config.Shutdown(ctx); {
	case err == nil:
	case errors.Is(err, net.ErrClosed):
		// A server that stopped on its own already closed the listener. The
		// reason for that stop comes from serveErr below, which is the
		// better message.
	case errors.Is(err, context.DeadlineExceeded):
		// A test that ends with a transaction still open reaches this every
		// time. Shutdown closed those connections, so the server is down.
		// The note goes to stderr because a test failure is the usual cause,
		// and a panic here would hide it.
		fmt.Fprintf(os.Stderr,
			"smtptest: the server on %s still had open sessions after %s, and closed them\n",
			s.Addr, shutdownTimeout)
	default:
		panic(fmt.Sprintf("smtptest: stop the server on %s: %v", s.Addr, err))
	}

	// Serve leaves the listener open when Shutdown reached the server first,
	// because it stops before it registers the close. Close the listener
	// here so that the port is free for the next server.
	_ = s.Listener.Close()

	// Serve reports every fault of the accept loop here. A test that ignores
	// it sees an empty Recorder and no reason for it.
	if err := <-serveErr; err != nil && !errors.Is(err, smtpd.ErrServerClosed) {
		panic(fmt.Sprintf("smtptest: serve on %s: %v", s.Addr, err))
	}
}

// Certificate returns the certificate that the server presents. It returns
// nil when the server serves no TLS.
func (s *Server) Certificate() *x509.Certificate {
	if s.TLS == nil || len(s.TLS.Certificates) == 0 {
		return nil
	}

	cert := s.TLS.Certificates[0]
	if cert.Leaf != nil {
		return cert.Leaf
	}
	if len(cert.Certificate) == 0 {
		return nil
	}

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		panic(fmt.Sprintf("smtptest: parse the certificate of the server: %v", err))
	}
	return leaf
}

// CertPEM returns the certificate of the server in PEM form. Use it for a
// test that must write a trust anchor to a file. It returns nil when the
// server serves no TLS.
func (s *Server) CertPEM() []byte {
	cert := s.Certificate()
	if cert == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// KeyPEM returns the private key of the server in PEM form. Use it with
// CertPEM for a server under test that reads a certificate and a key from
// two files. It returns nil when the server serves no TLS, or when the TLS
// configuration gives its certificate through GetCertificate.
func (s *Server) KeyPEM() []byte {
	if s.TLS == nil || len(s.TLS.Certificates) == 0 {
		return nil
	}

	key := s.TLS.Certificates[0].PrivateKey
	if key == nil {
		return nil
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(fmt.Sprintf("smtptest: marshal the key of the server: %v", err))
	}

	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// ClientTLSConfig returns a TLS configuration for a client that connects to
// this server. It trusts the certificate of the server and it sets the name
// that the client expects. It returns nil when the server serves no TLS.
func (s *Server) ClientTLSConfig() *tls.Config {
	cert := s.Certificate()
	if cert == nil {
		return nil
	}

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	name := "localhost"
	if len(cert.DNSNames) > 0 {
		name = cert.DNSNames[0]
	}

	return &tls.Config{
		RootCAs:    pool,
		ServerName: name,
		MinVersion: tls.VersionTLS12,
	}
}

// tlsConfig returns the TLS configuration for a Start method: TLS, else the
// TLS configuration that Config already holds. It keeps a certificate that
// the test supplied, and it adds the self-signed certificate for "localhost"
// when the test supplied none.
func (s *Server) tlsConfig() *tls.Config {
	switch {
	case s.TLS != nil:
		s.TLS = s.TLS.Clone()
	case s.Config.TLSConfig != nil:
		s.TLS = s.Config.TLSConfig.Clone()
	default:
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	if len(s.TLS.Certificates) == 0 && s.TLS.GetCertificate == nil {
		s.TLS.Certificates = []tls.Certificate{localhostCert()}
	}

	return s.TLS
}

// serve records the address and runs the accept loop in its own goroutine.
// The goroutine stops when Close stops the server.
func (s *Server) serve(l net.Listener) {
	if s.Addr != "" {
		panic("smtptest: the server is already started")
	}

	s.Addr = s.Listener.Addr().String()
	s.Host, s.Port = splitAddr(s.Addr)

	s.Config.ConnContext = withTranscript(s.Config.ConnContext)
	s.Config.Use(smtpd.Middleware{Trace: traceSession, Disconnect: s.recordSession})

	// The goroutine keeps its own reference, because Close clears the field.
	serveErr := make(chan error, 1)
	s.serveErr = serveErr

	go func() {
		serveErr <- s.Config.Serve(l)
	}()
}

// splitAddr divides a "host:port" address. It returns an empty host and a
// zero port for an address that is not TCP, which a listener of the test can
// give.
func splitAddr(addr string) (host string, port int) {
	host, text, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0
	}

	port, err = strconv.Atoi(text)
	if err != nil {
		return "", 0
	}

	return host, port
}

// newLocalListener opens a listener on a port of the loopback interface that
// the system chooses.
func newLocalListener() net.Listener {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		return l
	}

	l6, err6 := net.Listen("tcp6", "[::1]:0")
	if err6 != nil {
		panic(fmt.Sprintf("smtptest: listen on the loopback interface: tcp: %v, tcp6: %v", err, err6))
	}
	return l6
}
