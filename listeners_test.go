package smtpd_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chrj/smtpd/v2"
	"github.com/chrj/smtpd/v2/smtptest"
)

// serveTwo runs server on two listeners at the same time. Each channel gives
// the result of the Serve call for the listener at the same index.
func serveTwo(t *testing.T, server *smtpd.Server) ([2]net.Listener, [2]chan error) {
	t.Helper()

	var listeners [2]net.Listener
	var served [2]chan error
	for i := range listeners {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen failed: %v", err)
		}
		listeners[i] = l
		served[i] = make(chan error, 1)
	}
	for i, l := range listeners {
		go func() { served[i] <- server.Serve(l) }()
	}

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
		for _, l := range listeners {
			_ = l.Close()
		}
	})
	return listeners, served
}

// waitServe gives the result of one Serve call, and fails the test when there
// is none after three seconds.
func waitServe(t *testing.T, served <-chan error) error {
	t.Helper()

	select {
	case err := <-served:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return within 3s")
		return nil
	}
}

// TestShutdownClosesEveryListener verifies that one call to Shutdown ends
// every Serve call of the server, and the sessions of each of them.
func TestShutdownClosesEveryListener(t *testing.T) {
	t.Parallel()

	server := &smtpd.Server{Logger: testLogger(t)}
	listeners, served := serveTwo(t, server)

	var clients [2]*rawClient
	for i, l := range listeners {
		clients[i] = dialRaw(t, l.Addr().String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown() = %v, want nil", err)
	}

	for i := range listeners {
		if got, want := clients[i].line(), "421 Shutting down, closing the connection"; got != want {
			t.Errorf("reply on listener %d = %q, want %q", i, got, want)
		}
		if err := waitServe(t, served[i]); !errors.Is(err, smtpd.ErrServerClosed) {
			t.Errorf("Serve() on listener %d = %v, want %v", i, err, smtpd.ErrServerClosed)
		}
	}

	if err := server.Shutdown(ctx); err != nil {
		t.Errorf("the second Shutdown() = %v, want nil", err)
	}
}

// TestMaxConnectionsCountsEveryListener verifies that the listeners of one
// server share the limit, and that a session that ends gives its place to a
// client of either listener.
func TestMaxConnectionsCountsEveryListener(t *testing.T) {
	t.Parallel()

	const busy = "421 Too busy. Try again later."

	listeners, _ := serveTwo(t, &smtpd.Server{
		Hostname:       "mx.example.org",
		Logger:         testLogger(t),
		MaxConnections: 1,
	})
	first, second := listeners[0].Addr().String(), listeners[1].Addr().String()

	c := dialRaw(t, first)
	if got, want := c.banner, "220 mx.example.org ESMTP ready."; got != want {
		t.Fatalf("greeting on the first listener = %q, want %q", got, want)
	}
	if got := dialRaw(t, second).banner; got != busy {
		t.Fatalf("greeting on the second listener = %q, want %q", got, busy)
	}

	c.send("QUIT")

	// The place is free a moment after the client read the reply to QUIT.
	deadline := time.Now().Add(3 * time.Second)
	for {
		got := dialRaw(t, second).banner
		if got == "220 mx.example.org ESMTP ready." {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("greeting on the second listener 3s after QUIT = %q, want a 220", got)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestServeGoesOnAfterAnotherListenerStops verifies that a listener that
// fails ends its own Serve call alone, and that Shutdown does not report it.
func TestServeGoesOnAfterAnotherListenerStops(t *testing.T) {
	t.Parallel()

	for i, name := range []string{"the first one stops", "the second one stops"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := &smtpd.Server{Logger: testLogger(t)}
			listeners, served := serveTwo(t, server)
			for _, l := range listeners {
				dialRaw(t, l.Addr().String()).send("QUIT")
			}

			_ = listeners[i].Close()
			if err := waitServe(t, served[i]); !errors.Is(err, net.ErrClosed) {
				t.Errorf("Serve() on the closed listener = %v, want %v", err, net.ErrClosed)
			}

			other := 1 - i
			c := dialRaw(t, listeners[other].Addr().String())
			if got, want := c.send("QUIT"), "221 OK, bye"; got != want {
				t.Errorf("QUIT on the other listener = %q, want %q", got, want)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := server.Shutdown(ctx); err != nil {
				t.Errorf("Shutdown() = %v, want nil", err)
			}
			if err := waitServe(t, served[other]); !errors.Is(err, smtpd.ErrServerClosed) {
				t.Errorf("Serve() on the other listener = %v, want %v", err, smtpd.ErrServerClosed)
			}
		})
	}
}

// closeHookListener calls afterClose once, right after its first Close.
type closeHookListener struct {
	net.Listener
	afterClose func()
	called     atomic.Bool
}

func (l *closeHookListener) Close() error {
	err := l.Listener.Close()
	if l.called.CompareAndSwap(false, true) {
		l.afterClose()
	}
	return err
}

// TestShutdownWhileServeClosesItsListener calls Shutdown at the moment that a
// Serve call with a refused configuration closed its listener. Shutdown must
// not close that listener again and report the error of it.
func TestShutdownWhileServeClosesItsListener(t *testing.T) {
	t.Parallel()

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}

	server := &smtpd.Server{Logger: testLogger(t), MaxMessageSize: -1}
	shutdownErr := errors.New("Shutdown did not run")
	l := &closeHookListener{Listener: inner, afterClose: func() {
		shutdownErr = server.Shutdown(context.Background())
	}}

	if err := server.Serve(l); err == nil {
		t.Error("Serve() = nil, want the error of the configuration")
	}
	if shutdownErr != nil {
		t.Errorf("Shutdown() = %v, want nil", shutdownErr)
	}
}

// TestConnectionOverTheLimitReachesDisconnect verifies that the Disconnect
// hooks can tell a connection over MaxConnections from a clean end.
func TestConnectionOverTheLimitReachesDisconnect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		run  func(*testing.T, *smtpd.Server, ...smtpd.Middleware) *smtptest.Server
	}{
		{name: "plain", run: runserver},
		{name: "implicit TLS", run: runImplicitTLSServer},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var connections atomic.Int32
			ts := tc.run(t, &smtpd.Server{MaxConnections: 1, Logger: testLogger(t)}, countConnections(&connections))

			first := ts.Dial()
			_ = dialIdle(t, ts.Addr)

			if err := sessionErr(t, ts); !errors.Is(err, smtpd.ErrTooManyConnections) {
				t.Errorf("Disconnect got %v, want %v", err, smtpd.ErrTooManyConnections)
			}
			if got := connections.Load(); got != 1 {
				t.Errorf("CheckConnection ran %d times, want 1", got)
			}

			if err := first.Quit(); err != nil {
				t.Fatalf("Quit on the first session: %v", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			sessions, err := ts.WaitSessions(ctx, 2)
			if err != nil {
				t.Fatal(err)
			}
			if err := sessions[1].Err; err != nil {
				t.Errorf("Disconnect of the first session got %v, want no error", err)
			}
		})
	}
}
