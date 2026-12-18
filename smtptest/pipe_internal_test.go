package smtptest

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// TestPipeListenerCloseReleasesAWaitingCall verifies that Close ends a call
// that waits for the other side: an Accept with no dial, and a dial with no
// Accept. A server that stops must not hold either side.
func TestPipeListenerCloseReleasesAWaitingCall(t *testing.T) {
	tests := []struct {
		name string
		call func(l *pipeListener) error
	}{
		{
			name: "Accept",
			call: func(l *pipeListener) error {
				_, err := l.Accept()
				return err
			},
		},
		{
			name: "dial",
			call: func(l *pipeListener) error {
				_, err := l.dial(context.Background())
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newPipeListener()

				done := make(chan error, 1)
				go func() { done <- tt.call(l) }()

				synctest.Wait()
				select {
				case err := <-done:
					t.Fatalf("%s returned %v before Close, want it to wait", tt.name, err)
				default:
				}

				if err := l.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
				if err := <-done; !errors.Is(err, net.ErrClosed) {
					t.Errorf("%s after Close: got %v, want an error that wraps %v", tt.name, err, net.ErrClosed)
				}
			})
		})
	}
}

// TestPipeListenerDialStopsAtTheContext covers a dial that no Accept takes.
// It returns when its context ends.
func TestPipeListenerDialStopsAtTheContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newPipeListener()
		defer func() { _ = l.Close() }()

		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()

		start := time.Now()

		_, err := l.dial(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("dial: got %v, want an error that wraps %v", err, context.DeadlineExceeded)
		}
		if got := time.Since(start); got != time.Minute {
			t.Errorf("dial returned after %v, want 1m0s", got)
		}
	})
}

// TestPipeListenerCloseTwice verifies that the second Close does nothing.
func TestPipeListenerCloseTwice(t *testing.T) {
	l := newPipeListener()

	for i := range 2 {
		if err := l.Close(); err != nil {
			t.Errorf("Close %d: got %v, want nil", i+1, err)
		}
	}
}

// TestPipeListenerDialWithAnEndedContext covers a dial with a context that
// ended before the call, while an Accept waits. The dial fails each time, as
// net.Dialer does. A select takes a ready case at random, and the waiting
// Accept makes the hand-over ready as well.
func TestPipeListenerDialWithAnEndedContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newPipeListener()
		defer func() { _ = l.Close() }()

		accepted := make(chan int, 1)
		go func() {
			n := 0
			for {
				c, err := l.Accept()
				if err != nil {
					accepted <- n
					return
				}
				_ = c.Close()
				n++
			}
		}()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		for i := range 100 {
			synctest.Wait()

			conn, err := l.dial(ctx)
			if conn != nil {
				_ = conn.Close()
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("dial %d: got %v, want an error that wraps %v", i+1, err, context.Canceled)
			}
		}

		_ = l.Close()
		if n := <-accepted; n != 0 {
			t.Errorf("Accept took %d connections, want 0", n)
		}
	})
}
