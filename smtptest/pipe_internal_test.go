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
