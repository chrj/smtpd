package smtptest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/nettest"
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
				_, err := l.dial(context.Background(), nil)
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

		_, err := l.dial(ctx, nil)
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

			conn, err := l.dial(ctx, nil)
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

// TestPipeConn runs the conformance tests of golang.org/x/net/nettest for a
// net.Conn on the two ends of a pipe.
func TestPipeConn(t *testing.T) {
	nettest.TestConn(t, func() (net.Conn, net.Conn, func(), error) {
		a, b := newPipe()
		stop := func() {
			_ = a.Close()
			_ = b.Close()
		}
		return a, b, stop, nil
	})
}

// TestPipeConnWritesWithoutAReader covers the end of a TLS session: both ends
// write a close_notify alert and close, and neither end reads. A pipe holds
// both alerts, so neither write waits.
func TestPipeConnWritesWithoutAReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := newPipe()

		start := time.Now()

		errs := make(chan error, 2)
		for _, c := range []net.Conn{a, b} {
			go func() {
				_, err := c.Write([]byte("close_notify"))
				errs <- errors.Join(err, c.Close())
			}()
		}

		for range 2 {
			if err := <-errs; err != nil {
				t.Errorf("write and close: got %v, want nil", err)
			}
		}
		if got := time.Since(start); got != 0 {
			t.Errorf("write and close took %v, want no time", got)
		}
	})
}

// TestPipeConnAfterTheOtherEndCloses verifies that the reader gets what the
// other end wrote before it closed, and then io.EOF. A write to an end that
// closed returns no error, as the first write to a closed TCP socket does.
func TestPipeConnAfterTheOtherEndCloses(t *testing.T) {
	a, b := newPipe()

	if _, err := a.Write([]byte("221 Bye")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	got, err := io.ReadAll(b)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "221 Bye" {
		t.Errorf("read: got %q, want %q", got, "221 Bye")
	}

	if n, err := b.Write([]byte("QUIT\r\n")); n != 6 || err != nil {
		t.Errorf("write to a closed end: got %d, %v, want 6, nil", n, err)
	}
}

// TestPipeConnDeadlinesInABubble verifies that the fake clock of a synctest
// bubble controls the deadlines. A read with no data and a write to a full
// buffer both wait for exactly one hour, and the test takes no real time.
func TestPipeConnDeadlinesInABubble(t *testing.T) {
	tests := []struct {
		name  string
		block func(c net.Conn) (int, error)
		wantN int
	}{
		{
			name: "read with no data",
			block: func(c net.Conn) (int, error) {
				if err := c.SetReadDeadline(time.Now().Add(time.Hour)); err != nil {
					return 0, err
				}
				return c.Read(make([]byte, 1))
			},
			wantN: 0,
		},
		{
			name: "write to a full buffer",
			block: func(c net.Conn) (int, error) {
				if err := c.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
					return 0, err
				}
				return c.Write(make([]byte, pipeBufferSize+1))
			},
			wantN: pipeBufferSize,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, b := newPipe()
				defer func() { _ = a.Close() }()
				defer func() { _ = b.Close() }()

				start := time.Now()

				n, err := tc.block(a)
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("error: got %v, want %v", err, os.ErrDeadlineExceeded)
				}
				if n != tc.wantN {
					t.Errorf("bytes: got %d, want %d", n, tc.wantN)
				}
				if got := time.Since(start); got != time.Hour {
					t.Errorf("returned after %v, want 1h0m0s", got)
				}
			})
		})
	}
}

// TestPipeConnWritesDoNotMix runs two Writes at the same time, each larger
// than the buffer. Each Write puts all of its data on the pipe before the
// other starts, as on a TCP socket. Mixed data would break the frames of a
// protocol.
func TestPipeConnWritesDoNotMix(t *testing.T) {
	const size = 3 * pipeBufferSize

	first := bytes.Repeat([]byte("a"), size)
	second := bytes.Repeat([]byte("b"), size)

	for range 10 {
		a, b := newPipe()

		var wg sync.WaitGroup
		for _, p := range [][]byte{first, second} {
			wg.Go(func() {
				if _, err := a.Write(p); err != nil {
					t.Errorf("write: %v", err)
				}
			})
		}

		got := make([]byte, 2*size)
		if _, err := io.ReadFull(b, got); err != nil {
			t.Fatalf("read: %v", err)
		}
		wg.Wait()

		_ = a.Close()
		_ = b.Close()

		inOrder := bytes.Equal(got[:size], first) && bytes.Equal(got[size:], second)
		reversed := bytes.Equal(got[:size], second) && bytes.Equal(got[size:], first)
		if !inOrder && !reversed {
			t.Fatalf("the data of the two writes mixed: the first %d bytes hold %d of %q",
				size, bytes.Count(got[:size], []byte("a")), "a")
		}
	}
}

// TestPipeBufferRefusesAWriteAfterTheWriterClosed covers a Write that passed
// its check before Close of the same end. The reader can have read io.EOF
// already, so no data must arrive after it.
func TestPipeBufferRefusesAWriteAfterTheWriterClosed(t *testing.T) {
	b := newPipeBuffer()
	b.closeWriter()

	n, _, err := b.write([]byte("late"))
	if n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Errorf("write after closeWriter: got %d, %v, want 0 and an error that wraps %v", n, err, net.ErrClosed)
	}

	if _, _, err := b.read(make([]byte, 4)); !errors.Is(err, io.EOF) {
		t.Errorf("read after closeWriter: got %v, want %v", err, io.EOF)
	}
}

// TestPipeConnReportsTheCloseFirst covers a call on an end that closed after
// its deadline passed. The call returns net.ErrClosed every time, and not
// os.ErrDeadlineExceeded. A select takes a ready case at random, so one call
// is not enough to show it.
func TestPipeConnReportsTheCloseFirst(t *testing.T) {
	tests := []struct {
		name string
		call func(c net.Conn) error
	}{
		{
			name: "Read",
			call: func(c net.Conn) error {
				_, err := c.Read(make([]byte, 1))
				return err
			},
		},
		{
			name: "Write",
			call: func(c net.Conn) error {
				_, err := c.Write([]byte("x"))
				return err
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, b := newPipe()
			defer func() { _ = b.Close() }()

			if err := a.SetDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatalf("SetDeadline: %v", err)
			}
			if err := a.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			for i := range 100 {
				if err := tc.call(a); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("%s %d: got %v, want an error that wraps %v", tc.name, i+1, err, net.ErrClosed)
				}
			}
		})
	}
}
