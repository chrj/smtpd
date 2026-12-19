package smtptest

import (
	"context"
	"slices"
	"sync"
)

// list is a list that grows while other goroutines read it and wait for it to
// reach a length. The zero value is ready to use, and it is safe for
// concurrent use.
//
// A wait is on a channel and not on a sync.Cond, because a testing/synctest
// bubble counts a goroutine that waits on a channel as blocked, and not one
// that waits on a sync.Cond. The channel is made at the first wait that needs
// it. A bubble controls only the channels that were made inside it, so use a
// list inside one bubble only.
type list[T any] struct {
	mu    sync.Mutex
	items []T

	// changed closes at the next add, and the next wait makes a new one. It
	// is nil while nothing waits.
	changed chan struct{}
}

// add puts v at the end and wakes every wait.
func (l *list[T]) add(v T) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.items = append(l.items, v)
	if l.changed != nil {
		close(l.changed)
		l.changed = nil
	}
}

// all returns a copy of the items.
func (l *list[T]) all() []T {
	l.mu.Lock()
	defer l.mu.Unlock()

	return slices.Clone(l.items)
}

// reset removes every item.
func (l *list[T]) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.items = nil
}

// wait waits until the list holds at least n items, and returns a copy of
// them. When ctx ends first, it returns no items, the number of items that the
// list held, and the error of ctx.
func (l *list[T]) wait(ctx context.Context, n int) ([]T, int, error) {
	for {
		l.mu.Lock()
		got := len(l.items)
		if got >= n {
			items := slices.Clone(l.items)
			l.mu.Unlock()
			return items, got, nil
		}

		// The count comes first. An item can arrive as ctx ends, and the
		// select below then takes either case. The look at the count on the
		// next pass keeps such an item.
		if err := ctx.Err(); err != nil {
			l.mu.Unlock()
			return nil, got, err
		}

		if l.changed == nil {
			l.changed = make(chan struct{})
		}
		changed := l.changed
		l.mu.Unlock()

		select {
		case <-changed:
		case <-ctx.Done():
		}
	}
}
