package smtptest

import (
	"math"
	"testing"
)

// TestFaultTakeAtTheLargestAfter covers a fault with the largest After. The
// count of tries starts at the edge, so that the test needs no 2^63 commands.
// The next try is the first one after After, and the fault applies to it once.
func TestFaultTakeAtTheLargestAfter(t *testing.T) {
	f := &fault{Fault: Fault{At: AtRcpt, After: math.MaxInt, Times: 1}}
	f.seen.Store(math.MaxInt)

	if !f.take("") {
		t.Error("try After+1: the fault did not apply, want it to apply")
	}
	if f.take("") {
		t.Error("try After+2: the fault applied, want Times to stop it")
	}
}
