package client

import (
	"context"
	"errors"
	"testing"
	"time"
)

var conflict = &Error{Code: 409, Reason: "Conflict", Message: "the object was modified"}

// A write that conflicts is tried again, spaced out, until it lands; another error, or
// ConflictTries conflicts, end it.
func TestRetryOnConflict(t *testing.T) {
	ctx := context.Background()
	n := 0
	start := time.Now()
	if err := RetryOnConflict(ctx, func() error {
		if n++; n < 4 {
			return conflict
		}
		return nil
	}); err != nil || n != 4 {
		t.Fatalf("landed after %d tries: %v", n, err)
	}
	if d := time.Since(start); d < 20*time.Millisecond+40*time.Millisecond+80*time.Millisecond {
		t.Errorf("three conflicts tried again in %s: not spaced out", d)
	}
	n = 0
	other := errors.New("forbidden")
	if err := RetryOnConflict(ctx, func() error { n++; return other }); !errors.Is(err, other) || n != 1 {
		t.Errorf("another error: %d tries, %v", n, err)
	}
	n = 0
	ctx2, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := RetryOnConflict(ctx2, func() error { n++; return conflict }); !IsConflict(err) || n != ConflictTries {
		t.Errorf("always a conflict: %d tries, %v", n, err)
	}
	n = 0
	done, cancel3 := context.WithCancel(ctx)
	cancel3()
	if err := RetryOnConflict(done, func() error { n++; return conflict }); !errors.Is(err, context.Canceled) || n != 1 {
		t.Errorf("ended context: %d tries, %v", n, err)
	}
}
