package client

import (
	"context"
	"math/rand/v2"
	"time"
)

// ConflictTries is how many times a read, change and write is tried while the write conflicts
// (409: the object changed since it was read). A Host's own agent writes its status every
// heartbeat, so a client slower than that loses a write tried again at once; BackOff spaces them.
const ConflictTries = 10

// BackOff waits before try+1 of a read, change and write whose try conflicted: 20ms doubling to
// 640ms, each with up to half again at random (two clients don't keep meeting), about 4s over
// ConflictTries. ctx's error if it ends first.
func BackOff(ctx context.Context, try int) error {
	d := 20 * time.Millisecond << min(try, 5)
	d += time.Duration(rand.Int64N(int64(d/2) + 1))
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// RetryOnConflict runs f (a read, a change, a write) again while it returns a conflict, waiting
// longer each time (BackOff), at most ConflictTries times: f's last error otherwise (nil, another
// error, or the last conflict).
func RetryOnConflict(ctx context.Context, f func() error) error {
	for try := 0; ; try++ {
		err := f()
		if err == nil || !IsConflict(err) || try >= ConflictTries-1 {
			return err
		}
		if berr := BackOff(ctx, try); berr != nil {
			return berr
		}
	}
}
