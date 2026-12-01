package controller

import (
	"context"
	"errors"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// LeaderElector runs a controller's work on one copy at a time (ADR 0013: two copies, one acting),
// through a LeaderLease in the controller's namespace. A copy leads while it renews the lease; it
// stops leading (Lead's context is cancelled) as soon as a renewal fails or is late, before another
// copy can take the lease, so two copies never act at once. Every write is conditional on the
// lease as read.
type LeaderElector struct {
	Client    *client.Client
	Namespace string
	Name      string // the lease's name: the controller's
	ID        string // this copy (its silo's name)
	// Duration is how long a lease lasts unrenewed (default 15s); RenewEvery how often the leader
	// renews it (default a third of that).
	Duration   time.Duration
	RenewEvery time.Duration
	Now        func() time.Time
	Log        func(string, ...any)
}

func (e *LeaderElector) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *LeaderElector) duration() time.Duration {
	if e.Duration > 0 {
		return e.Duration
	}
	return 15 * time.Second
}

func (e *LeaderElector) renewEvery() time.Duration {
	if e.RenewEvery > 0 {
		return e.RenewEvery
	}
	return e.duration() / 3
}

func (e *LeaderElector) logf(f string, a ...any) {
	if e.Log != nil {
		e.Log(f, a...)
	}
}

// TryAcquire takes or renews the lease once: whether this copy holds it now.
func (e *LeaderElector) TryAcquire(ctx context.Context) (bool, error) {
	now := e.now()
	var l v1.LeaderLease
	err := e.Client.Get(ctx, "LeaderLease", e.Namespace, e.Name, &l)
	if client.IsNotFound(err) {
		l = v1.LeaderLease{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "LeaderLease"},
			ObjectMeta: meta.ObjectMeta{Name: e.Name, Namespace: e.Namespace},
			Spec:       v1.LeaderLeaseSpec{Holder: e.ID, LeaseDurationSeconds: int(e.duration() / time.Second), AcquireTime: &now, RenewTime: &now}}
		if err := e.Client.Create(ctx, &l); client.IsConflict(err) {
			return false, nil // another copy made it first
		} else if err != nil {
			return false, err
		}
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if l.Spec.Holder != e.ID && !l.Expired(now) {
		return false, nil
	}
	if l.Spec.Holder != e.ID {
		l.Spec.Transitions++
		l.Spec.AcquireTime = &now
		l.Spec.Holder = e.ID
	}
	l.Spec.RenewTime = &now
	l.Spec.LeaseDurationSeconds = int(e.duration() / time.Second)
	if err := e.Client.Update(ctx, &l); client.IsConflict(err) {
		return false, nil // written by another copy since it was read
	} else if err != nil {
		return false, err
	}
	return true, nil
}

// Release gives the lease up, if this copy holds it, so another copy takes over at once.
func (e *LeaderElector) Release(ctx context.Context) error {
	var l v1.LeaderLease
	if err := e.Client.Get(ctx, "LeaderLease", e.Namespace, e.Name, &l); err != nil {
		return client.IgnoreNotFound(err)
	}
	if l.Spec.Holder != e.ID {
		return nil
	}
	l.Spec.Holder, l.Spec.RenewTime = "", nil
	return e.Client.Update(ctx, &l)
}

// Run leads whenever it can, until ctx ends: lead runs while this copy holds the lease, and its
// context ends when it stops holding it (then Run tries again).
func (e *LeaderElector) Run(ctx context.Context, lead func(ctx context.Context)) error {
	for ctx.Err() == nil {
		ok, err := e.TryAcquire(ctx)
		if err != nil {
			e.logf("leader lease %s/%s: %v", e.Namespace, e.Name, err)
		}
		if !ok {
			select {
			case <-ctx.Done():
			case <-time.After(e.renewEvery()):
			}
			continue
		}
		e.logf("leader lease %s/%s: %s leads", e.Namespace, e.Name, e.ID)
		e.lead(ctx, lead)
	}
	rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.Release(rctx); err != nil && !errors.Is(err, context.Canceled) {
		e.logf("leader lease %s/%s: release: %v", e.Namespace, e.Name, err)
	}
	return ctx.Err()
}

// lead runs lead until a renewal fails, or isn't done within the lease's duration less a margin.
func (e *LeaderElector) lead(ctx context.Context, lead func(ctx context.Context)) {
	lctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); lead(lctx) }()
	last := e.now()
	t := time.NewTicker(e.renewEvery())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			stop()
			<-done
			return
		case <-done:
			stop()
			return
		case <-t.C:
			rctx, cancel := context.WithTimeout(ctx, e.renewEvery())
			ok, err := e.TryAcquire(rctx)
			cancel()
			if ok {
				last = e.now()
				continue
			}
			// Taken by another copy (no error): stop now. Not renewed (an error): keep leading only
			// while the last renewal still holds, less a margin, so it stops before the lease can
			// expire for the others.
			if err == nil || e.now().Sub(last) > e.duration()-e.renewEvery() {
				e.logf("leader lease %s/%s: %s no longer leads (%v)", e.Namespace, e.Name, e.ID, err)
				stop()
				<-done
				return
			}
		}
	}
}
