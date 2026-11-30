package plugins

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/kai"
	"kevaso.com/core/sdk/kdi"
	"kevaso.com/core/sdk/khi"
	"kevaso.com/core/sdk/klbi"
	"kevaso.com/core/sdk/ksi"
)

// hung is a provider whose volume calls never return, not even when their context ends (the worst
// a provider in core's process can do; over gRPC the call ends with its context).
type hung struct {
	Conn
	name  string
	only  string // serve only this storage class ("": the fake's)
	calls atomic.Int32
}

func (h *hung) Info(ctx context.Context) (Info, error) {
	i, err := h.Conn.Info(ctx)
	i.Name = h.name
	if h.only != "" { // a second provider in one registry serves classes of its own (K-042)
		i.Storage, i.LoadBalancers, i.DNS = []ksi.Class{{Name: h.only}}, nil, nil
	}
	return i, err
}

func (h *hung) EnsureVolume(context.Context, ksi.Volume) (ksi.VolumeStatus, error) {
	h.calls.Add(1)
	select {}
}

func (h *hung) MountVolume(ctx context.Context, _ ksi.NodeMount) error {
	h.calls.Add(1)
	<-ctx.Done() // a gRPC call: it ends with its context
	return ctx.Err()
}

var fast = Limits{Quick: 50 * time.Millisecond, Work: 100 * time.Millisecond, Wait: 20 * time.Millisecond, Pause: time.Hour}

func plugin(t *testing.T, r *Registry, name string) *Plugin {
	t.Helper()
	for _, p := range r.All() {
		if p.Info.Name == name {
			return p
		}
	}
	t.Fatalf("no provider %s", name)
	return nil
}

// K-041: a call to a provider that never answers ends at its deadline with an error naming the
// provider and the call; the next calls fail at once while it is paused; Info still goes through.
func TestHungPluginCallsEnd(t *testing.T) {
	r := &Registry{Limits: fast}
	h := &hung{Conn: Local("fake", "0.0.0", drivertest.New()), name: "stuck"}
	if err := r.Add(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	p := plugin(t, r, "stuck")
	start := time.Now()
	_, err := p.Conn.EnsureVolume(context.Background(), ksi.Volume{})
	if !errors.Is(err, ErrUnresponsive) || !strings.Contains(err.Error(), "provider stuck: EnsureVolume: no answer within 100ms") {
		t.Fatalf("hung call: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("hung call took %s", d)
	}
	start = time.Now()
	err = p.Conn.MountVolume(context.Background(), ksi.NodeMount{})
	if !errors.Is(err, ErrUnresponsive) || !strings.Contains(err.Error(), "not called") || time.Since(start) > 50*time.Millisecond {
		t.Fatalf("paused provider, next call: %v after %s", err, time.Since(start))
	}
	if n := h.calls.Load(); n != 1 {
		t.Errorf("a paused provider was called: %d calls", n)
	}
	if _, err := p.Conn.Info(context.Background()); err != nil {
		t.Errorf("Info on a paused provider: %v", err)
	}
}

// Every kind of call has a deadline (no call left without one), quick ones the shorter.
func TestEveryCallHasADeadline(t *testing.T) {
	g := guard("p", deadlines{}, Limits{Quick: 10 * time.Second, Work: time.Minute})
	ctx := context.Background()
	checks := map[string]func() error{
		"Info":               func() error { _, err := g.Info(ctx); return err },
		"DescribeHosts":      func() error { _, err := g.DescribeHosts(ctx, nil); return err },
		"EnsureLoadBalancer": func() error { _, err := g.EnsureLoadBalancer(ctx, klbi.LoadBalancer{}); return err },
		"DeleteLoadBalancer": func() error { return g.DeleteLoadBalancer(ctx, klbi.LoadBalancerRef{}) },
		"ReserveAddress":     func() error { _, err := g.ReserveAddress(ctx, kai.AddressReservation{}); return err },
		"ReleaseAddress":     func() error { return g.ReleaseAddress(ctx, kai.AddressRef{}) },
		"EnsureVolume":       func() error { _, err := g.EnsureVolume(ctx, ksi.Volume{}); return err },
		"AttachVolume":       func() error { _, err := g.AttachVolume(ctx, ksi.Attachment{}); return err },
		"DetachVolume":       func() error { return g.DetachVolume(ctx, ksi.Attachment{}) },
		"DeleteVolume":       func() error { return g.DeleteVolume(ctx, ksi.VolumeRef{}) },
		"EnsureRecord":       func() error { return g.EnsureRecord(ctx, kdi.Record{}) },
		"DeleteRecord":       func() error { return g.DeleteRecord(ctx, kdi.Record{}) },
		"MountVolume":        func() error { return g.MountVolume(ctx, ksi.NodeMount{}) },
		"UnmountVolume":      func() error { return g.UnmountVolume(ctx, ksi.NodeMount{}) },
	}
	for call, f := range checks {
		err := f()
		var d deadline
		if !errors.As(err, &d) {
			t.Errorf("%s: no deadline (%v)", call, err)
			continue
		}
		want := time.Minute
		if call == "Info" || call == "DescribeHosts" {
			want = 10 * time.Second
		}
		if d.left > want || d.left < want-5*time.Second {
			t.Errorf("%s: deadline in %s, want %s", call, d.left, want)
		}
	}
}

// deadline is what deadlines answers: how long the call had left.
type deadline struct{ left time.Duration }

func (deadline) Error() string { return "deadline" }

type deadlines struct{ Conn }

func left(ctx context.Context) error {
	d, ok := ctx.Deadline()
	if !ok {
		return errors.New("no deadline")
	}
	return deadline{time.Until(d)}
}

func (deadlines) Info(ctx context.Context) (Info, error) { return Info{}, left(ctx) }
func (deadlines) LoadBalancerInfo(ctx context.Context) (klbi.Info, error) {
	return klbi.Info{}, left(ctx)
}
func (deadlines) StorageClasses(ctx context.Context) ([]ksi.Class, error) { return nil, left(ctx) }
func (deadlines) MountClasses(ctx context.Context) ([]ksi.Class, error)   { return nil, left(ctx) }
func (deadlines) DNSProviders(ctx context.Context) ([]string, error)      { return nil, left(ctx) }
func (deadlines) Announce(ctx context.Context, _ kai.Announcement) error  { return left(ctx) }
func (deadlines) Withdraw(ctx context.Context, _ kai.Announcement) error  { return left(ctx) }
func (deadlines) DescribeHosts(ctx context.Context, _ []khi.Host) ([]khi.HostInfo, error) {
	return nil, left(ctx)
}
func (deadlines) EnsureLoadBalancer(ctx context.Context, _ klbi.LoadBalancer) (klbi.LoadBalancerStatus, error) {
	return klbi.LoadBalancerStatus{}, left(ctx)
}
func (deadlines) DeleteLoadBalancer(ctx context.Context, _ klbi.LoadBalancerRef) error {
	return left(ctx)
}
func (deadlines) ReserveAddress(ctx context.Context, _ kai.AddressReservation) (kai.AddressStatus, error) {
	return kai.AddressStatus{}, left(ctx)
}
func (deadlines) ReleaseAddress(ctx context.Context, _ kai.AddressRef) error { return left(ctx) }
func (deadlines) EnsureVolume(ctx context.Context, _ ksi.Volume) (ksi.VolumeStatus, error) {
	return ksi.VolumeStatus{}, left(ctx)
}
func (deadlines) AttachVolume(ctx context.Context, _ ksi.Attachment) (ksi.AttachmentStatus, error) {
	return ksi.AttachmentStatus{}, left(ctx)
}
func (deadlines) DetachVolume(ctx context.Context, _ ksi.Attachment) error { return left(ctx) }
func (deadlines) DeleteVolume(ctx context.Context, _ ksi.VolumeRef) error  { return left(ctx) }
func (deadlines) EnsureRecord(ctx context.Context, _ kdi.Record) error     { return left(ctx) }
func (deadlines) DeleteRecord(ctx context.Context, _ kdi.Record) error     { return left(ctx) }
func (deadlines) MountVolume(ctx context.Context, _ ksi.NodeMount) error   { return left(ctx) }
func (deadlines) UnmountVolume(ctx context.Context, _ ksi.NodeMount) error { return left(ctx) }

// At most InFlight calls wait on one provider: one that hangs cannot gather every caller.
func TestOnePluginsCallsInFlightAreLimited(t *testing.T) {
	l := fast
	l.Work, l.Pause, l.InFlight = time.Hour, time.Hour, 2
	r := &Registry{Limits: l}
	h := &hung{Conn: Local("fake", "0.0.0", drivertest.New()), name: "slow"}
	_ = r.Add(context.Background(), h)
	p := plugin(t, r, "slow")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); _ = p.Conn.MountVolume(ctx, ksi.NodeMount{}) }()
	}
	for h.calls.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	err := p.Conn.MountVolume(context.Background(), ksi.NodeMount{})
	if !errors.Is(err, ErrUnresponsive) || !strings.Contains(err.Error(), "2 calls already waiting") || time.Since(start) > time.Second {
		t.Fatalf("third call: %v after %s", err, time.Since(start))
	}
	cancel()
	wg.Wait()
}

// The shape K-041 is about: one controller, one worker (the IP controller's), keys for a provider
// that hangs and for one that answers. The hung provider's keys used to hold the worker for good;
// now the other provider's key is done within one deadline.
func TestHungPluginDoesNotHoldSharedWorkers(t *testing.T) {
	r := &Registry{Limits: fast}
	_ = r.Add(context.Background(), &hung{Conn: Local("fake", "0.0.0", drivertest.New()), name: "stuck"})
	_ = r.Add(context.Background(), &hung{Conn: Local("fake", "0.0.0", drivertest.New()), name: "fine", only: "fine-block"})
	fine := plugin(t, r, "fine")
	done := make(chan struct{})
	ctl := &oneWorker{reg: r, done: done, fine: fine}
	e := engine.New(clock.Real{})
	e.Register(ctl, engine.Options{Workers: 1})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx)
	for _, n := range []string{"stuck-1", "stuck-2", "stuck-3", "stuck-4", "fine"} {
		e.Changed(engine.Key{Kind: "Volume", Name: n})
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the answering provider's key never ran: the hung provider holds the only worker")
	}
}

type oneWorker struct {
	reg  *Registry
	fine *Plugin
	done chan struct{}
	once sync.Once
}

func (*oneWorker) Name() string { return "volumes" }
func (*oneWorker) Kind() string { return "Volume" }
func (c *oneWorker) Reconcile(ctx context.Context, k engine.Key) (engine.Result, error) {
	if k.Name == "fine" {
		err := c.fine.Conn.DeleteVolume(ctx, ksi.VolumeRef{Class: drivertest.ClassBlock, Handle: "none"})
		if err != nil && !errors.Is(err, driver.ErrNotFound) {
			return engine.Result{}, err
		}
		c.once.Do(func() { close(c.done) })
		return engine.Result{}, nil
	}
	for _, p := range c.reg.All() {
		if p.Info.Name == "stuck" {
			_, err := p.Conn.EnsureVolume(ctx, ksi.Volume{})
			return engine.Result{}, err
		}
	}
	return engine.Result{}, nil
}
