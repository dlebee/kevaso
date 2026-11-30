package plugins

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/ksi"
	"kevaso.com/core/sdk/provider"
)

// serveFake serves a fake provider at sock until the returned stop is called (which, as a provider's
// restart does, removes the socket).
func serveFake(t *testing.T, sock string, f *drivertest.Fake) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = driver.Serve(ctx, sock, provider.Side("fake", "0.0.0", f)) }()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var once atomic.Bool
	stop = func() {
		if once.CompareAndSwap(false, true) {
			cancel()
			<-done
		}
	}
	t.Cleanup(stop)
	return stop
}

// K-040: one missed Info (a provider restarting, being upgraded) dropped the provider and everything
// it serves at once; the scheduler then wrote its load-balancer addresses and node ports away. Now
// a provider that stops answering, or whose socket is gone, keeps its last answer for Hold (ten
// minutes by default), says so in the log and in every error a call to it returns, and is dropped
// only when it hasn't answered for that long.
func TestAPluginThatMissesInfoIsKeptForTheHold(t *testing.T) {
	if DefaultHold != 10*time.Minute {
		t.Fatalf("the hold is %s, want ten minutes", DefaultHold)
	}
	dir, _ := os.MkdirTemp("", "kph")
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "fake", driver.ControllerSocket)
	var changes atomic.Int32
	var l logs
	r := &Registry{Dir: dir, Hold: 3 * time.Second, Log: l.logf, OnChange: func() { changes.Add(1) }}
	ctx := context.Background()

	stop := serveFake(t, sock, drivertest.New())
	r.scan(ctx, dir)
	if _, _, ok := r.Storage(drivertest.ClassBlock); !ok || changes.Load() != 1 {
		t.Fatalf("never registered (changes %d): %s", changes.Load(), l.all())
	}

	// The provider restarts: its socket goes away for a moment. It is kept, marked away.
	stop()
	r.scan(ctx, dir)
	p, _, ok := r.Storage(drivertest.ClassBlock)
	if !ok {
		t.Fatalf("one missed Info dropped the provider: %s", l.all())
	}
	if since, why := p.Away(); since.IsZero() || why == "" {
		t.Fatalf("not marked away: %v %q", since, why)
	}
	if changes.Load() != 1 {
		t.Fatalf("a missed Info changed what is served (%d changes)", changes.Load())
	}
	if got := l.all(); !strings.Contains(got, "provider fake") || !strings.Contains(got, "kept until") {
		t.Fatalf("the log doesn't say it is kept:\n%s", got)
	}
	// A call to it fails (nothing answers) and says how long it is kept.
	_, err := p.Conn.EnsureVolume(ctx, ksi.Volume{Class: drivertest.ClassBlock, ID: "u/v"})
	if err == nil || !strings.Contains(err.Error(), "has not answered since") || !strings.Contains(err.Error(), "kept until") {
		t.Fatalf("a call to an away provider: %v", err)
	}

	// It comes back within the hold: answering again, nothing dropped, nothing changed.
	stop = serveFake(t, sock, drivertest.New())
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		r.scan(ctx, dir) // gRPC reconnects on its own backoff
		if p, _, _ := r.Storage(drivertest.ClassBlock); p != nil {
			if since, _ := p.Away(); since.IsZero() {
				break
			}
		}
	}
	p, _, ok = r.Storage(drivertest.ClassBlock)
	if since, _ := p.Away(); !ok || !since.IsZero() || changes.Load() != 1 {
		t.Fatalf("back: ok %v, away since %v, changes %d", ok, since, changes.Load())
	}
	if !strings.Contains(l.all(), "answering again") {
		t.Fatalf("the log doesn't say it's back:\n%s", l.all())
	}

	// Gone for good: kept until the hold has passed, then dropped.
	stop()
	r.scan(ctx, dir)
	if _, _, ok := r.Storage(drivertest.ClassBlock); !ok {
		t.Fatal("dropped before the hold")
	}
	time.Sleep(3100 * time.Millisecond)
	r.scan(ctx, dir)
	if _, _, ok := r.Storage(drivertest.ClassBlock); ok || changes.Load() != 2 {
		t.Fatalf("still served after the hold (changes %d):\n%s", changes.Load(), l.all())
	}
	if !strings.Contains(l.all(), "provider fake gone") {
		t.Fatalf("the drop isn't logged:\n%s", l.all())
	}
}

// failingInfo is a provider whose socket is there but whose GetInfo fails (a provider stuck starting up).
type failingInfo struct {
	*drivertest.Fake
	fail atomic.Bool
}

func (f *failingInfo) StorageClasses(ctx context.Context) ([]ksi.Class, error) {
	if f.fail.Load() {
		return nil, errors.New("starting up")
	}
	return f.Fake.StorageClasses(ctx)
}

// The same when the socket is there and Info fails.
func TestAPluginWhoseInfoFailsIsKeptForTheHold(t *testing.T) {
	dir, _ := os.MkdirTemp("", "kph")
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "fake", driver.ControllerSocket)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &failingInfo{Fake: drivertest.New()}
	go func() { _ = driver.Serve(ctx, sock, provider.Side("fake", "0.0.0", f)) }()
	var l logs
	r := &Registry{Dir: dir, Hold: 300 * time.Millisecond, Log: l.logf}
	for i := 0; i < 100; i++ {
		if r.scan(ctx, dir); len(r.All()) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(r.All()) != 1 {
		t.Fatalf("never registered: %s", l.all())
	}
	f.fail.Store(true)
	r.scan(ctx, dir)
	if _, _, ok := r.Storage(drivertest.ClassBlock); !ok {
		t.Fatalf("one failed Info dropped it: %s", l.all())
	}
	if !strings.Contains(l.all(), "starting up") {
		t.Fatalf("the log doesn't say why:\n%s", l.all())
	}
	time.Sleep(400 * time.Millisecond)
	r.scan(ctx, dir)
	if len(r.All()) != 0 {
		t.Fatalf("still served after the hold: %s", l.all())
	}
}
