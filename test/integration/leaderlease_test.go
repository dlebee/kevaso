package integration

import (
	"context"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/sdk/controller"
)

// Two copies of a controller, one LeaderLease: one leads at a time; when it stops, the other takes
// over within the lease's duration; a copy whose lease is taken from it stops leading.
func TestLeaderLeaseOneCopyLeads(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c := client.New(ts.URL)
	if err := c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: v1.SystemNamespace}}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	leading := map[string]bool{}
	var both atomic.Bool
	run := func(id string) (context.CancelFunc, <-chan struct{}) {
		cctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		e := &controller.LeaderElector{Client: c, Namespace: v1.SystemNamespace, Name: "linode-controller", ID: id,
			Duration: 2 * time.Second, RenewEvery: 300 * time.Millisecond}
		go func() {
			defer close(done)
			_ = e.Run(cctx, func(lctx context.Context) {
				mu.Lock()
				leading[id] = true
				if len(leading) > 1 {
					both.Store(true)
				}
				mu.Unlock()
				<-lctx.Done()
				mu.Lock()
				delete(leading, id)
				mu.Unlock()
			})
		}()
		return stop, done
	}
	leader := func() string {
		mu.Lock()
		defer mu.Unlock()
		for id := range leading {
			return id
		}
		return ""
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for ctx.Err() == nil {
			if ok() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s: never", what)
	}
	stopA, doneA := run("a")
	stopB, doneB := run("b")
	defer stopB()
	waitFor("a leader", func() bool { return leader() != "" })
	first := leader()
	time.Sleep(time.Second) // renewals go on: the same copy keeps leading
	if leader() != first || both.Load() {
		t.Fatalf("leader changed or two led: %q then %q", first, leader())
	}
	if first == "a" {
		stopA()
		<-doneA
		waitFor("b takes over", func() bool { return leader() == "b" })
	} else {
		stopB()
		<-doneB
		waitFor("a takes over", func() bool { return leader() == "a" })
		stopA, _ = run("c") // keep two copies running
	}
	now := leader()

	// The lease written to someone else (as a new copy would after it expired): the leader stops.
	var l v1.LeaderLease
	if err := c.Get(ctx, "LeaderLease", v1.SystemNamespace, "linode-controller", &l); err != nil {
		t.Fatal(err)
	}
	if l.Spec.Holder != now || l.Spec.Transitions < 1 {
		t.Fatalf("the lease: %+v", l.Spec)
	}
	later := time.Now().UTC()
	l.Spec.Holder, l.Spec.RenewTime = "someone-else", &later
	if err := c.Update(ctx, &l); err != nil {
		t.Fatal(err)
	}
	waitFor(now+" stops leading", func() bool { return leader() != now })
	if both.Load() {
		t.Fatal("two copies led at once")
	}
	stopA()
}
