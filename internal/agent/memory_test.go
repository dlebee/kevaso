package agent_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// Dynamic memory, end to end through the API: a VM with limits.memory boots at its request, grows
// while its guest uses more (and the host has room), is given back what it doesn't use, and with
// overRequestTTL is restarted at its request once it has been over its request that long.
func TestDynamicMemory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { cancel(); ts.Close() })
	c := client.New(ts.URL)
	_ = c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "dev"}})
	rt := fake.New()
	var used atomic.Int64 // what the guest would use, given the room
	used.Store(300 << 20)
	rt.Handler = func(id kri.ID, cmd []string, _ []byte) (string, int) {
		if strings.Join(cmd, " ") == "cat /proc/meminfo" {
			total, _ := rt.MemorySize(context.Background(), id)
			u := min(used.Load(), total-64<<20) // it can't use more than it has
			return fmt.Sprintf("MemTotal: %d kB\nMemFree: 1 kB\nMemAvailable: %d kB\n", total>>10, (total-u)>>10), 0
		}
		return "", 0
	}
	rt.UsageOf = func(kri.ID) kri.Usage { return kri.Usage{Memory: used.Load() + 200<<20} }
	a := &agent.Agent{Client: c, HostName: "hv1", Runtimes: map[string]kri.Runtime{"cloud-hypervisor": rt}, Clock: clock.Real{},
		UsageEvery: 20 * time.Millisecond,
		HostUsage: func(context.Context) (agent.HostCounters, error) {
			return agent.HostCounters{Cores: 8, Memory: 8 << 30, MemoryCapacity: 64 << 30}, nil
		}}
	agent.RunForTest(t, ctx, a)

	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: "big", Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "cloud-hypervisor", VM: &v1.VMSource{Image: "ubuntu-24.04"}, Resources: v1.Resources{
			Requests: v1.ResourceList{CPU: "2", Memory: "2Gi"}, Limits: v1.ResourceList{Memory: "8Gi"}, OverRequestTTL: "1h"}}}
	if err := c.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Status.Host, s.Status.Phase = "hv1", "Scheduled"
	if err := c.UpdateStatus(ctx, s); err != nil {
		t.Fatal(err)
	}
	wait := func(what string, ok func(*v1.Silo) bool) *v1.Silo {
		t.Helper()
		for {
			var cur v1.Silo
			if err := c.Get(ctx, "Silo", "dev", "big", &cur); err == nil && ok(&cur) {
				return &cur
			}
			select {
			case <-ctx.Done():
				var cur v1.Silo
				_ = c.Get(context.Background(), "Silo", "dev", "big", &cur)
				t.Fatalf("never %s: %+v %+v", what, cur.Status.Memory, rt.CallLog())
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	size := func(s *v1.Silo) string {
		if s.Status.Memory == nil {
			return ""
		}
		return s.Status.Memory.Size
	}
	got := wait("running at its request", func(s *v1.Silo) bool { return size(s) == "2Gi" })
	if spec, _ := rt.Spec(kri.ID{Namespace: "dev", Name: "big", UID: got.UID}); spec.Memory != 2<<30 || spec.MemoryMax != 8<<30 {
		t.Fatalf("made with %d, most %d", spec.Memory, spec.MemoryMax)
	}
	if got.Status.Memory.OverRequestSince != nil {
		t.Fatalf("under its request: %+v", got.Status.Memory)
	}

	used.Store(3 << 30) // the guest needs more: its use plus 512 MiB
	got = wait("grown", func(s *v1.Silo) bool { return size(s) == "3584Mi" })
	if got.Status.Memory.OverRequestSince == nil || got.Status.Memory.Used == "" {
		t.Fatalf("over its request: %+v", got.Status.Memory)
	}

	used.Store(500 << 20) // it frees it: given back, down to its request
	got = wait("given back", func(s *v1.Silo) bool { return size(s) == "2Gi" && s.Status.Memory.OverRequestSince == nil })

	used.Store(3 << 30) // over again, and for longer than its TTL
	wait("over again", func(s *v1.Silo) bool { return s.Status.Memory.OverRequestSince != nil })
	if !agent.BackdateOverRequest(a, got.UID, 61*time.Minute) {
		t.Fatal("no time over its request to backdate")
	}
	got = wait("restarted for its memory", func(s *v1.Silo) bool { return s.Status.Memory != nil && s.Status.Memory.Restarts == 1 })
	if got.Status.Memory.LastRestart == nil {
		t.Fatalf("%+v", got.Status.Memory)
	}
	if c := meta.FindCondition(got.Status.Conditions, "Ready"); c == nil || c.Reason != "MemoryRestart" && c.Reason != "Running" {
		t.Fatalf("Ready: %+v", c)
	}
	used.Store(500 << 20)
	wait("running again at its request", func(s *v1.Silo) bool {
		return s.Status.Phase == agent.PhaseRunning && size(s) == "2Gi" && meta.IsTrue(s.Status.Conditions, "Ready")
	})
	calls := rt.CallLog()
	if i := slices.Index(calls, "stop dev/big"); i < 0 || !slices.Contains(calls[i:], "start dev/big") {
		t.Fatalf("stopped and started again: %v", calls)
	}
}

// A VM without a memory limit is never resized, and has no status.memory.
func TestNoLimitNoResize(t *testing.T) {
	e := setup(t)
	e.place(t, "web", "hv1", nil)
	s := e.wait(t, "web", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") })
	time.Sleep(100 * time.Millisecond)
	if s.Status.Memory != nil {
		t.Fatalf("%+v", s.Status.Memory)
	}
	for _, c := range e.rt.CallLog() {
		if strings.HasPrefix(c, "resize-memory") {
			t.Fatal(c)
		}
	}
}
