package container

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// Usage reads the main container's cgroup, found once from its process, and asks the engine
// again only when that cgroup has gone.
func TestUsageReadsTheMainContainersCgroup(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := runtime(t, f)
	if _, err := r.Usage(ctx, silo); !errors.Is(err, kri.ErrNotFound) {
		t.Fatalf("absent: %v", err)
	}
	if err := r.Create(ctx, kri.Spec{ID: silo, Image: "ubuntu-24.04", CPUMilli: 1000, Memory: 512 << 20}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Usage(ctx, silo); !errors.Is(err, kri.ErrNotRunning) {
		t.Fatalf("created: %v", err)
	}
	if err := r.Start(ctx, silo); err != nil {
		t.Fatal(err)
	}
	d := "/sys/fs/cgroup/system.slice/docker-abc.scope"
	f.files["/proc/100/cgroup"] = []byte("0::/system.slice/docker-abc.scope\n")
	f.files[d+"/cpu.stat"] = []byte("usage_usec 2500000\n")
	f.files[d+"/memory.current"] = []byte("320000000\n")
	f.files[d+"/memory.stat"] = []byte("inactive_file 5000000\n")
	f.files[d+"/memory.max"] = []byte("536870912\n")
	f.files[d+"/memory.events"] = []byte("oom_kill 1\n")
	u, err := r.Usage(ctx, silo)
	if err != nil || u.CPUSeconds != 2.5 || u.Memory != 315000000 || u.MemoryLimit != 512<<20 || u.OOMKills != 1 {
		t.Fatalf("running: %+v %v", u, err)
	}
	inspects := strings.Count(strings.Join(f.cmds, "\n"), "container inspect")
	f.files[d+"/cpu.stat"] = []byte("usage_usec 4000000\n")
	if u, err = r.Usage(ctx, silo); err != nil || u.CPUSeconds != 4 {
		t.Fatalf("second read: %+v %v", u, err)
	}
	if n := strings.Count(strings.Join(f.cmds, "\n"), "container inspect"); n != inspects {
		t.Fatalf("the second read asked the engine again (%d inspects, then %d): it should only read the cgroup", inspects, n)
	}
	// Stopped: the engine removes its cgroup, and Usage says it doesn't run.
	if err := r.Stop(ctx, silo); err != nil {
		t.Fatal(err)
	}
	_ = f.RemoveAll(d)
	if _, err := r.Usage(ctx, silo); !errors.Is(err, kri.ErrNotRunning) {
		t.Fatalf("stopped: %v", err)
	}
}

// No memory.max (an engine run without --memory): the silo's own memory is the limit shown.
func TestUsageLimitFallsBackToTheSilosMemory(t *testing.T) {
	u := withLimit(kri.Usage{Memory: 1}, 256<<20)
	if u.MemoryLimit != 256<<20 {
		t.Fatal(u)
	}
}
