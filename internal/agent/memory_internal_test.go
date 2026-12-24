package agent

import (
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/clock"
)

const mi = int64(1) << 20
const gi = int64(1) << 30

// The size a dynamic-memory VM is given: its use plus headroom, between its request and its limit,
// grown only as far as the host has room, taken back only by at least a headroom's worth.
func TestMemTarget(t *testing.T) {
	for _, c := range []struct {
		name string
		in   memInput
		want int64
	}{
		{"idle stays at its request", memInput{request: 2 * gi, max: 8 * gi, size: 2 * gi, used: 300 * mi, room: 20 * gi}, 2 * gi},
		{"grows to its use plus headroom", memInput{request: 2 * gi, max: 8 * gi, size: 2 * gi, used: 1900 * mi, room: 20 * gi}, 2432 * mi},
		{"never past its limit", memInput{request: 2 * gi, max: 4 * gi, size: 3 * gi, used: 3900 * mi, room: 20 * gi}, 4 * gi},
		{"only as far as the host has room", memInput{request: 2 * gi, max: 8 * gi, size: 2 * gi, used: 5 * gi, room: 1000 * mi}, 2*gi + 896*mi},
		{"no room: stays", memInput{request: 2 * gi, max: 8 * gi, size: 3 * gi, used: 3 * gi, room: -5 * gi}, 3 * gi},
		{"gives back what it doesn't use", memInput{request: 2 * gi, max: 8 * gi, size: 6 * gi, used: 2500 * mi, room: 0}, 3 * gi},
		{"never under its request", memInput{request: 2 * gi, max: 8 * gi, size: 6 * gi, used: 100 * mi, room: 0}, 2 * gi},
		{"a little slack: no resize", memInput{request: 2 * gi, max: 8 * gi, size: 3 * gi, used: 2200 * mi, room: 0}, 3 * gi},
		{"a big request keeps a quarter free", memInput{request: 16 * gi, max: 32 * gi, size: 16 * gi, used: 14 * gi, room: 64 * gi}, 18 * gi},
	} {
		got := memTarget(c.in)
		if got != c.want {
			t.Errorf("%s: %d MiB, want %d MiB", c.name, got/mi, c.want/mi)
		}
		// Never under what the guest uses (E071: below it, its biggest process is killed).
		if got < c.in.used && got < c.in.size {
			t.Errorf("%s: %d MiB is under its use %d MiB", c.name, got/mi, c.in.used/mi)
		}
		if got%memStep != 0 && got != c.in.size {
			t.Errorf("%s: %d isn't whole blocks", c.name, got)
		}
	}
}

func TestHostRoom(t *testing.T) {
	// 64 GiB host, 20 GiB used, 6 GiB of requests not used yet: margin 5% (3.2 GiB).
	if got := hostRoom(64*gi, 20*gi, 6*gi); got != 64*gi-20*gi-64*gi/20-6*gi {
		t.Errorf("%d", got)
	}
	// A small host keeps at least 1 GiB.
	if got := hostRoom(8*gi, 2*gi, 0); got != 5*gi {
		t.Errorf("%d", got)
	}
}

func TestMeminfoUsed(t *testing.T) {
	got, err := meminfoUsed([]byte("MemTotal:        8302592 kB\nMemFree:         7000000 kB\nMemAvailable:    7790592 kB\nCached:  100 kB\n"))
	if err != nil || got != (8302592-7790592)<<10 {
		t.Fatalf("%d %v", got, err)
	}
	for _, bad := range []string{"", "MemTotal: 10 kB\n", "MemTotal: 10 kB\nMemAvailable: 20 kB\n"} {
		if _, err := meminfoUsed([]byte(bad)); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
}

func dynSilo(ttl string) *v1.Silo {
	return &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "web", Namespace: "dev", UID: "u1"},
		Spec: v1.SiloSpec{Runtime: "cloud-hypervisor", Resources: v1.Resources{
			Requests: v1.ResourceList{CPU: "1", Memory: "2Gi"}, Limits: v1.ResourceList{Memory: "8Gi"}, OverRequestTTL: ttl}}}
}

// Over its request is counted from when it went over; back under resets it; the TTL makes the
// restart due only once that long has passed, and only with a TTL.
func TestOverRequestTTL(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC))
	a := &Agent{Clock: clk}
	s := dynSilo("30m")
	if !a.noteMemory(s, 2*gi, 1*gi) || a.memoryRestartDue(s) {
		t.Fatal("first look: status to write, nothing due")
	}
	if !a.noteMemory(s, 3*gi, 2500*mi) {
		t.Fatal("over: status to write")
	}
	clk.Step(29 * time.Minute)
	if a.noteMemory(s, 3*gi, 2600*mi) || a.memoryRestartDue(s) {
		t.Fatal("29 minutes over: nothing due, nothing to write")
	}
	clk.Step(20 * time.Minute) // still over, now past its TTL
	if !a.noteMemory(s, 3*gi, 2600*mi) || !a.memoryRestartDue(s) {
		t.Fatal("past its TTL: due")
	}
	var st v1.SiloStatus
	a.memoryStatus(s, &st)
	if st.Memory == nil || st.Memory.Size != "3Gi" || st.Memory.OverRequestSince == nil {
		t.Fatalf("%+v", st.Memory)
	}

	// Back under its request: the clock starts again.
	b := &Agent{Clock: clk}
	s2 := dynSilo("30m")
	b.noteMemory(s2, 3*gi, 2500*mi)
	clk.Step(25 * time.Minute)
	b.noteMemory(s2, 2*gi, 1*gi)
	clk.Step(10 * time.Minute)
	b.noteMemory(s2, 3*gi, 2500*mi)
	if b.memoryRestartDue(s2) {
		t.Fatal("went back under: counted afresh")
	}

	// No TTL (the default): never due, however long.
	c := &Agent{Clock: clk}
	s3 := dynSilo("")
	c.noteMemory(s3, 3*gi, 2500*mi)
	clk.Step(72 * time.Hour)
	c.noteMemory(s3, 3*gi, 2500*mi)
	if c.memoryRestartDue(s3) {
		t.Fatal("no TTL: due")
	}

	// A restarted agent keeps when it went over, from the silo's status.
	d := &Agent{Clock: clk}
	s4 := dynSilo("30m")
	since := clk.Now().Add(-time.Hour)
	s4.Status.Memory = &v1.SiloMemory{OverRequestSince: &since}
	d.noteMemory(s4, 3*gi, 2500*mi)
	if !d.memoryRestartDue(s4) {
		t.Fatal("over for an hour before the agent restarted: due")
	}
}

// A silo that can't grow has no status.memory.
func TestMemoryStatusOnlyForDynamicMemory(t *testing.T) {
	a := &Agent{Clock: clock.Real{}}
	s := dynSilo("")
	s.Spec.Resources.Limits = v1.ResourceList{}
	st := v1.SiloStatus{Memory: &v1.SiloMemory{Size: "1Gi"}}
	a.memoryStatus(s, &st)
	if st.Memory != nil {
		t.Fatalf("%+v", st.Memory)
	}
}

func TestMiB(t *testing.T) {
	for n, want := range map[int64]string{2168460 << 10: "2117Mi", 3 << 30: "3Gi", 1<<20 + 5: "1Mi"} {
		if got := mib(n); got != want {
			t.Errorf("mib(%d) = %s, want %s", n, got, want)
		}
	}
}
