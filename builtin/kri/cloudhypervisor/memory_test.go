package cloudhypervisor

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// A VM that may grow boots at its size with a virtio-mem region for the rest (E071); one that
// can't has no region at all.
func TestVMMArgsGrowableMemory(t *testing.T) {
	n := NamesFor(id("x"))
	a := strings.Join(VMMArgs(n, Layout{}, 2048, 8192), " ")
	if !strings.Contains(a, "--memory size=2048M,hotplug_method=virtio-mem,hotplug_size=6144M ") {
		t.Fatal(a)
	}
	if !strings.Contains(a, "--balloon size=0,deflate_on_oom=on,free_page_reporting=on") {
		t.Fatal("the balloon stays: ", a)
	}
	for _, max := range []int64{0, 2048, 1024} {
		if a := strings.Join(VMMArgs(n, Layout{}, 2048, max), " "); strings.Contains(a, "hotplug") {
			t.Errorf("max %d: %s", max, a)
		}
	}
	// With a folder volume its memory is shared, plugged memory included.
	l := LayoutFor(n, []kri.Volume{{Name: "data", MountPath: "/data", HostPath: "/srv/data"}}, "")
	if a := strings.Join(VMMArgs(n, l, 1024, 4096), " "); !strings.Contains(a, "size=1024M,hotplug_method=virtio-mem,hotplug_size=3072M,shared=on") {
		t.Fatal(a)
	}
	if u := UnitFor(n, 2, 2048, 8192, "fw", "m", Layout{}); !strings.Contains(u, "hotplug_size=6144M") {
		t.Fatal(u)
	}
}

// Create keeps the most it may grow to, and its unit boots it at its request.
func TestCreateKeepsMemoryMax(t *testing.T) {
	h := newFakeHost()
	r := newRuntime(t, h)
	vm := id("grow")
	if err := r.Create(context.Background(), kri.Spec{ID: vm, Image: "ubuntu-24.04", CPUMilli: 2000, Memory: 2 << 30, MemoryMax: 8 << 30}); err != nil {
		t.Fatal(err)
	}
	st, ok := r.state(vm)
	if !ok || st.MemMiB != 2048 || st.MaxMiB != 8192 {
		t.Fatalf("%+v", st)
	}
	if u := string(h.files["/etc/systemd/system/"+NamesFor(vm).Unit]); !strings.Contains(u, "size=2048M,hotplug_method=virtio-mem,hotplug_size=6144M") {
		t.Fatal(u)
	}
	plain := id("plain")
	if err := r.Create(context.Background(), kri.Spec{ID: plain, Image: "ubuntu-24.04", CPUMilli: 1000, Memory: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	if st, _ := r.state(plain); st.MaxMiB != 0 {
		t.Fatalf("%+v", st)
	}
}

// ResizeMemory asks the VMM for a size held between its request and its most; MemorySize reads
// back what the VMM says the guest has.
func TestResizeMemory(t *testing.T) {
	h := newFakeHost()
	r := newRuntime(t, h)
	vm := id("web")
	n := NamesFor(vm)
	b, _ := json.Marshal(State{ID: vm, IP: "10.64.0.2", MemMiB: 2048, MaxMiB: 8192, Started: true})
	h.files[n.Dir+"/silo.json"] = b
	active := false
	h.answer = func(cmd string) (string, error) {
		switch {
		case strings.HasPrefix(cmd, "systemctl is-active"):
			if active {
				return "active", nil
			}
			return "inactive", errors.New("exit 3")
		case strings.HasSuffix(cmd, " info"):
			// asked 6Gi; the guest is still giving back what it had over that
			return `{"config":{"memory":{"size":2147483648,"hotplugged_size":4294967296}},"memory_actual_size":8589934592}`, nil
		}
		return "", nil
	}
	ctx := context.Background()
	if err := r.ResizeMemory(ctx, vm, 4<<30); !errors.Is(err, kri.ErrNotRunning) {
		t.Fatalf("stopped: %v", err)
	}
	if _, err := r.MemorySize(ctx, vm); !errors.Is(err, kri.ErrNotRunning) {
		t.Fatalf("stopped: %v", err)
	}
	active = true
	for size, want := range map[int64]string{4 << 30: "4096M", 64 << 30: "8192M", 1 << 30: "2048M", 3<<30 + 5: "3072M"} {
		h.cmds = nil
		if err := r.ResizeMemory(ctx, vm, size); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(h.cmds, "\n"); !strings.Contains(got, BinDir+"/ch-remote --api-socket "+n.Socket+" resize --memory "+want) {
			t.Errorf("%d: %s", size, got)
		}
	}
	if got, err := r.MemorySize(ctx, vm); err != nil || got != 6<<30 {
		t.Fatalf("MemorySize %d, %v", got, err)
	}
	fixed := id("fixed")
	b, _ = json.Marshal(State{ID: fixed, IP: "10.64.0.3", MemMiB: 2048, Started: true})
	h.files[NamesFor(fixed).Dir+"/silo.json"] = b
	if err := r.ResizeMemory(ctx, fixed, 4<<30); err == nil || !strings.Contains(err.Error(), "without room to grow") {
		t.Fatalf("made without a limit: %v", err)
	}
	if _, err := r.MemorySize(ctx, id("nobody")); !errors.Is(err, kri.ErrNotFound) {
		t.Fatalf("absent: %v", err)
	}
}

func TestRequestedSize(t *testing.T) {
	// Never resized: hotplugged_size is null.
	if got, err := requestedSize([]byte(`{"config":{"memory":{"size":1073741824,"hotplugged_size":null}},"memory_actual_size":1073741824}`)); err != nil || got != 1<<30 {
		t.Errorf("never resized: %d, %v", got, err)
	}
	if _, err := requestedSize([]byte(`{"config":{"memory":{"size":0}}}`)); err == nil {
		t.Error("0 taken")
	}
	if _, err := requestedSize([]byte(`not json`)); err == nil {
		t.Error("garbage taken")
	}
}
