package cloudhypervisor

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// A VM's usage is its VMM unit's cgroup plus its virtiofsd units', held to the VM's size.
func TestUsageIsTheVMMUnitAndItsShares(t *testing.T) {
	h := newFakeHost()
	r := newRuntime(t, h)
	vm := id("web")
	if _, err := r.Usage(context.Background(), vm); !errors.Is(err, kri.ErrNotFound) {
		t.Fatalf("absent: %v", err)
	}
	n := NamesFor(vm)
	b, _ := json.Marshal(State{ID: vm, IP: "10.64.0.2", MemMiB: 2048, Started: true})
	h.files[n.Dir+"/silo.json"] = b
	h.files["/sys/fs/cgroup/cgroup.controllers"] = []byte("cpu memory\n")
	if _, err := r.Usage(context.Background(), vm); !errors.Is(err, kri.ErrNotRunning) {
		t.Fatalf("no unit cgroup: %v", err)
	}
	d := "/sys/fs/cgroup/system.slice/" + n.Unit
	h.files[d+"/cpu.stat"] = []byte("usage_usec 10260000\n")
	h.files[d+"/memory.current"] = []byte("1073741824\n")
	h.files[d+"/memory.stat"] = []byte("inactive_file 268435456\n")
	h.files[d+"/memory.max"] = []byte("max\n")
	fs := "/sys/fs/cgroup/system.slice/" + strings.TrimSuffix(n.Unit, ".service") + "-fs-data.service"
	h.files[fs+"/cpu.stat"] = []byte("usage_usec 740000\n")
	h.files[fs+"/memory.current"] = []byte("16777216\n")
	u, err := r.Usage(context.Background(), vm)
	if err != nil {
		t.Fatal(err)
	}
	if u.CPUSeconds != 11 || u.Memory != 784<<20 || u.MemoryLimit != 2048<<20 || u.OOMKills != 0 {
		t.Fatalf("%+v", u)
	}
}

// cgroup v1: there is no unit cgroup to read, and Usage says why rather than "not running".
func TestUsageOnCgroupV1(t *testing.T) {
	h := newFakeHost()
	r := newRuntime(t, h)
	vm := id("old")
	b, _ := json.Marshal(State{ID: vm, IP: "10.64.0.2", MemMiB: 512, Started: true})
	h.files[NamesFor(vm).Dir+"/silo.json"] = b
	if _, err := r.Usage(context.Background(), vm); !errors.Is(err, kri.ErrNoUsage) {
		t.Fatalf("cgroup v1: %v", err)
	}
}

// Every VM gets a balloon that only reports freed pages (E057): it never takes memory.
func TestEveryVMHasAFreePageReportingBalloon(t *testing.T) {
	a := strings.Join(VMMArgs(NamesFor(id("x")), Layout{}, 1024, 0), " ")
	if !strings.Contains(a, "--balloon size=0,deflate_on_oom=on,free_page_reporting=on") {
		t.Fatal(a)
	}
}
