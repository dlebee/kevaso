package openshell

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// The VM driver's sandboxes share their gateway's cgroup: usage is the sandbox's own
// "libkrun VM" process, found by OPENSHELL_SANDBOX in its arguments, and remembered.
func TestUsageOfAVMSandboxIsItsProcess(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := newRuntimeOn(f, DriverVM)
	if _, err := r.Usage(ctx, siloA); !errors.Is(err, kri.ErrNotFound) {
		t.Fatalf("absent: %v", err)
	}
	started(t, r, siloA, siloB)
	vm := func(pid, sandbox, comm string) {
		f.files["/proc/"+pid+"/cmdline"] = []byte("openshell-driver-vm\x00--internal-run-vm\x00--env\x00OPENSHELL_SANDBOX=" + sandbox + "\x00")
		f.files["/proc/"+pid+"/comm"] = []byte(comm + "\n")
		f.files["/proc/"+pid+"/stat"] = []byte(pid + " (" + comm + ") S 1 1 1 0 -1 0 0 0 0 0 702 300 0 0 20 0 9 0 1 1 1")
		f.files["/proc/"+pid+"/status"] = []byte("Name:\t" + comm + "\nRssAnon:\t  454656 kB\n")
	}
	vm("90", SandboxName(siloB), vmProcess)          // its neighbour's VM
	vm("91", SandboxName(siloA), "openshell-driver") // the driver, before it names itself
	vm("92", SandboxName(siloA), vmProcess)
	u, err := r.Usage(ctx, siloA)
	if err != nil || u.CPUSeconds != 10.02 || u.Memory != 454656<<10 {
		t.Fatalf("%+v %v", u, err)
	}
	if got := r.found.Get(siloA); got != "92" {
		t.Fatalf("remembered %q, want its VM process 92", got)
	}
	// The process ends (the sandbox stopped under Kevaso): not running, and forgotten.
	for _, p := range []string{"cmdline", "comm", "stat", "status"} {
		delete(f.files, "/proc/92/"+p)
	}
	if _, err := r.Usage(ctx, siloA); !errors.Is(err, kri.ErrNotRunning) {
		t.Fatalf("its process gone: %v", err)
	}
	if err := r.Stop(ctx, siloB); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Usage(ctx, siloB); !errors.Is(err, kri.ErrNotRunning) {
		t.Fatalf("stopped: %v", err)
	}
}

// The Docker driver: every container of the sandbox, by its cgroup.
func TestUsageOfAContainerSandboxIsItsCgroups(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := newRuntimeOn(f, DriverDocker)
	started(t, r, siloA)
	f.pids = map[string]int{SandboxName(siloA): 300}
	d := "/sys/fs/cgroup/system.slice/docker-cid.scope"
	f.files["/proc/300/cgroup"] = []byte("0::/system.slice/docker-cid.scope\n")
	f.files[d+"/cpu.stat"] = []byte("usage_usec 10040000\n")
	f.files[d+"/memory.current"] = []byte("342884352\n")
	f.files[d+"/memory.max"] = []byte("1073741824\n")
	u, err := r.Usage(ctx, siloA)
	if err != nil || u.CPUSeconds != 10.04 || u.Memory != 327<<20 || u.MemoryLimit != 1<<30 {
		t.Fatalf("%+v %v", u, err)
	}
	ps := f.ran("docker ps --filter")
	if _, err := r.Usage(ctx, siloA); err != nil || f.ran("docker ps --filter") != ps {
		t.Fatalf("second read asked Docker again: %v\n%s", err, strings.Join(f.cmds, "\n"))
	}
}
