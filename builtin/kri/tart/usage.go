package tart

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	"kevaso.com/core/sdk/kri"
)

// vmProcessName is what Virtualization.framework's process for one VM is called.
const vmProcessName = "com.apple.Virtualization.VirtualMachine"

// FootprintNote says what a tart silo's memory is.
const FootprintNote = "the VM's footprint on the Mac: a macOS guest holds all its memory"

// Usage implements kri.Usager: the VM's Virtualization.framework process (a Mac has no cgroups),
// found by the disk image it holds open (lsof) and remembered while it runs. CPU is the process's
// CPU time (ps); memory its physical footprint (footprint, what Activity Monitor shows). A macOS
// guest fills its memory, so the footprint is the VM's whole size almost at once (E059: 4117 MiB
// of a 4 GiB VM, idle or busy): it is what the VM costs the Mac, never what the guest uses, and
// MemoryNote says so. About 0.1 s of commands a read; a Mac runs two macOS VMs at most.
func (r *Runtime) Usage(ctx context.Context, id kri.ID) (kri.Usage, error) {
	s, ok := r.load(id)
	if !ok {
		return kri.Usage{}, fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	pid, cpu, ok := r.vmCPU(ctx, r.vmPID(id))
	if !ok {
		r.found.Forget(id)
		p, err := r.findVM(ctx, s.VM)
		if err != nil {
			return kri.Usage{}, err
		}
		if pid, cpu, ok = r.vmCPU(ctx, p); !ok {
			return kri.Usage{}, fmt.Errorf("%s: %w", id, kri.ErrNotRunning)
		}
	}
	mem, err := r.footprint(ctx, pid)
	if err != nil {
		return kri.Usage{}, err
	}
	r.found.Set(id, strconv.Itoa(pid))
	return kri.Usage{CPUSeconds: cpu, Memory: mem, MemoryLimit: s.Memory, MemoryNote: FootprintNote}, nil
}

func (r *Runtime) vmPID(id kri.ID) int {
	p, _ := strconv.Atoi(r.found.Get(id))
	return p
}

// out runs a host command and returns its output (exit 0 only).
func (r *Runtime) out(ctx context.Context, name string, args ...string) ([]byte, bool) {
	var b bytes.Buffer
	code, err := r.Host.Run(ctx, Cmd{Name: name, Args: args, Stdout: &b, Stderr: io.Discard})
	return b.Bytes(), err == nil && code == 0
}

// vmCPU is pid's CPU time, if pid is still a VM process.
func (r *Runtime) vmCPU(ctx context.Context, pid int) (int, float64, bool) {
	if pid <= 0 {
		return 0, 0, false
	}
	b, ok := r.out(ctx, "ps", "-o", "time=,comm=", "-p", strconv.Itoa(pid))
	f := strings.Fields(string(b))
	if !ok || len(f) < 2 || !strings.HasSuffix(f[len(f)-1], "/"+vmProcessName) {
		return 0, 0, false
	}
	cpu, err := psTime(f[0])
	return pid, cpu, err == nil
}

// findVM is the VM process holding vm's disk image (lsof -F: "p<pid>" lines, then its files).
func (r *Runtime) findVM(ctx context.Context, vm string) (int, error) {
	b, _ := r.out(ctx, "lsof", "-nP", "-F", "pn", "-c", "com.apple.Virtualization")
	pid := 0
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(l, "p"):
			pid, _ = strconv.Atoi(l[1:])
		case strings.HasPrefix(l, "n") && strings.HasSuffix(l, "/vms/"+vm+"/disk.img") && pid > 0:
			return pid, nil
		}
	}
	return 0, fmt.Errorf("%s: %w (no VM process holds its disk)", vm, kri.ErrNotRunning)
}

// footprint is pid's physical footprint: footprint's "Footprint: 4127 MB" (1024-based units).
func (r *Runtime) footprint(ctx context.Context, pid int) (int64, error) {
	b, ok := r.out(ctx, "footprint", "-p", strconv.Itoa(pid))
	if !ok {
		return 0, fmt.Errorf("footprint -p %d: %w (the VM process ended)", pid, kri.ErrNotRunning)
	}
	_, rest, found := strings.Cut(string(b), "Footprint: ")
	f := strings.Fields(rest)
	if !found || len(f) < 2 {
		return 0, fmt.Errorf("footprint -p %d: no footprint in %q", pid, firstLines(b))
	}
	v, err := strconv.ParseFloat(f[0], 64)
	mult := map[string]float64{"B": 1, "KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30, "TB": 1 << 40}[f[1]]
	if err != nil || mult == 0 {
		return 0, fmt.Errorf("footprint -p %d: %q", pid, f[0]+" "+f[1])
	}
	return int64(v * mult), nil
}

func firstLines(b []byte) string {
	s := string(b)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// psTime reads ps's CPU time: [[DD-]HH:]MM:SS.cc.
func psTime(s string) (float64, error) {
	days := 0.0
	if d, rest, ok := strings.Cut(s, "-"); ok {
		n, err := strconv.ParseFloat(d, 64)
		if err != nil {
			return 0, fmt.Errorf("ps time %q", s)
		}
		days, s = n, rest
	}
	var total float64
	for _, p := range strings.Split(s, ":") {
		n, err := strconv.ParseFloat(p, 64)
		if err != nil {
			return 0, fmt.Errorf("ps time %q", s)
		}
		total = total*60 + n
	}
	return days*86400 + total, nil
}
