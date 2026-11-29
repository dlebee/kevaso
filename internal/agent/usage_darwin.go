package agent

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// readHostCounters on a Mac, which gives no CPU counter without cgo: iostat's CPU over one
// second (user + system), and memory as Activity Monitor counts it in use: active, wired and
// compressed pages (vm_stat).
func readHostCounters(ctx context.Context) (HostCounters, error) {
	var h HostCounters
	h.Cores = runtime.NumCPU()
	total, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return h, fmt.Errorf("hw.memsize: %w", err)
	}
	h.MemoryCapacity = int64(total)
	out, err := exec.CommandContext(ctx, "/usr/bin/vm_stat").Output()
	if err != nil {
		return h, fmt.Errorf("vm_stat: %w", err)
	}
	if h.Memory, err = vmStatUsed(string(out)); err != nil {
		return h, err
	}
	out, err = exec.CommandContext(ctx, "/usr/sbin/iostat", "-n0", "-c", "2", "-w", "1").Output()
	if err != nil {
		return h, fmt.Errorf("iostat: %w", err)
	}
	busy, err := iostatBusy(string(out))
	if err != nil {
		return h, err
	}
	cpu := busy / 100 * float64(h.Cores)
	h.CPUNow = &cpu
	return h, nil
}

// vmStatUsed is active + wired + compressed pages, in bytes.
func vmStatUsed(out string) (int64, error) {
	page := int64(16384)
	if _, rest, ok := strings.Cut(out, "page size of "); ok {
		if f := strings.Fields(rest); len(f) > 0 {
			if v, err := strconv.ParseInt(f[0], 10, 64); err == nil {
				page = v
			}
		}
	}
	var pages int64
	found := 0
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Pages active", "Pages wired down", "Pages occupied by compressor":
			n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), "."), 10, 64)
			if err != nil {
				return 0, fmt.Errorf("vm_stat %q", l)
			}
			pages += n
			found++
		}
	}
	if found < 2 {
		return 0, errors.New("vm_stat: no active or wired pages")
	}
	return pages * page, nil
}

// iostatBusy is user + system, in percent, of iostat's last line (its second report, over the
// one second between them).
func iostatBusy(out string) (float64, error) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	f := strings.Fields(lines[len(lines)-1])
	if len(lines) < 3 || len(f) < 3 {
		return 0, fmt.Errorf("iostat: %q", out)
	}
	us, err1 := strconv.ParseFloat(f[0], 64)
	sy, err2 := strconv.ParseFloat(f[1], 64)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("iostat: %q", out)
	}
	return us + sy, nil
}
