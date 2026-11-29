// Package hostusage reads what a silo uses from the host's own counters (`kvo top`): a cgroup v2's
// CPU time and working set, or one process's CPU time and memory where a silo has no cgroup of
// its own. Every read is a few small files: the agent reads every running silo every 15 s (E058:
// 0.05% of one core for 20 silos). Nothing here runs a command or looks inside a silo.
package hostusage

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"kevaso.com/core/sdk/kri"
)

// Read reads a file on the host (hostexec.Runner.ReadFile, or a test's map).
type Read func(path string) ([]byte, error)

// Root is where cgroup v2 is mounted.
const Root = "/sys/fs/cgroup"

// ErrCgroupV1 is the host booted with cgroup v1 (or a hybrid): none of the files are there.
var ErrCgroupV1 = fmt.Errorf("%w: this host runs cgroup v1; usage needs cgroup v2", kri.ErrNoUsage)

// CheckV2 says whether the host runs cgroup v2 (its root has cgroup.controllers).
func CheckV2(read Read) error {
	if _, err := read(Root + "/cgroup.controllers"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrCgroupV1
		}
		return err
	}
	return nil
}

// Cgroup reads one cgroup (dir, absolute under Root): CPU from cpu.stat usage_usec; memory as
// the working set Kubernetes uses, memory.current less memory.stat inactive_file (a VM's disk
// image passes through the host's page cache as inactive file, E057); its limit from memory.max
// ("max": 0); OOM kills from memory.events. A missing dir is os.ErrNotExist (wrapped).
func Cgroup(read Read, dir string) (kri.Usage, error) {
	var u kri.Usage
	cpu, err := read(dir + "/cpu.stat")
	if err != nil {
		return u, err
	}
	usec, ok := field(cpu, "usage_usec")
	if !ok {
		return u, fmt.Errorf("%s/cpu.stat has no usage_usec", dir)
	}
	u.CPUSeconds = float64(usec) / 1e6
	cur, err := read(dir + "/memory.current")
	if err != nil {
		return u, err
	}
	mem, err := strconv.ParseInt(strings.TrimSpace(string(cur)), 10, 64)
	if err != nil {
		return u, fmt.Errorf("%s/memory.current: %w", dir, err)
	}
	if st, err := read(dir + "/memory.stat"); err == nil {
		if inactive, ok := field(st, "inactive_file"); ok && inactive < mem {
			mem -= inactive
		}
	}
	u.Memory = mem
	if b, err := read(dir + "/memory.max"); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			u.MemoryLimit = v
		}
	}
	if b, err := read(dir + "/memory.events"); err == nil {
		u.OOMKills, _ = field(b, "oom_kill")
	}
	return u, nil
}

// Add is the sum of a and b (a silo spread over several cgroups or processes): the smaller
// non-zero limit holds.
func Add(a, b kri.Usage) kri.Usage {
	a.CPUSeconds += b.CPUSeconds
	a.Memory += b.Memory
	a.OOMKills += b.OOMKills
	if a.MemoryLimit == 0 || b.MemoryLimit != 0 && b.MemoryLimit < a.MemoryLimit {
		a.MemoryLimit = b.MemoryLimit
	}
	return a
}

// CgroupOf is the cgroup of process pid, absolute under Root, from /proc/PID/cgroup (cgroup v2:
// the line "0::/PATH"). kevasod runs in the host's cgroup namespace, so PATH is the host's.
func CgroupOf(read Read, pid int) (string, error) {
	b, err := read("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if p, ok := strings.CutPrefix(l, "0::"); ok && strings.HasPrefix(p, "/") {
			return Root + strings.TrimRight(p, "/"), nil
		}
	}
	return "", ErrCgroupV1
}

// ClockTicks is USER_HZ, what /proc/PID/stat counts CPU time in: 100 on every Linux architecture
// Kevaso runs on (the kernel's ABI, whatever the kernel's own HZ).
const ClockTicks = 100

// Process reads one process: CPU from /proc/PID/stat (utime + stime), memory from
// /proc/PID/status RssAnon (its own pages; RssFile is shared code, RssShmem a VM's guest memory
// only when the VMM maps it shared). A gone process is os.ErrNotExist (wrapped).
func Process(read Read, pid int) (kri.Usage, error) {
	var u kri.Usage
	p := "/proc/" + strconv.Itoa(pid)
	stat, err := read(p + "/stat")
	if err != nil {
		return u, err
	}
	// The command name, field 2, is in parentheses and may hold spaces ("libkrun VM"): the
	// fields count from after its closing one. utime and stime are fields 14 and 15.
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return u, fmt.Errorf("%s/stat: %q", p, stat)
	}
	f := strings.Fields(string(stat[i+1:]))
	if len(f) < 13 {
		return u, fmt.Errorf("%s/stat: %q", p, stat)
	}
	ut, err1 := strconv.ParseInt(f[11], 10, 64)
	st, err2 := strconv.ParseInt(f[12], 10, 64)
	if err1 != nil || err2 != nil {
		return u, fmt.Errorf("%s/stat: %q", p, stat)
	}
	u.CPUSeconds = float64(ut+st) / ClockTicks
	status, err := read(p + "/status")
	if err != nil {
		return u, err
	}
	for _, l := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(l, "RssAnon:"); ok {
			kb, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			if err != nil {
				return u, fmt.Errorf("%s/status: RssAnon %q", p, v)
			}
			u.Memory = kb << 10
		}
	}
	return u, nil
}

// Host is the whole machine: CPU in use from /proc/stat (every state but idle and iowait),
// memory as MemTotal less MemAvailable.
type Host struct {
	CPUSeconds     float64 // busy CPU time, cumulative, over every core
	Cores          int
	Memory         int64
	MemoryCapacity int64
}

// ReadHost reads /proc/stat and /proc/meminfo.
func ReadHost(read Read) (Host, error) {
	var h Host
	stat, err := read("/proc/stat")
	if err != nil {
		return h, err
	}
	for _, l := range strings.Split(string(stat), "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		if f[0] != "cpu" {
			h.Cores++
			continue
		}
		// user nice system idle iowait irq softirq steal (guest and guest_nice are in user)
		var busy int64
		for j, v := range f[1:] {
			n, _ := strconv.ParseInt(v, 10, 64)
			if j == 3 || j == 4 || j >= 8 {
				continue
			}
			busy += n
		}
		h.CPUSeconds = float64(busy) / ClockTicks
	}
	mi, err := read("/proc/meminfo")
	if err != nil {
		return h, err
	}
	total, ok1 := field(mi, "MemTotal:")
	avail, ok2 := field(mi, "MemAvailable:")
	if !ok1 || !ok2 {
		return h, errors.New("/proc/meminfo: no MemTotal or MemAvailable")
	}
	h.MemoryCapacity, h.Memory = total<<10, (total-avail)<<10
	return h, nil
}

// field is the number after name on a line of b ("name value").
func field(b []byte, name string) (int64, bool) {
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == name {
			v, err := strconv.ParseInt(f[1], 10, 64)
			return v, err == nil
		}
	}
	return 0, false
}
