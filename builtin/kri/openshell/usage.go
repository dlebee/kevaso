package openshell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"kevaso.com/core/builtin/kri/hostusage"
	"kevaso.com/core/sdk/kri"
)

// vmProcess is the name OpenShell's VM driver gives a sandbox's VM process.
const vmProcess = "libkrun VM"

// Usage implements kri.Usager (E059):
//   - Docker driver: the sandbox's containers' cgroups (found by its name, as Stop finds them).
//   - VM driver: its "libkrun VM" process. It has no cgroup of its own (every VM sandbox runs in
//     its gateway's unit, with the gateway), so its own CPU time and anonymous memory; libkrun
//     gives freed guest memory back by itself, so that follows the guest. The process is the
//     one whose arguments carry OPENSHELL_SANDBOX=<its sandbox>.
//
// What it found is remembered, and looked for again only once it has gone.
func (r *Runtime) Usage(ctx context.Context, id kri.ID) (kri.Usage, error) {
	s, ok := r.load(id)
	if !ok {
		return kri.Usage{}, fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	if !s.Running {
		return kri.Usage{}, fmt.Errorf("%s: %w", id, kri.ErrNotRunning)
	}
	var u kri.Usage
	var err error
	if s.Gateway.Driver == DriverDocker {
		u, err = r.containerUsage(ctx, s)
	} else {
		u, err = r.vmUsage(s)
	}
	if err != nil {
		return kri.Usage{}, err
	}
	if u.MemoryLimit == 0 || s.Gateway.Driver != DriverDocker {
		u.MemoryLimit = s.Memory
	}
	return u, nil
}

func (r *Runtime) containerUsage(ctx context.Context, s state) (kri.Usage, error) {
	if dirs := r.found.Get(s.ID); dirs != "" {
		u, err := r.readCgroups(strings.Split(dirs, "\n"))
		if err == nil {
			return u, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return kri.Usage{}, err
		}
		r.found.Forget(s.ID)
	}
	var b bytes.Buffer
	code, err := r.Host.Run(ctx, Cmd{Name: "docker", Args: []string{"ps", "--filter", "name=" + SandboxName(s.ID), "--format", "{{.ID}} {{.Names}}"}, Stdout: &b, Stderr: io.Discard})
	if err == nil && code != 0 {
		err = fmt.Errorf("exit %d", code)
	}
	if err != nil {
		return kri.Usage{}, fmt.Errorf("docker ps: %w", err)
	}
	var ids []string
	for _, l := range strings.Split(b.String(), "\n") {
		if f := strings.Fields(l); len(f) == 2 && strings.Contains(f[1], SandboxName(s.ID)) {
			ids = append(ids, f[0])
		}
	}
	if len(ids) == 0 {
		return kri.Usage{}, fmt.Errorf("%s: %w (no container of its sandbox runs)", s.ID, kri.ErrNotRunning)
	}
	b.Reset()
	code, err = r.Host.Run(ctx, Cmd{Name: "docker", Args: append([]string{"inspect", "--format", "{{.State.Pid}}"}, ids...), Stdout: &b, Stderr: io.Discard})
	if err == nil && code != 0 {
		err = fmt.Errorf("exit %d", code)
	}
	if err != nil {
		return kri.Usage{}, fmt.Errorf("docker inspect: %w", err)
	}
	var dirs []string
	for _, f := range strings.Fields(b.String()) {
		pid, _ := strconv.Atoi(f)
		if pid == 0 {
			continue
		}
		d, err := hostusage.CgroupOf(r.Host.ReadFile, pid)
		if err != nil {
			return kri.Usage{}, err
		}
		dirs = append(dirs, d)
	}
	if len(dirs) == 0 {
		return kri.Usage{}, fmt.Errorf("%s: %w", s.ID, kri.ErrNotRunning)
	}
	u, err := r.readCgroups(dirs)
	if err != nil {
		return kri.Usage{}, err
	}
	r.found.Set(s.ID, strings.Join(dirs, "\n"))
	return u, nil
}

func (r *Runtime) readCgroups(dirs []string) (kri.Usage, error) {
	var sum kri.Usage
	for _, d := range dirs {
		u, err := hostusage.Cgroup(r.Host.ReadFile, d)
		if err != nil {
			return kri.Usage{}, err
		}
		sum = hostusage.Add(sum, u)
	}
	return sum, nil
}

// vmUsage reads the sandbox's VM process, found by OPENSHELL_SANDBOX in its arguments.
func (r *Runtime) vmUsage(s state) (kri.Usage, error) {
	mark := []byte("OPENSHELL_SANDBOX=" + SandboxName(s.ID))
	is := func(pid int) bool {
		cmd, err := r.Host.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
		if err != nil || !hasArg(cmd, mark) {
			return false
		}
		comm, err := r.Host.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
		return err == nil && strings.TrimSpace(string(comm)) == vmProcess
	}
	pid, _ := strconv.Atoi(r.found.Get(s.ID))
	if pid == 0 || !is(pid) {
		r.found.Forget(s.ID)
		pid = 0
		cmds, _ := r.Host.Glob("/proc/[0-9]*/cmdline")
		for _, c := range cmds {
			if p, _ := strconv.Atoi(path.Base(path.Dir(c))); p > 0 && is(p) {
				pid = p
				break
			}
		}
		if pid == 0 {
			return kri.Usage{}, fmt.Errorf("%s: %w (no %s process of its sandbox)", s.ID, kri.ErrNotRunning, vmProcess)
		}
	}
	u, err := hostusage.Process(r.Host.ReadFile, pid)
	if errors.Is(err, fs.ErrNotExist) {
		r.found.Forget(s.ID)
		return kri.Usage{}, fmt.Errorf("%s: %w (its VM process ended)", s.ID, kri.ErrNotRunning)
	}
	if err != nil {
		return kri.Usage{}, err
	}
	r.found.Set(s.ID, strconv.Itoa(pid))
	return u, nil
}

// hasArg says whether a NUL-separated command line has an argument that is mark, or ends with it
// (an "--env OPENSHELL_SANDBOX=…" pair, or the variable inside a longer argument).
func hasArg(cmdline, mark []byte) bool {
	for _, a := range bytes.Split(cmdline, []byte{0}) {
		if bytes.Equal(a, mark) || bytes.HasSuffix(a, mark) {
			return true
		}
	}
	return false
}
