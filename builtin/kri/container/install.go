package container

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/builtin/kri/container/ocienv"
	"kevaso.com/core/builtin/kri/hostexec"
	"kevaso.com/core/builtin/kri/hostpkg"
)

// Packages are what each engine needs from the distribution (nsenter comes with util-linux).
var Packages = map[string][]string{
	"docker": {"docker.io", "nftables", "iproute2"},
	"podman": {"podman", "catatonit", "nftables", "iproute2"}, // catatonit: podman's run --init
}

// DockerDaemonConfig is /etc/docker/daemon.json as Kevaso needs it, from what's there: Docker kept
// out of the host's firewall and networks (container silos use the silo bridge, through their
// pause container), live-restore (containers keep running while dockerd itself restarts: a
// package upgrade, a change to this file), and Kevaso's OCI runtime registered as kevaso-oci when
// register (ocienv: env secrets without the engine keeping them), removed when not. Every other
// key, and every other runtime, is kept. changed is false when cur already says all that (however
// it's laid out): dockerd isn't restarted for nothing. Pure.
func DockerDaemonConfig(cur []byte, register bool) (next []byte, changed bool) {
	return dockerDaemonConfig(cur, &register)
}

// DockerFirewallConfig is DockerDaemonConfig for a runtime that only needs Docker kept out of the
// host's firewall and networks (openshell-container): every runtime in cur stays as it is,
// Kevaso's OCI runtime included, so it never undoes what the container runtime registered. Pure.
func DockerFirewallConfig(cur []byte) (next []byte, changed bool) {
	return dockerDaemonConfig(cur, nil)
}

// dockerDaemonConfig registers Kevaso's OCI runtime when *register, removes it when not, and
// leaves the runtimes alone when register is nil.
func dockerDaemonConfig(cur []byte, register *bool) (next []byte, changed bool) {
	m := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(cur))
	dec.UseNumber()
	valid := dec.Decode(&m) == nil && m != nil
	if !valid {
		m = map[string]any{}
	}
	before, _ := json.MarshalIndent(m, "", "  ")
	m["iptables"], m["ip6tables"], m["bridge"], m["live-restore"] = false, false, "none", true
	rts, _ := m["runtimes"].(map[string]any)
	if rts == nil {
		rts = map[string]any{}
	}
	switch {
	case register == nil:
	case *register:
		rts[ocienv.RuntimeName] = map[string]any{"path": ocienv.ShimPath}
	default:
		delete(rts, ocienv.RuntimeName)
	}
	if len(rts) > 0 {
		m["runtimes"] = rts
	} else {
		delete(m, "runtimes")
	}
	next, _ = json.MarshalIndent(m, "", "  ")
	changed = !valid || !bytes.Equal(before, next)
	return append(next, '\n'), changed
}

const daemonJSON = "/etc/docker/daemon.json"

// dockerRestartPending is there while daemon.json was written and dockerd not restarted yet.
const dockerRestartPending = "/var/lib/kevaso/docker-restart-pending"

// Install readies the host: the engine, and the silo bridge with its baseline firewall (shared with
// the VM runtime).
func (r *Runtime) Install(ctx context.Context, progress func(string)) error {
	if progress == nil {
		progress = func(string) {}
	}
	progress("packages")
	if err := r.installPackages(ctx); err != nil {
		return err
	}
	if r.engine() == "docker" {
		if err := r.installDocker(ctx); err != nil {
			return err
		}
	} else {
		r.setEnvPath(false, "podman writes the container's OCI config to its storage on the host's disk (the bundle is under its graph root), so a runtime in front of crun would put the variables on disk too")
	}
	progress("silo bridge")
	if err := cloudhypervisor.SetupNetwork(ctx, chHost{r.Host}); err != nil {
		return err
	}
	if _, err := r.cmd(ctx, nil, "install", "-d", "-m", "0700", Dir); err != nil {
		return err
	}
	out, _ := r.eng(ctx, nil, "--version")
	if len(out) > 0 {
		r.Version = string(trim(out))
	}
	progress(r.engine() + " ready")
	return nil
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

// DockerCE is Docker's own engine package (download.docker.com). docker.io conflicts with it.
const DockerCE = "docker-ce"

// installPackages installs the engine's packages, one runtime at a time on the host (hostpkg).
// A host with Docker's own engine (DockerCE) keeps it: asking apt for docker.io there removed
// it for the distribution's, older one (Debian 12: 20.10), which openshell-container refuses.
func (r *Runtime) installPackages(ctx context.Context) error {
	defer hostpkg.Lock()()
	pkgs := Packages[r.engine()]
	if r.engine() == "docker" {
		if out, err := r.cmd(ctx, nil, "dpkg-query", "-W", "-f=${Status}", DockerCE); err == nil && strings.Contains(string(out), "install ok installed") {
			pkgs = slices.DeleteFunc(slices.Clone(pkgs), func(p string) bool { return p == "docker.io" })
		}
	}
	args := append([]string{"-c", hostpkg.Recording("DEBIAN_FRONTEND=noninteractive apt-get -o " + hostpkg.LockTimeout + " install -y -q \"$@\""), "sh"}, pkgs...)
	if _, err := r.cmd(ctx, nil, "sh", args...); err != nil {
		if _, uerr := r.cmd(ctx, nil, "sh", "-c", hostpkg.Update); uerr != nil {
			return err
		}
		if _, err := r.cmd(ctx, nil, "sh", args...); err != nil {
			return err
		}
	}
	return nil
}

// installDocker configures dockerd (DockerDaemonConfig), with Kevaso's OCI runtime in front of
// runc when it can be: then env secrets reach containers through it (EnvOutsideEngine), else
// through --env-file as before, and the runtime says why (setEnvPath).
func (r *Runtime) installDocker(ctx context.Context) error {
	cur, _ := r.Host.ReadFile(daemonJSON)
	real, why := r.realDockerRuntime(ctx, cur)
	if real != "" {
		if err := r.registerShim(ctx, real); err != nil {
			real, why = "", "Kevaso's OCI runtime couldn't be set up: "+err.Error()
		}
	}
	if err := ConfigureDocker(ctx, r.Host, func(cur []byte) ([]byte, bool) { return DockerDaemonConfig(cur, real != "") }); err != nil {
		return err
	}
	if real != "" {
		why = r.dockerTakesShim(ctx)
	}
	r.setEnvPath(why == "", why)
	return nil
}

// dockerConfMu is held while one runtime reads, rewrites and applies daemon.json: the container
// runtime and openshell-container install side by side in the same kevasod, and neither may write
// over what the other just wrote (the container runtime's kevaso-oci entry).
var dockerConfMu sync.Mutex

// ConfigureDocker keeps Docker out of the host's firewall, for every runtime that installs or uses
// Docker (docker, openshell-container): want is what daemon.json should be, from what's there
// (DockerDaemonConfig, DockerFirewallConfig). Kevaso owns the host's firewall and networks its
// silos itself (the silo bridge), so Docker mustn't: left alone it sets the FORWARD policy to DROP,
// which no rule of ours can undo, and every silo's forwarded traffic (VMs too) would stop.
// It runs at every kevasod start, so a host left that way is repaired then: dockerd restarts only
// when its configuration changed, never just because the agent did, so silos keep running.
// A start stopped between the write and the restart: the file says what's wanted and dockerd
// still runs the old one. The marker, written first and removed once dockerd restarted, says so.
func ConfigureDocker(ctx context.Context, h hostexec.Runner, want func(cur []byte) ([]byte, bool)) error {
	dockerConfMu.Lock()
	defer dockerConfMu.Unlock()
	run := func(args ...string) error {
		var errb bytes.Buffer
		code, err := h.Run(ctx, hostexec.Cmd{Name: args[0], Args: args[1:], Stdout: io.Discard, Stderr: &errb})
		if err == nil && code != 0 {
			err = fmt.Errorf("exit %d", code)
		}
		if err != nil {
			return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
		}
		return nil
	}
	cur, _ := h.ReadFile(daemonJSON)
	_, pendErr := h.ReadFile(dockerRestartPending)
	next, changed := want(cur)
	if changed || pendErr == nil {
		if changed {
			if err := h.WriteFile(dockerRestartPending, nil, 0o600); err != nil {
				return err
			}
			if err := h.WriteFile(daemonJSON, next, 0o644); err != nil {
				return err
			}
		}
		if err := run("systemctl", "enable", "docker"); err != nil {
			return err
		}
		if err := run("systemctl", "restart", "docker"); err != nil {
			return err
		}
		if err := h.RemoveAll(dockerRestartPending); err != nil {
			return err
		}
	}
	if err := run("systemctl", "enable", "--now", "docker"); err != nil { // running, whatever happened since
		return err
	}
	_ = run("sh", "-c", "iptables -P FORWARD ACCEPT 2>/dev/null; ip link del docker0 2>/dev/null; true")
	return nil
}

// realDockerRuntime is the runtime dockerd runs containers with, which kevaso-oci hands over to:
// runc, found where dockerd finds it. "" and why when it isn't runc (gVisor's runsc, Kata: their
// bundles and processes aren't runc's) or isn't there. Decided here, at install, never guessed
// when a container starts.
func (r *Runtime) realDockerRuntime(ctx context.Context, cur []byte) (string, string) {
	var c struct {
		DefaultRuntime string `json:"default-runtime"`
	}
	_ = json.Unmarshal(cur, &c)
	if c.DefaultRuntime != "" && c.DefaultRuntime != "runc" {
		return "", "Docker's default runtime here is " + c.DefaultRuntime + ", not runc, which Kevaso's OCI runtime hands over to"
	}
	if r.Self == "" || !path.IsAbs(r.Self) {
		return "", "kevasod's own path isn't known"
	}
	out, err := r.cmd(ctx, nil, "sh", "-c", "command -v runc")
	p := strings.TrimSpace(string(out))
	if err != nil || !path.IsAbs(p) {
		return "", "runc isn't on the host's PATH"
	}
	return p, ""
}

// registerShim writes kevaso-oci's configuration (the real runtime) and links it to kevasod.
func (r *Runtime) registerShim(ctx context.Context, real string) error {
	if _, err := r.cmd(ctx, nil, "install", "-d", "-m", "0755", path.Dir(ocienv.ConfigPath), path.Dir(ocienv.ShimPath)); err != nil {
		return err
	}
	b, _ := json.Marshal(ocienv.Config{Runtime: real})
	if err := r.Host.WriteFile(ocienv.ConfigPath, append(b, '\n'), 0o644); err != nil {
		return err
	}
	_, err := r.cmd(ctx, nil, "ln", "-sfn", r.Self, ocienv.ShimPath)
	return err
}

// dockerTakesShim asks the running dockerd whether containers can start through kevaso-oci: it's
// registered, the engine isn't rootless, runc is its default, and its API has annotations (1.43,
// Docker 24), which carry the silo's short id. "" when it can, else why not.
func (r *Runtime) dockerTakesShim(ctx context.Context) string {
	out, err := r.eng(ctx, nil, "info", "--format", "{{.DefaultRuntime}}\n{{json .Runtimes}}\n{{json .SecurityOptions}}")
	if err != nil {
		return "docker info: " + err.Error()
	}
	lines := strings.SplitN(strings.TrimSpace(string(out)), "\n", 3)
	if len(lines) < 3 {
		return "docker info said nothing of its runtimes"
	}
	var rts map[string]any
	var sec []string
	_ = json.Unmarshal([]byte(lines[1]), &rts)
	_ = json.Unmarshal([]byte(lines[2]), &sec)
	switch {
	case slices.ContainsFunc(sec, func(s string) bool { return strings.Contains(s, "name=rootless") }):
		return "Docker runs rootless here"
	case lines[0] != "runc":
		return "Docker's default runtime here is " + lines[0] + ", not runc"
	case rts[ocienv.RuntimeName] == nil:
		return "Docker didn't take Kevaso's OCI runtime (" + ocienv.RuntimeName + " isn't among its runtimes)"
	}
	v, err := r.eng(ctx, nil, "version", "--format", "{{.Server.APIVersion}}")
	if err != nil || !apiAtLeast(strings.TrimSpace(string(v)), 1, 43) {
		return "Docker's API (" + strings.TrimSpace(string(v)) + ") is older than 1.43 (Docker 24): it can't set a container's annotations"
	}
	return ""
}

// apiAtLeast compares a MAJOR.MINOR version.
func apiAtLeast(v string, major, minor int) bool {
	a, b, ok := strings.Cut(v, ".")
	if !ok {
		return false
	}
	ma, err1 := strconv.Atoi(a)
	mi, err2 := strconv.Atoi(b)
	return err1 == nil && err2 == nil && (ma > major || ma == major && mi >= minor)
}
