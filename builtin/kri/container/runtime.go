// Package container is the `docker` and `podman` runtimes (design §6, the container family): each
// silo is a container on the host kernel, persisting through volumes.
//
// Containers sit on the same silo bridge as the VMs, with an address from the same pool, so the host
// firewall, default-deny egress, allowFrom, exposure and the egress gate apply to them unchanged.
// Each silo has a small pause container that holds its network namespace: Kevaso wires a veth from
// the bridge into it (named like a VM's tap, so the anti-spoofing rules hold), and the silo's init
// containers and main container join it. The pause image is built on the host from kevasod itself:
// nothing is pulled for it.
//
// A container reaches its host's local endpoint (ADR 0009) over the bridge like a VM, and gets a
// tmpfs of its own at /run. Its file secrets come from a tmpfs of the host's, mounted read-only,
// and its env secrets are its environment (secrets.go): nothing is written into it. The host's CA
// bundle (the host's CAs and the cluster's internal CA) is mounted in read-only. Nothing else of Kevaso's goes into a user's container
// (design §12: Kevaso's own pieces are built and isolated properly); an ingress controller is a
// vendor's proxy image, driven from outside (design §7.3).
package container

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/builtin/kri/hostexec"
	"kevaso.com/core/builtin/kri/hostusage"
	"kevaso.com/core/sdk/kri"
)

// CABundlePath is the CA bundle in every container silo: the host's CAs, the cluster's internal
// CA and the silo's own intercept CAs (deliver: intercept). SSL_CERT_FILE and its kin point at it.
const CABundlePath = "/etc/ssl/kevaso/ca-bundle.crt"

// Dir is where silos are kept (shared with the VM runtime's address allocation).
const Dir = cloudhypervisor.ContainersDir

// Runtime is one container engine as a KRI runtime.
type Runtime struct {
	Host   hostexec.Runner
	Engine string // docker | podman
	// Self is kevasod's own binary: what the pause image and Kevaso's own images are built from.
	Self string
	// CABundle is the host's trusted CAs plus the cluster's internal CA, mounted into every silo.
	CABundle []byte
	Version  string
	// ExecFind is how long Exec looks for the first process of its command, from the host (default
	// 3s); a command that ends sooner isn't looked for any longer.
	ExecFind time.Duration

	mu     sync.Mutex
	execMu sync.Mutex // one exec at a time is being found (ExecRoot tells them apart by elimination)
	envMu  sync.Mutex
	// How env secrets reach this host's containers, decided by Install (secrets.go, envPath).
	envPlanned, envShim bool
	envWhy              string
	cgroups             hostusage.Dirs // each silo's cgroup, once found (usage.go)
}

type state struct {
	ID kri.ID `json:"id"`
	// Engine is whose silo it is (docker | podman; empty: docker). Both engines' runtimes keep
	// their silos' state in the same Dir, so each one only ever takes its own.
	Engine string `json:"engine,omitempty"`
	IP     string `json:"ip"`
	// IP6 and Gateway6 are its IPv6 address and default route (the IPv6 effort), from the spec's
	// Subnet6 and Gateway6 (cloudhypervisor.SiloNet6) at its last Create; empty: IPv4 only. The
	// worker binds the silo's port to ip6.
	IP6      string `json:"ip6,omitempty"`
	Gateway6 string `json:"gateway6,omitempty"`
	// MAC is its veth peer's, fixed like a VM's (cloudhypervisor.MAC): the bridge binds its port
	// to it (K-002). Empty in a state from before: a random one, as then.
	MAC      string       `json:"mac,omitempty"`
	Image    string       `json:"image"`
	Command  []string     `json:"command,omitempty"`
	Volumes  []kri.Volume `json:"volumes,omitempty"`
	CPUMilli int64        `json:"cpuMilli,omitempty"` // the CPU cap (its limit), thousandths
	Memory   int64        `json:"memory,omitempty"`
	Secrets  *secretState `json:"secrets,omitempty"` // secrets.go
}

// Names are everything a silo owns.
type Names struct {
	Short, Dir, Main, Pause, Init, Veth, Peer string
}

// NamesFor returns a silo's names (its veth is named like a VM's tap).
func NamesFor(id kri.ID) Names {
	n := cloudhypervisor.NamesFor(id)
	return Names{Short: n.Short, Dir: Dir + "/" + n.Short, Main: "kv-" + n.Short, Pause: "kv-" + n.Short + "-pause",
		Init: "kv-" + n.Short + "-init", Veth: n.Tap, Peer: "kvp" + n.Short}
}

// LocalVolumePrefix starts every local Volume's engine volume: kvl-VOLUME.
const LocalVolumePrefix = "kvl-"

// VolumeName is a local Volume's engine volume: named after the Volume, not a silo, so it outlives
// every silo that uses it (kri.LocalVolumes).
func VolumeName(id string) string { return LocalVolumePrefix + id }

// validVolumeID: a Volume's name, as an engine volume's name takes it (lower-case letters, digits, -).
func validVolumeID(id string) bool {
	if id == "" || len(id) > 100 {
		return false
	}
	for _, c := range id {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// ListLocalVolumes implements kri.LocalVolumes: the local Volumes this engine holds.
func (r *Runtime) ListLocalVolumes(ctx context.Context) ([]string, error) {
	out, err := r.eng(ctx, nil, "volume", "ls", "-q")
	if err != nil { // a failed list is never "none held"
		return nil, fmt.Errorf("%s volumes could not be listed: %w", r.engine(), err)
	}
	var ids []string
	for _, f := range strings.Fields(string(out)) {
		if id, ok := strings.CutPrefix(f, LocalVolumePrefix); ok && validVolumeID(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// GrowLocalVolume implements kri.LocalVolumeGrower: an engine volume has no size of its own (the
// size isn't enforced), so there is nothing to grow once it is there.
func (r *Runtime) GrowLocalVolume(ctx context.Context, id string, sizeBytes int64) (int64, error) {
	if !validVolumeID(id) {
		return 0, fmt.Errorf("local volume %q: not a Volume's name", id)
	}
	if _, err := r.eng(ctx, nil, "volume", "inspect", VolumeName(id)); err != nil {
		return 0, fmt.Errorf("local volume %s: %w", id, kri.ErrNotFound)
	}
	return sizeBytes, nil
}

// DeleteLocalVolume implements kri.LocalVolumes: its engine volume goes, unless a silo of this
// engine still has it among its volumes (and the engine refuses one a container still uses).
func (r *Runtime) DeleteLocalVolume(ctx context.Context, id string) error {
	if !validVolumeID(id) {
		return fmt.Errorf("local volume %q: not a Volume's name", id)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if bad := r.Unreadable(ctx); len(bad) > 0 { // a silo it can't read may use it
		return fmt.Errorf("local volume %s: not deleted while a silo's state is unreadable (%s)", id, strings.Join(bad, ", "))
	}
	ids, err := r.List(ctx)
	if err != nil {
		return err
	}
	for _, sid := range ids {
		s, ok := r.load(sid)
		if !ok {
			continue
		}
		for _, v := range s.Volumes {
			if v.HostPath == "" && v.ID == id {
				return fmt.Errorf("local volume %s: silo %s still has it", id, sid)
			}
		}
	}
	if _, err := r.eng(ctx, nil, "volume", "rm", VolumeName(id)); err != nil && !strings.Contains(strings.ToLower(err.Error()), "no such") {
		return err
	}
	return nil
}

// ImageRef is the reference an image pulls: a silo's image is a registry reference, used as it
// is; only Kevaso's built-in OS image (ubuntu-24.04) has a name of its own (design §0.2).
func ImageRef(image string) string { return v1.PullRef(image) }

// MainCommand is the main process: the silo's command, or for the ubuntu-24.04 image (whose own
// command exits at once) one that stays up, so the silo is a machine to exec into.
func MainCommand(image string, command []string) []string {
	if len(command) > 0 {
		return command
	}
	if image == "ubuntu-24.04" || image == "" {
		return []string{"sleep", "infinity"}
	}
	return nil
}

// Inits are the programs that, as a container's PID 1, reap orphaned processes (and forward
// signals): an image whose PID 1 is one of them needs no init of the engine's.
var Inits = map[string]bool{"tini": true, "tini-static": true, "dumb-init": true, "catatonit": true, "docker-init": true,
	"init": true, "systemd": true, "s6-svscan": true, "runit": true}

// NeedsInit reports whether the main container needs the engine's init (`run --init`: tini for
// docker, catatonit for podman) as its PID 1. Without one, nothing reaps the processes orphaned in
// it (every daemon restart left a zombie under `sleep infinity`), and a PID 1 that installs no
// handlers ignores SIGTERM, so every stop waited out its grace period. The image's own PID 1 is
// its entrypoint, else the command (the silo's, else the image's). Unknown (the image can't be
// inspected): an init. Pure.
func NeedsInit(entrypoint, imageCmd, command []string) bool {
	pid1 := entrypoint
	if len(pid1) == 0 {
		pid1 = command
	}
	if len(pid1) == 0 {
		pid1 = imageCmd
	}
	if len(pid1) == 0 {
		return true
	}
	return !Inits[path.Base(pid1[0])]
}

// imagePID1 is the image's entrypoint and command (ok false if it can't be inspected).
func (r *Runtime) imagePID1(ctx context.Context, ref string) (entrypoint, cmd []string, ok bool) {
	out, err := r.eng(ctx, nil, "image", "inspect", "--format", "{{json .Config.Entrypoint}}\n{{json .Config.Cmd}}", ref)
	if err != nil {
		return nil, nil, false
	}
	lines := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &entrypoint) != nil || json.Unmarshal([]byte(lines[1]), &cmd) != nil {
		return nil, nil, false
	}
	return entrypoint, cmd, true
}

func (r *Runtime) engine() string {
	if r.Engine == "" {
		return "docker"
	}
	return r.Engine
}

// Info implements kri.Runtime.
func (r *Runtime) Info() kri.Info {
	shim, _ := r.envShimNow()
	return kri.Info{Name: r.engine(), Version: r.Version, Capabilities: kri.Capabilities{
		Isolation: "container", Network: "netns", UDP: true, InboundServices: true, Persistence: "volume", Exec: true,
		EnvOutsideEngine: shim,
	}}
}

func statePath(id kri.ID) string { return NamesFor(id).Dir + "/state.json" }

func (r *Runtime) load(id kri.ID) (state, bool) {
	s, ok, err := r.loadState(id)
	return s, ok && err == nil
}

// loadState is a silo's state: absent (no file, or another engine's silo), or the error of a file
// that is there but can't be read or parsed (K-094): never "absent" for that, or a fence would
// count a silo whose containers run as gone.
func (r *Runtime) loadState(id kri.ID) (state, bool, error) {
	b, err := r.Host.ReadFile(statePath(id))
	if errors.Is(err, os.ErrNotExist) {
		return state{}, false, nil
	}
	if err != nil {
		return state{}, false, fmt.Errorf("%s: %w", statePath(id), err)
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return state{}, false, fmt.Errorf("%s is unreadable: %w", statePath(id), err)
	}
	if s.ID != id || !r.owns(s) {
		return state{}, false, nil
	}
	return s, true, nil
}

// runs says whether a container in state st (inspect's status) with process id pid may have
// processes. Only a container the engine says has none (not there, created, exited, stopped, dead,
// or podman's configured and initialized) with no process id has gone: every other state
// (running, paused, restarting, podman's stopping, docker's removing, one this runtime doesn't
// know) may still run the silo's code, and the fences take "not running" for stopped.
func runs(st string, pid int) bool {
	switch st {
	case "", "created", "configured", "initialized", "exited", "stopped", "dead":
		return pid != 0
	}
	return true
}

// owns says whether a silo's state is this engine's.
func (r *Runtime) owns(s state) bool {
	e := s.Engine
	if e == "" {
		e = "docker"
	}
	return e == r.engine()
}

func (r *Runtime) save(s state) error {
	s.Engine = r.engine()
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return r.Host.WriteFile(statePath(s.ID), b, 0o600)
}

// eng runs the engine's CLI and returns stdout.
func (r *Runtime) eng(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	return r.cmd(ctx, stdin, r.engine(), args...)
}

func (r *Runtime) cmd(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	var out, errb bytes.Buffer
	code, err := r.Host.Run(ctx, hostexec.Cmd{Name: name, Args: args, Stdin: stdin, Stdout: &out, Stderr: &errb})
	if err == nil && code != 0 {
		err = fmt.Errorf("exit %d", code)
	}
	if err != nil {
		return out.Bytes(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// inspect returns a container's state ("" when it doesn't exist) and its process id.
func (r *Runtime) inspect(ctx context.Context, name string) (string, int, error) {
	out, err := r.eng(ctx, nil, "container", "inspect", "--format", "{{.State.Status}} {{.State.Pid}}", name)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such") {
			return "", 0, nil
		}
		return "", 0, err
	}
	f := strings.Fields(string(out))
	if len(f) < 2 {
		return "", 0, fmt.Errorf("inspect %s: %q", name, out)
	}
	pid, _ := strconv.Atoi(f[1])
	return f[0], pid, nil
}

// ── the pause image and container ────────────────────────────────────────────

// pauseImage builds (once per kevasod build) an image whose only file is kevasod, run as kevaso-pause.
func (r *Runtime) pauseImage(ctx context.Context) (string, error) {
	return r.selfImage(ctx, "kevaso-pause", "kevaso-pause", []string{"/kevaso-pause"})
}

// ref is what the engine runs for an image name: what it pulls. (own: an image built here; none
// is any more, since ingress controllers run their vendors' images, design §7.3.)
func (r *Runtime) ref(_ context.Context, image string) (string, bool, error) {
	ref := ImageRef(image)
	// The reference sits among the engine's options: one that isn't a registry reference (a
	// leading "-", a space) must never get there.
	if _, err := v1.ParseImageRef(ref); err != nil {
		return "", false, err
	}
	return ref, false, nil
}

// selfImage builds (once per kevasod build) an image named name whose only file is kevasod at
// path, with entrypoint.
func (r *Runtime) selfImage(ctx context.Context, name, path string, entrypoint []string) (string, error) {
	bin, err := os.ReadFile(r.Self)
	if err != nil {
		return "", fmt.Errorf("%s image: %w", name, err)
	}
	sum := sha256.Sum256(bin)
	tag := "localhost/" + name + ":" + hex.EncodeToString(sum[:6])
	if _, err := r.eng(ctx, nil, "image", "inspect", tag); err == nil {
		return tag, nil
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if strings.Contains(path, "/") {
		dirs := strings.Split(path, "/")
		for i := 1; i < len(dirs); i++ {
			if err := tw.WriteHeader(&tar.Header{Name: strings.Join(dirs[:i], "/") + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(0, 0)}); err != nil {
				return "", err
			}
		}
	}
	if err := tw.WriteHeader(&tar.Header{Name: path, Mode: 0o755, Size: int64(len(bin)), ModTime: time.Unix(0, 0)}); err != nil {
		return "", err
	}
	if _, err := tw.Write(bin); err != nil {
		return "", err
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	ep, _ := json.Marshal(entrypoint)
	if _, err := r.eng(ctx, &buf, "import", "--change", "ENTRYPOINT "+string(ep), "-", tag); err != nil {
		return "", err
	}
	return tag, nil
}

// ensurePause has the silo's pause container running with its network wired to the bridge.
func (r *Runtime) ensurePause(ctx context.Context, s state) error {
	n := NamesFor(s.ID)
	st, _, err := r.inspect(ctx, n.Pause)
	if err != nil {
		return err
	}
	switch st {
	case "running":
	case "":
		img, err := r.pauseImage(ctx)
		if err != nil {
			return err
		}
		args := []string{"run", "-d", "--name", n.Pause, "--hostname", s.ID.Name, "--network", "none", "--read-only", "--cap-drop", "ALL",
			"--security-opt", "no-new-privileges", "--label", "kevaso.com/uid=" + s.ID.UID}
		args = append(args, containerLogArgs()...)
		args = append(args, img)
		if _, err := r.eng(ctx, nil, args...); err != nil {
			return err
		}
	default:
		if _, err := r.eng(ctx, nil, "start", n.Pause); err != nil {
			return err
		}
	}
	st, pid, err := r.inspect(ctx, n.Pause)
	if err != nil || st != "running" || pid == 0 {
		return fmt.Errorf("pause container %s: %s (pid %d) %v", n.Pause, st, pid, err)
	}
	return r.wire(ctx, s, pid)
}

// wire puts a veth from the bridge into the pause container's network namespace, with the silo's
// address (and its IPv6 address, when it has one: wireIPv6). It's done again whenever
// the namespace is new (a new pause container, a host reboot).
func (r *Runtime) wire(ctx context.Context, s state, pid int) error {
	n := NamesFor(s.ID)
	p := strconv.Itoa(pid)
	if out, err := r.cmd(ctx, nil, "nsenter", "-t", p, "-n", "ip", "-4", "-o", "addr", "show", "dev", "eth0"); err == nil && strings.Contains(string(out), " "+s.IP+"/") {
		return r.wireIPv6(ctx, s, p) // already wired; the host may have had no IPv6 then
	}
	bits := strconv.Itoa(cloudhypervisor.Network.Bits())
	steps := [][]string{
		vethAdd(n, s.MAC),
		{"ip", "link", "set", n.Peer, "netns", p},
		{"nsenter", "-t", p, "-n", "ip", "link", "set", n.Peer, "name", "eth0"},
	}
	if _, on := ipv6Steps(s, p); on {
		steps = append(steps, ipv6Sysctls(p, "eth0")...) // before eth0 is up: no router advertisement is taken
	}
	steps = append(steps, [][]string{
		{"nsenter", "-t", p, "-n", "ip", "addr", "add", s.IP + "/" + bits, "dev", "eth0"},
		{"nsenter", "-t", p, "-n", "ip", "link", "set", "lo", "up"},
		{"nsenter", "-t", p, "-n", "ip", "link", "set", "eth0", "up"},
		{"nsenter", "-t", p, "-n", "ip", "route", "add", "default", "via", cloudhypervisor.Gateway.String()},
		{"ip", "link", "set", n.Veth, "master", cloudhypervisor.Bridge, "up"},
	}...)
	_, _ = r.cmd(ctx, nil, "ip", "link", "del", n.Veth) // an old one, from a namespace that's gone
	for _, st := range steps {
		if _, err := r.cmd(ctx, nil, st[0], st[1:]...); err != nil {
			return err
		}
	}
	return r.wireIPv6(ctx, s, p)
}

// ipv6Sysctls keep IPv6 in the silo's namespace static (the IPv6 effort): no router
// advertisement is accepted and no address made from one, on dev and on any interface made later.
// IPv6 itself is turned on (an engine may turn it off in a namespace it made). Only for a silo with
// an IPv6 address: without one its namespace is left as it was before the IPv6 effort.
func ipv6Sysctls(pid, dev string) [][]string {
	var out [][]string
	for _, c := range []string{"all", "default", dev} {
		for _, kv := range []string{"accept_ra=0", "autoconf=0", "disable_ipv6=0"} {
			out = append(out, []string{"nsenter", "-t", pid, "-n", "sysctl", "-q", "-w", "net.ipv6.conf." + c + "." + kv})
		}
	}
	return out
}

// wireIPv6 gives eth0 the silo's IPv6 address (in its /64, no duplicate address detection: the
// bridge drops its unspecified-source probes anyway) and a default IPv6 route via its gateway, when
// it has them and the namespace doesn't yet. A silo without IPv6: nothing.
func (r *Runtime) wireIPv6(ctx context.Context, s state, p string) error {
	steps, ok := ipv6Steps(s, p)
	if !ok {
		return nil
	}
	if out, err := r.cmd(ctx, nil, "nsenter", "-t", p, "-n", "ip", "-6", "-o", "addr", "show", "dev", "eth0"); err == nil && strings.Contains(string(out), " "+s.IP6+"/64 ") {
		if out, err := r.cmd(ctx, nil, "nsenter", "-t", p, "-n", "ip", "-6", "route", "show", "default"); err == nil && strings.Contains(string(out), "via "+s.Gateway6+" ") {
			return nil // already wired
		}
	}
	for _, st := range steps {
		if _, err := r.cmd(ctx, nil, st[0], st[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// ipv6Steps are the commands that give the namespace of pid p the silo's IPv6 address and route
// (ok false: it has none). Each may run again: the address is replaced, the route too.
func ipv6Steps(s state, p string) ([][]string, bool) {
	ip6, err := netip.ParseAddr(s.IP6)
	gw6, gerr := netip.ParseAddr(s.Gateway6)
	if err != nil || gerr != nil {
		return nil, false
	}
	steps := ipv6Sysctls(p, "eth0")
	steps = append(steps,
		[]string{"nsenter", "-t", p, "-n", "ip", "-6", "addr", "replace", ip6.String() + "/64", "dev", "eth0", "nodad"},
		[]string{"nsenter", "-t", p, "-n", "ip", "-6", "route", "replace", "default", "via", gw6.String(), "dev", "eth0"},
	)
	return steps, true
}

// net6 sets s's IPv6 address and route from spec (cloudhypervisor.SiloNet6); changed says
// whether they differ from what s had.
func net6(s *state, spec kri.Spec) (changed bool) {
	ip6, gw6 := "", ""
	if ip, err := netip.ParseAddr(s.IP); err == nil {
		if a, g, ok := cloudhypervisor.SiloNet6(spec.Subnet6, spec.Gateway6, ip); ok {
			ip6, gw6 = a.String(), g.String()
		}
	}
	changed = s.IP6 != ip6 || s.Gateway6 != gw6
	s.IP6, s.Gateway6 = ip6, gw6
	return changed
}

// ── lifecycle ────────────────────────────────────────────────────────────────

// Create implements kri.Runtime: an address, the image, the volumes, the pause container wired to
// the bridge. The main container comes with Start.
func (r *Runtime) Create(ctx context.Context, spec kri.Spec) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok, lerr := r.loadState(spec.ID)
	if lerr != nil {
		// Never made over (K-105): its containers may run, and its address is in that file.
		return fmt.Errorf("%s: %w: not making it again over it (restore the file, or delete the silo)", spec.ID, lerr)
	}
	if !ok {
		cloudhypervisor.IPMu.Lock()
		used, err := cloudhypervisor.UsedIPs(chHost{r.Host})
		var ip netip.Addr
		if err == nil {
			ip, err = cloudhypervisor.AllocateIP(used)
		}
		if err == nil {
			s = state{ID: spec.ID, IP: ip.String(), MAC: cloudhypervisor.MAC(spec.ID), Image: spec.Image, Command: spec.Command, Volumes: spec.Volumes, CPUMilli: spec.CPUMilli, Memory: spec.Memory}
			net6(&s, spec)
			err = r.save(s)
		}
		cloudhypervisor.IPMu.Unlock()
		if err != nil {
			return err
		}
	} else if net6(&s, spec) { // a silo made before its host had IPv6 (or since without): its namespace follows
		if err := r.save(s); err != nil {
			return err
		}
	}
	n := NamesFor(spec.ID)
	files := map[string][]byte{
		n.Dir + "/resolv.conf":      []byte(fmt.Sprintf("nameserver %s\nsearch %s.kevaso kevaso\n", cloudhypervisor.Gateway, spec.ID.Namespace)),
		n.Dir + "/ca/ca-bundle.crt": r.CABundle, // the silo's intercept CAs join it (SetSecrets)
	}
	for p, b := range files {
		if err := r.Host.WriteFile(p, b, 0o644); err != nil {
			return err
		}
	}
	// The agent pulls first (Pull, with the silo's credential); an image not there yet is pulled
	// anonymously.
	if ref, own, err := r.ref(ctx, s.Image); err != nil {
		return err
	} else if !own {
		if _, ierr := r.eng(ctx, nil, "image", "inspect", ref); ierr != nil {
			if _, err := r.eng(ctx, nil, PullArgs(r.engine(), "", ref)...); err != nil {
				return &kri.PullError{Image: ref, Reason: pullReason(err)}
			}
		}
	}
	for _, v := range s.Volumes {
		if v.HostPath != "" {
			continue // the agent mounted it
		}
		if !validVolumeID(v.ID) {
			return fmt.Errorf("%s: volume %s: no local Volume named for it (%q)", s.ID, v.Name, v.ID)
		}
		name := VolumeName(v.ID)
		if _, err := r.eng(ctx, nil, "volume", "inspect", name); err == nil {
			continue
		}
		if _, err := r.eng(ctx, nil, "volume", "create", "--label", "kevaso.com/volume="+v.ID, name); err != nil {
			return err
		}
	}
	return r.ensurePause(ctx, s)
}

// containerLogArgs caps a container's json-file log and keeps three files. One silo cannot
// fill the host's disk by writing to its own stdout. Docker and podman both take these.
func containerLogArgs() []string {
	return []string{"--log-driver", "json-file", "--log-opt", "max-size=10m", "--log-opt", "max-file=3"}
}

// runArgs are a silo container's settings: the pause container's network, the volumes, a tmpfs at
// /run, the CA bundle, its secrets (read-only folders from the host's tmpfs, an env file), limits,
// no new privileges.
func (r *Runtime) runArgs(s state, name string) ([]string, error) {
	n := NamesFor(s.ID)
	// --pull never: every pull is the agent's (Pull, with the silo's credential), never the
	// engine's own on a run.
	args := []string{"--name", name, "--pull", "never"}
	args = append(args, containerLogArgs()...)
	args = append(args, "--network", "container:"+n.Pause,
		"--security-opt", "no-new-privileges", "--pids-limit", "4096",
		// The silo's root is the host's uid 0. These three are the ones a container does not
		// need to run and that reach the host kernel: devices, raw sockets (ping), a chroot.
		// A user namespace is a later opt-in. Docker and podman both take --cap-drop.
		"--cap-drop", "MKNOD", "--cap-drop", "NET_RAW", "--cap-drop", "SYS_CHROOT",
		"--label", "kevaso.com/namespace="+s.ID.Namespace, "--label", "kevaso.com/name="+s.ID.Name, "--label", "kevaso.com/uid="+s.ID.UID,
		"-v", n.Dir+"/resolv.conf:/etc/resolv.conf:ro",
		"--tmpfs", "/run:rw,nosuid,nodev,mode=0755")
	if r.engine() == "podman" { // docker shares the hostname with the network; podman needs asking
		args = append(args, "--uts", "container:"+n.Pause)
	}
	if len(r.CABundle) > 0 {
		// The folder, not the file: a bundle written again (the silo's intercept CAs rotating) is
		// renamed into it, and a file's own bind mount would keep the old one.
		const ca = CABundlePath
		args = append(args, "-v", n.Dir+"/ca:"+path.Dir(ca)+":ro",
			"-e", "SSL_CERT_FILE="+ca, "-e", "REQUESTS_CA_BUNDLE="+ca, "-e", "CURL_CA_BUNDLE="+ca, "-e", "NODE_EXTRA_CA_CERTS="+ca)
	}
	for _, v := range s.Volumes {
		// -v SRC:DST[:options]: a colon or comma in either could add options or change the source.
		if !v1.CleanMountPath(v.MountPath) || v.HostPath != "" && !v1.CleanMountPath(v.HostPath) {
			return nil, fmt.Errorf("%s: volume %s: mount path %q isn't a clean absolute path", s.ID, v.Name, v.MountPath)
		}
		if v.HostPath != "" {
			args = append(args, "-v", v.HostPath+":"+v.MountPath)
			continue
		}
		if !validVolumeID(v.ID) {
			return nil, fmt.Errorf("%s: volume %s: no local Volume named for it (%q)", s.ID, v.Name, v.ID)
		}
		args = append(args, "-v", VolumeName(v.ID)+":"+v.MountPath)
	}
	sec, err := secretArgs(s)
	if err != nil {
		return nil, err
	}
	args = append(args, sec...)
	if s.CPUMilli > 0 { // its limit: a CFS quota of that many CPUs (docker and podman take 0.5)
		args = append(args, "--cpus", CPUs(s.CPUMilli))
	}
	if s.Memory > 0 { // its limit, and no swap past it (as Kubernetes): docker and podman otherwise let
		// it swap as much again (--memory-swap defaults to twice --memory), and it is never held
		m := strconv.FormatInt(s.Memory, 10)
		args = append(args, "--memory", m, "--memory-swap", m)
	}
	return args, nil
}

// CPUs is thousandths of a CPU as docker's and podman's --cpus takes them: 0.5, 2, 2.25.
func CPUs(milli int64) string {
	return strconv.FormatFloat(float64(milli)/1000, 'f', -1, 64)
}

// Start implements kri.Runtime: the pause container first (rewired after a reboot), then the main
// container, made the first time, and made afresh when its secrets need it (a changed variable, a
// folder it doesn't have mounted: secrets.go).
func (r *Runtime) Start(ctx context.Context, id kri.ID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.load(id)
	if !ok {
		return fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	if err := r.ensurePause(ctx, s); err != nil {
		return err
	}
	n := NamesFor(id)
	st, _, err := r.inspect(ctx, n.Main)
	if err != nil {
		return err
	}
	if st == "running" {
		return nil
	}
	making := st == "" || s.Secrets.remake()
	if err := r.prepareSecrets(ctx, s, making); err != nil {
		return err
	}
	if st != "" && making {
		if _, err := r.eng(ctx, nil, "rm", "-f", n.Main); err != nil {
			return err
		}
		st = ""
	}
	switch st {
	case "running":
		return nil
	case "":
		ref, _, rerr := r.ref(ctx, s.Image)
		if rerr != nil {
			return rerr
		}
		cmd := MainCommand(s.Image, s.Command)
		ra, aerr := r.runArgs(s, n.Main)
		if aerr != nil {
			return aerr
		}
		args := append([]string{"run", "-d"}, ra...)
		if ep, imageCmd, ok := r.imagePID1(ctx, ref); !ok || NeedsInit(ep, imageCmd, cmd) {
			// The engine's init as PID 1: it reaps, and passes SIGTERM on to the main process (which,
			// no longer PID 1, gets the default handlers: `docker stop` stops it at once instead of
			// waiting out the grace). A kill (SIGKILL to the init) takes the whole container.
			args = append(args, "--init")
		}
		args = append(args, ref)
		args = append(args, cmd...)
		_, err = r.eng(ctx, nil, args...)
	default:
		_, err = r.eng(ctx, nil, "start", n.Main)
	}
	if err == nil && s.Secrets != nil {
		s.Secrets.started()
		err = r.save(s)
	}
	return err
}

// RunInit implements kri.InitContainers: one step in a container of its own from the silo's
// image, on its network and volumes, before the main container starts.
func (r *Runtime) RunInit(ctx context.Context, id kri.ID, step kri.InitStep, out io.Writer) (int, error) {
	s, ok := r.load(id)
	if !ok {
		return -1, fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	if err := r.ensurePause(ctx, s); err != nil {
		return -1, err
	}
	if err := r.prepareSecrets(ctx, s, true); err != nil {
		return -1, err
	}
	n := NamesFor(id)
	_, _ = r.eng(ctx, nil, "rm", "-f", n.Init) // a leftover from an interrupted run
	shell := step.Shell
	if shell == "" {
		shell = "sh"
	}
	ref, _, err := r.ref(ctx, s.Image)
	if err != nil {
		return -1, err
	}
	ra, err := r.runArgs(s, n.Init)
	if err != nil {
		return -1, err
	}
	args := append([]string{"run", "--rm"}, ra...)
	args = append(args, "--entrypoint", shell, ref, "-c", step.Run)
	code, err := r.Host.Run(ctx, hostexec.Cmd{Name: r.engine(), Args: args, Stdout: out, Stderr: out})
	if ctx.Err() != nil {
		// Its caller went away (the start ended: placed elsewhere, the fence, kevasod stopping).
		// The engine's CLI is gone, not the container: it would run on, unseen (K-088).
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if _, rerr := r.eng(rctx, nil, "rm", "-f", n.Init); rerr != nil && !noSuch(rerr) {
			return -1, fmt.Errorf("%w; removing its init container %s: %v", ctx.Err(), n.Init, rerr)
		}
		return -1, ctx.Err()
	}
	return code, err
}

// InitRunning reports whether one of the silo's init steps runs now (its init container).
func (r *Runtime) InitRunning(ctx context.Context, id kri.ID) (bool, error) {
	st, pid, err := r.inspect(ctx, NamesFor(id).Init)
	return runs(st, pid), err
}

func noSuch(err error) bool { return strings.Contains(strings.ToLower(err.Error()), "no such") }

// end ends the silo's containers that run, init container first, then its main container, then
// its pause container (stop: each with a grace period; kill: SIGKILL), and confirms none still
// runs. They are found by name, so a silo whose state file is lost or unreadable is ended too.
// found says whether any of them exists.
func (r *Runtime) end(ctx context.Context, id kri.ID, kill bool) (found bool, err error) {
	n := NamesFor(id)
	names := []string{n.Init, n.Main, n.Pause}
	for _, c := range names {
		st, pid, err := r.inspect(ctx, c)
		if err != nil {
			return found, err
		}
		if st == "" && pid == 0 {
			continue
		}
		found = true
		if !runs(st, pid) {
			continue
		}
		args := []string{"stop", "-t", "20", c}
		if kill {
			args = []string{"kill", "--signal", "KILL", c}
		}
		if _, err := r.eng(ctx, nil, args...); err != nil && !strings.Contains(err.Error(), "is not running") && !noSuch(err) {
			return found, err // (not running, gone: ended meanwhile)
		}
	}
	for _, c := range names {
		if st, pid, err := r.inspect(ctx, c); err != nil {
			return found, err
		} else if runs(st, pid) {
			return found, fmt.Errorf("%s: container %s still runs (%s, pid %d)", id, c, st, pid)
		}
	}
	return found, nil
}

// wipeLost takes every secret value of a silo whose state can't be read off the host: all its
// files and its env file.
func (r *Runtime) wipeLost(id kri.ID) error {
	_, files, envFile := SecretsPaths(id)
	if err := r.Host.RemoveAll(files); err != nil {
		return err
	}
	return r.Host.RemoveAll(envFile)
}

// Stop implements kri.Runtime: everything of the silo that can run code stops (K-088): an init
// step's container, the main container, with every command exec'd in it (processes of its PID
// namespace, which end with its PID 1), and the pause container. The address stays in its state,
// and Start brings the pause container and its network back. The silo's secrets leave the host's
// tmpfs once it's stopped.
func (r *Runtime) Stop(ctx context.Context, id kri.ID) error {
	return r.stop(ctx, id, false)
}

// Kill implements kri.Killer: Stop with SIGKILL, no grace period, for fencing. Found by name, a
// silo whose state is unreadable is killed too (K-094).
func (r *Runtime) Kill(ctx context.Context, id kri.ID) error {
	return r.stop(ctx, id, true)
}

func (r *Runtime) stop(ctx context.Context, id kri.ID, kill bool) error {
	s, ok, lerr := r.loadState(id)
	found, err := r.end(ctx, id, kill)
	if err != nil {
		return err
	}
	switch {
	case lerr != nil:
		if err := r.wipeLost(id); err != nil {
			return err
		}
		return nil // nothing of it runs: what a stop is for; Status says its state is unreadable
	case !ok && !found:
		return fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	case !ok:
		return nil
	}
	return r.wipeSecrets(s)
}

// Reset implements kri.Resetter: the containers go, the volumes, address and pause container
// stay, and the silo is Created again from spec's image (the main container comes with Start).
func (r *Runtime) Reset(ctx context.Context, spec kri.Spec) error {
	return r.ResetGated(ctx, spec, nil)
}

// ResetGated is Reset that asks gate (if set) right before the containers (their writable layers)
// are removed. An error from gate ends the reset with nothing removed, and is returned as is.
func (r *Runtime) ResetGated(ctx context.Context, spec kri.Spec, gate func(context.Context) error) error {
	r.mu.Lock()
	s, ok := r.load(spec.ID)
	if !ok {
		r.mu.Unlock()
		return fmt.Errorf("%s: %w", spec.ID, kri.ErrNotFound)
	}
	if gate != nil {
		if err := gate(ctx); err != nil {
			r.mu.Unlock()
			return err
		}
	}
	n := NamesFor(spec.ID)
	for _, c := range []string{n.Main, n.Init} {
		if _, err := r.eng(ctx, nil, "rm", "-f", c); err != nil && !strings.Contains(strings.ToLower(err.Error()), "no such") {
			r.mu.Unlock()
			return err
		}
	}
	s.Image, s.Command, s.Volumes, s.CPUMilli, s.Memory = spec.Image, spec.Command, spec.Volumes, spec.CPUMilli, spec.Memory
	if s.Secrets != nil { // no main container any more: the next one gets the secrets as they are
		s.Secrets.MainDirs, s.Secrets.MainEnv, s.Secrets.MainVia = nil, nil, ""
	}
	err := r.save(s)
	r.mu.Unlock()
	if err != nil {
		return err
	}
	return r.Create(ctx, spec) // pulls the new image, makes any new volume; the state is kept
}

// Delete implements kri.Runtime: the containers (their writable layers: a silo's own files are
// never kept), veth and state. Its local Volumes' engine volumes are the Volumes', not the
// silo's: they stay (kri.LocalVolumes).
func (r *Runtime) Delete(ctx context.Context, id kri.ID) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.load(id)
	if !ok {
		return nil
	}
	n := NamesFor(id)
	for _, c := range []string{n.Main, n.Init, n.Pause} {
		if _, err := r.eng(ctx, nil, "rm", "-f", c); err != nil && !strings.Contains(strings.ToLower(err.Error()), "no such") {
			return err
		}
	}
	_, _ = r.cmd(ctx, nil, "ip", "link", "del", n.Veth)
	if err := r.unmountSecrets(ctx, id); err != nil {
		return err
	}
	return r.Host.RemoveAll(n.Dir)
}

// Status implements kri.Runtime: Running while anything of the silo that can run code runs, its
// main container or an init step's container (K-088: the fences ask Status whether a silo still
// runs). A silo whose state file is unreadable is never Absent (K-094): Running if a container of
// it runs, else Failed, saying why.
func (r *Runtime) Status(ctx context.Context, id kri.ID) (kri.Status, error) {
	n := NamesFor(id)
	s, ok, lerr := r.loadState(id)
	if lerr != nil {
		for _, c := range []string{n.Init, n.Main} {
			if st, pid, err := r.inspect(ctx, c); err != nil {
				return kri.Status{}, err
			} else if runs(st, pid) {
				return kri.Status{State: kri.Running, Message: "container " + c + " runs; " + lerr.Error()}, nil
			}
		}
		return kri.Status{State: kri.Failed, Message: lerr.Error() + ": nothing of it runs; delete the silo, or restore the file, to go on"}, nil
	}
	if !ok {
		return kri.Status{State: kri.Absent}, nil
	}
	st, pid, err := r.inspect(ctx, n.Main)
	if err != nil {
		return kri.Status{}, err
	}
	if runs(st, pid) {
		if st != "running" {
			return kri.Status{State: kri.Running, Address: s.IP, Message: "its main container is " + st + " and may still run"}, nil
		}
		if ps, _, _ := r.inspect(ctx, n.Pause); ps != "running" {
			// Its code runs, with its network gone: still Running (never Stopped while code of
			// it runs). A stop and start wires it again.
			return kri.Status{State: kri.Running, Address: s.IP, Message: "its pause container " + n.Pause + " doesn't run: its network is gone"}, nil
		}
		return kri.Status{State: kri.Running, Address: s.IP, Address6: s.IP6}, nil
	}
	if is, ipid, err := r.inspect(ctx, n.Init); err != nil {
		return kri.Status{}, err
	} else if runs(is, ipid) {
		return kri.Status{State: kri.Running, Address: s.IP, Message: "an init step runs (" + n.Init + ")"}, nil
	}
	switch st {
	case "":
		return kri.Status{State: kri.Created}, nil
	case "dead":
		return kri.Status{State: kri.Failed, Message: "the container is dead"}, nil
	}
	return kri.Status{State: kri.Stopped}, nil // created, exited, stopped
}

// List implements kri.Runtime.
func (r *Runtime) List(context.Context) ([]kri.ID, error) {
	paths, _ := r.Host.Glob(Dir + "/*/state.json")
	var ids []kri.ID
	for _, p := range paths {
		b, err := r.Host.ReadFile(p)
		if err != nil {
			continue
		}
		var s state
		if json.Unmarshal(b, &s) == nil && r.owns(s) {
			ids = append(ids, s.ID)
		}
	}
	return ids, nil
}

// Unreadable names the state files List skips because they can't be read or parsed (K-105): the
// silo behind one may still run (Status, Kill and Stop find it by its name), so the agent lists
// them on the Host. Which engine's such a file is can't be told: every engine's runtime names it.
func (r *Runtime) Unreadable(context.Context) []string {
	paths, _ := r.Host.Glob(Dir + "/*/state.json")
	var out []string
	for _, p := range paths {
		b, err := r.Host.ReadFile(p)
		var s state
		if err == nil {
			err = json.Unmarshal(b, &s)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			out = append(out, p)
		}
	}
	return out
}

// Exec implements kri.Runtime: `docker exec -i`, stdin, stdout, stderr and the exit code passed
// through; with a terminal, `docker exec -it` on a pseudo-terminal of the agent's own, which the
// engine's CLI resizes in the container. Killing the CLI doesn't stop the command in the container,
// so when ctx is cancelled the host sweeps it (hostexec.Sweep): the command's session, which the
// engine's runc or crun made it the leader of, found from the host as it starts, plus anything
// still carrying the marker in its environment. A command that clears its environment at once
// (env -i) is still found by its session.
func (r *Runtime) Exec(ctx context.Context, id kri.ID, req kri.ExecRequest) (int, error) {
	if _, ok := r.load(id); !ok {
		return -1, fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	st, initPID, err := r.inspect(ctx, NamesFor(id).Main)
	if err != nil || st != "running" {
		return -1, fmt.Errorf("%s is not running (%s) %v", id, st, err)
	}
	marker := hostexec.NewMarker()
	args := []string{"exec"}
	switch {
	case req.TTY != nil:
		args = append(args, "-i", "-t", "-e", "TERM=xterm-256color")
	case req.Stdin != nil:
		args = append(args, "-i")
	}
	args = append(args, "-e", kri.ExecMarkerEnv+"="+marker)
	args = append(append(args, NamesFor(id).Main), req.Command...)
	// Its first process, found while it starts: the session leader that wasn't there before.
	r.execMu.Lock()
	before := hostexec.SessionLeaders(r.Host, initPID)
	done := make(chan struct{})
	found := make(chan int, 1)
	go func() {
		defer r.execMu.Unlock()
		find := r.ExecFind
		if find <= 0 {
			find = 3 * time.Second
		}
		deadline := time.After(find)
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			if root := hostexec.ExecRoot(r.Host, initPID, before, marker); root > 0 {
				found <- root
				return
			}
			select {
			case <-done: // a last look: it may have started since
				found <- hostexec.ExecRoot(r.Host, initPID, before, marker)
				return
			case <-deadline:
				found <- 0
				return
			case <-tick.C:
			}
		}
	}()
	code, err := r.Host.Run(ctx, hostexec.Cmd{Name: r.engine(), Args: args, Stdin: req.Stdin, Stdout: orDiscard(req.Stdout), Stderr: orDiscard(req.Stderr), TTY: req.TTY})
	close(done)
	root := <-found
	if ctx.Err() != nil {
		kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		var roots []int
		if root > 0 {
			roots = []int{root}
		}
		hostexec.Sweep(kctx, r.Host, marker, roots)
		return -1, ctx.Err()
	}
	return code, err
}

func orDiscard(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}

// chHost adapts the runner to the VM runtime's host interface (for the shared address pool).
type chHost struct{ h hostexec.Runner }

func (c chHost) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	var out bytes.Buffer
	code, err := c.h.Run(ctx, hostexec.Cmd{Name: name, Args: args, Stdout: &out, Stderr: &out})
	if err == nil && code != 0 {
		err = fmt.Errorf("exit %d", code)
	}
	return out.Bytes(), err
}
func (c chHost) WriteFile(p string, d []byte, m os.FileMode) error { return c.h.WriteFile(p, d, m) }
func (c chHost) ReadFile(p string) ([]byte, error)                 { return c.h.ReadFile(p) }
func (c chHost) RemoveAll(p string) error                          { return c.h.RemoveAll(p) }
func (c chHost) Glob(p string) ([]string, error)                   { return c.h.Glob(p) }

var (
	_ kri.Runtime           = (*Runtime)(nil)
	_ kri.InitContainers    = (*Runtime)(nil)
	_ kri.HostSecrets       = (*Runtime)(nil)
	_ kri.EnvPath           = (*Runtime)(nil)
	_ kri.LocalVolumes      = (*Runtime)(nil)
	_ kri.LocalVolumeGrower = (*Runtime)(nil)
)

// vethAdd makes the silo's veth pair; its peer (the container's eth0) gets the silo's fixed MAC.
func vethAdd(n Names, mac string) []string {
	cmd := []string{"ip", "link", "add", n.Veth, "type", "veth", "peer", "name", n.Peer}
	if mac != "" {
		cmd = append(cmd, "address", mac)
	}
	return cmd
}

// VolumesOf is what the silo's containers were made with (its volumes), and whether its state
// could be read: a volume dropped from its spec stays in use until its main container is made
// again (a reset), since a container's mounts can't change.
func (r *Runtime) VolumesOf(id kri.ID) ([]kri.Volume, bool) {
	s, ok, err := r.loadState(id)
	return s.Volumes, ok && err == nil
}
