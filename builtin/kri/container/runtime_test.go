package container

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/builtin/kri/hostexec"
	"kevaso.com/core/sdk/kri"
)

// fake is a host with a container engine that keeps containers in memory.
type fake struct {
	fmu        sync.Mutex // files: Exec looks for its command from another goroutine
	files      map[string][]byte
	modes      map[string]os.FileMode
	cmds       []string
	containers map[string]string // name → status
	images     map[string]bool
	pid        int
	wired      map[int]bool
	execHook   func(context.Context, hostexec.Cmd) (int, error) // docker exec, if set
	pid1       map[string]string                                // image → its inspected entrypoint and command
	digests    map[string]string                                // image → its RepoDigests (JSON)
	onPull     func(engine string, args []string) (int, error)  // a pull, if set (pull_test.go)
	replies    map[string]string                                // command line prefix → its stdout (envshim_test.go)
	v6         map[int][2]string                                // pid → its namespace's IPv6 address and default route (ipv6_test.go)
	volumes    map[string]bool                                  // the engine's volumes
}

func newFake() *fake {
	return &fake{files: map[string][]byte{}, modes: map[string]os.FileMode{}, containers: map[string]string{}, images: map[string]bool{}, pid: 100, wired: map[int]bool{}, pid1: map[string]string{}, digests: map[string]string{}}
}

func (f *fake) Run(ctx context.Context, c hostexec.Cmd) (int, error) {
	f.cmds = append(f.cmds, c.Name+" "+strings.Join(c.Args, " "))
	a := c.Args
	out := func(s string) {
		if c.Stdout != nil {
			_, _ = io.WriteString(c.Stdout, s)
		}
	}
	fail := func(s string) (int, error) {
		if c.Stderr != nil {
			_, _ = io.WriteString(c.Stderr, s)
		}
		return 1, nil
	}
	line := c.Name + " " + strings.Join(a, " ")
	for prefix, reply := range f.replies {
		if strings.HasPrefix(line, prefix) {
			out(reply)
			return 0, nil
		}
	}
	switch {
	case c.Name == "mount" && len(a) > 0 && a[len(a)-1] != "":
		f.fmu.Lock()
		f.files["/proc/self/mounts"] = append(f.files["/proc/self/mounts"], []byte(a[len(a)-2]+" "+a[len(a)-1]+" tmpfs rw 0 0\n")...)
		f.fmu.Unlock()
	case c.Name == "umount":
		f.fmu.Lock()
		var keep []string
		for _, l := range strings.Split(string(f.files["/proc/self/mounts"]), "\n") {
			if l != "" && strings.Fields(l)[1] != a[0] {
				keep = append(keep, l+"\n")
			}
		}
		f.files["/proc/self/mounts"] = []byte(strings.Join(keep, ""))
		f.fmu.Unlock()
	case c.Name == "nsenter" && indexOf(a, "-6") >= 0:
		return f.runIPv6(a, out)
	case c.Name == "nsenter" && strings.Contains(strings.Join(a, " "), "addr show dev eth0"):
		if !f.wired[f.pid] {
			return fail("")
		}
		out("2: eth0 inet 10.64.0.2/24 scope global eth0")
	case c.Name == "nsenter" && strings.Contains(strings.Join(a, " "), "route add default"):
		f.wired[f.pid] = true
	case (c.Name == "docker" || c.Name == "podman") && indexOf(a, "pull") >= 0 && f.onPull != nil:
		code, err := f.onPull(c.Name, a)
		if code == 0 && err == nil {
			f.images[a[len(a)-1]] = true
		} else if c.Stderr != nil {
			_, _ = io.WriteString(c.Stderr, "Error response from daemon: denied: requested access to the resource is denied")
		}
		return code, err
	case c.Name == "docker" || c.Name == "podman":
		switch a[0] {
		case "container":
			if a[1] != "inspect" {
				break
			}
			st, ok := f.containers[a[len(a)-1]]
			if !ok {
				return fail("Error: No such object")
			}
			pid := f.pid // an engine gives a process id only while the container has one
			if st != "running" && st != "paused" && st != "restarting" {
				pid = 0
			}
			out(fmt.Sprintf("%s %d", st, pid))
		case "image":
			if !f.images[a[len(a)-1]] && f.pid1[a[len(a)-1]] == "" {
				return fail("No such image")
			}
			if i := indexOf(a, "--format"); i > 0 && strings.Contains(a[i+1], "RepoDigests") {
				out(f.digests[a[len(a)-1]])
			} else if i > 0 {
				out(f.pid1[a[len(a)-1]])
			}
		case "import":
			if c.Stdin != nil {
				_, _ = io.ReadAll(c.Stdin)
			}
			f.images[a[len(a)-1]] = true
		case "run":
			name := a[indexOf(a, "--name")+1]
			if a[1] == "--rm" {
				return 0, nil
			}
			f.containers[name] = "running"
		case "start":
			f.containers[a[1]] = "running"
		case "stop", "kill":
			f.containers[a[len(a)-1]] = "exited"
		case "rm":
			delete(f.containers, a[len(a)-1])
		case "exec":
			if f.execHook != nil {
				return f.execHook(ctx, c)
			}
			return 5, nil
		case "volume":
			if f.volumes == nil {
				f.volumes = map[string]bool{}
			}
			switch a[1] {
			case "inspect":
				if !f.volumes[a[len(a)-1]] {
					return fail("no such volume")
				}
			case "create":
				f.volumes[a[len(a)-1]] = true
			case "rm":
				if !f.volumes[a[len(a)-1]] {
					return fail("Error: No such volume: " + a[len(a)-1])
				}
				delete(f.volumes, a[len(a)-1])
			case "ls":
				for v := range f.volumes {
					out(v + "\n")
				}
			}
		}
	}
	return 0, nil
}

func indexOf(l []string, v string) int {
	for i, x := range l {
		if x == v {
			return i
		}
	}
	return -1
}

func (f *fake) WriteFile(p string, d []byte, m os.FileMode) error {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	f.files[p] = append([]byte(nil), d...) // a copy, as a real file is
	f.modes[p] = m
	return nil
}
func (f *fake) ReadFile(p string) ([]byte, error) {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	if b, ok := f.files[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}
func (f *fake) RemoveAll(p string) error {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	for k := range f.files {
		if k == p || strings.HasPrefix(k, p+"/") {
			delete(f.files, k)
		}
	}
	return nil
}
func (f *fake) Glob(pattern string) ([]string, error) {
	f.fmu.Lock()
	defer f.fmu.Unlock()
	var out []string
	for k := range f.files {
		if ok, _ := filepath.Match(pattern, k); ok {
			out = append(out, k)
		}
	}
	return out, nil
}

func (f *fake) last(prefix string) string {
	for i := len(f.cmds) - 1; i >= 0; i-- {
		if strings.HasPrefix(f.cmds[i], prefix) {
			return f.cmds[i]
		}
	}
	return ""
}

func runtime(t *testing.T, f *fake) *Runtime {
	self := filepath.Join(t.TempDir(), "kevasod")
	_ = os.WriteFile(self, []byte("binary"), 0o755)
	return &Runtime{Host: f, Engine: "docker", Self: self, CABundle: []byte("CAS")}
}

var silo = kri.ID{Namespace: "shop", Name: "api", UID: "u1"}

func TestLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := runtime(t, f)
	// A VM already holds .2: the container gets .3 (one pool for the bridge).
	f.files[cloudhypervisor.SilosDir+"/abc/silo.json"] = []byte(`{"ip":"10.64.0.2"}`)
	spec := kri.Spec{ID: silo, Image: "ubuntu-24.04", CPUMilli: 2000, Memory: 512 << 20, Volumes: []kri.Volume{{Name: "data", MountPath: "/data", ID: "vol-data"}}}
	if err := r.Create(ctx, spec); err != nil {
		t.Fatal(err)
	}
	s, _ := r.load(silo)
	if s.IP != "10.64.0.3" {
		t.Fatalf("address %s, want 10.64.0.3 (after the VM's)", s.IP)
	}
	n := NamesFor(silo)
	for _, want := range []string{
		"docker pull --quiet docker.io/library/ubuntu:24.04",
		"docker volume create --label kevaso.com/volume=vol-data " + VolumeName("vol-data"),
		"docker import --change ENTRYPOINT [\"/kevaso-pause\"] - localhost/kevaso-pause:",
		"docker run -d --name " + n.Pause + " --hostname api --network none --read-only --cap-drop ALL",
		"ip link add " + n.Veth + " type veth peer name " + n.Peer,
		"nsenter -t 100 -n ip addr add 10.64.0.3/24 dev eth0",
		"nsenter -t 100 -n ip route add default via 10.64.0.1",
		"ip link set " + n.Veth + " master kvbr0 up",
	} {
		found := false
		for _, c := range f.cmds {
			if strings.HasPrefix(c, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %q in:\n%s", want, strings.Join(f.cmds, "\n"))
		}
	}
	if !strings.Contains(string(f.files[n.Dir+"/resolv.conf"]), "nameserver 10.64.0.1\nsearch shop.kevaso kevaso") {
		t.Errorf("resolv.conf %q", f.files[n.Dir+"/resolv.conf"])
	}
	if st, _ := r.Status(ctx, silo); st.State != kri.Created {
		t.Fatalf("after create: %v", st.State)
	}

	// Init containers: the silo's image, its network and volumes, removed after.
	code, err := r.RunInit(ctx, silo, kri.InitStep{Name: "migrate", Shell: "bash", Run: "echo hi > /data/x"}, io.Discard)
	init := f.last("docker run --rm")
	if err != nil || code != 0 || !strings.Contains(init, "--network container:"+n.Pause) || !strings.Contains(init, VolumeName("vol-data")+":/data") ||
		!strings.HasSuffix(init, "--entrypoint bash docker.io/library/ubuntu:24.04 -c echo hi > /data/x") {
		t.Fatalf("init container: %d %v\n%s", code, err, init)
	}

	if err := r.Start(ctx, silo); err != nil {
		t.Fatal(err)
	}
	main := f.last("docker run -d --name " + n.Main)
	for _, want := range []string{"--network container:" + n.Pause, "--security-opt no-new-privileges",
		"--cap-drop MKNOD", "--cap-drop NET_RAW", "--cap-drop SYS_CHROOT", "--tmpfs /run:rw,nosuid,nodev,mode=0755",
		"SSL_CERT_FILE=/etc/ssl/certs/kevaso-ca-bundle.crt", "--cpus 2", "--memory 536870912",
		"-v " + n.Dir + "/resolv.conf:/etc/resolv.conf:ro", "--init docker.io/library/ubuntu:24.04 sleep infinity"} {
		if !strings.Contains(main, want) {
			t.Errorf("main container %q missing %q", main, want)
		}
	}
	if strings.Contains(main, "broker") || strings.Contains(main, r.Self) {
		t.Errorf("something of Kevaso's in a user's container: %s", main)
	}
	if strings.Contains(main, "--hostname") || strings.Contains(main, "--uts") {
		t.Error("--hostname or --uts with a container network: Docker refuses both")
	}
	if st, _ := r.Status(ctx, silo); st.State != kri.Running || st.Address != "10.64.0.3" {
		t.Fatalf("running: %+v", st)
	}
	if code, _ := r.Exec(ctx, silo, kri.ExecRequest{Command: []string{"false"}}); code != 5 || !strings.HasSuffix(f.last("docker exec"), " "+n.Main+" false") {
		t.Fatalf("exec: %d %s", code, f.last("docker exec"))
	}
	// A host reboot: the pause container is gone with its namespace; Start brings both back, rewired.
	_ = r.Stop(ctx, silo)
	f.containers[n.Pause] = "exited"
	f.pid = 200
	if st, _ := r.Status(ctx, silo); st.State != kri.Stopped {
		t.Fatalf("after stop: %v", st.State)
	}
	if err := r.Start(ctx, silo); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.cmds, "\n"), "nsenter -t 200 -n ip addr add 10.64.0.3/24 dev eth0") || f.containers[n.Main] != "running" {
		t.Fatal("not rewired after the pause container restarted")
	}
	if err := r.Delete(ctx, silo); err != nil {
		t.Fatal(err)
	}
	if len(f.containers) != 0 || f.last("ip link del "+n.Veth) == "" {
		t.Fatalf("delete left %v", f.containers)
	}
	if f.last("docker volume rm") != "" || !f.volumes[VolumeName("vol-data")] {
		t.Fatal("delete removed the local Volume's data: it is the Volume's, not the silo's")
	}
	if st, _ := r.Status(ctx, silo); st.State != kri.Absent {
		t.Fatal("state kept")
	}
}

func TestMainCommandAndImages(t *testing.T) {
	if got := MainCommand("ubuntu-24.04", nil); strings.Join(got, " ") != "sleep infinity" {
		t.Errorf("ubuntu default: %v", got)
	}
	if got := MainCommand("shop-api:v12", nil); got != nil {
		t.Errorf("an app image keeps its own command: %v", got)
	}
	if got := MainCommand("ubuntu-24.04", []string{"python3", "-m", "http.server"}); got[0] != "python3" {
		t.Errorf("explicit command: %v", got)
	}
	if ImageRef("ghcr.io/x/y:1") != "ghcr.io/x/y:1" || ImageRef("ubuntu-24.04") != "docker.io/library/ubuntu:24.04" {
		t.Error("image refs")
	}
	if NamesFor(silo).Veth != cloudhypervisor.NamesFor(silo).Tap {
		t.Error("the veth must be named like a VM's tap: the firewall's anti-spoofing rules use it")
	}
}

// Install runs at every kevasod start: dockerd is restarted (which, without live-restore, stops
// every container) only when its configuration changes, not on an agent restart or upgrade. (On
// Linodes, before this, kvoadm upgrade stopped the worker's container silos.)
func TestInstallRestartsDockerOnlyWhenItsConfigChanges(t *testing.T) {
	f := newFake()
	r := runtime(t, f)
	restarts := func() int {
		n := 0
		for _, c := range f.cmds {
			if c == "systemctl restart docker" {
				n++
			}
		}
		return n
	}
	if err := r.Install(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if restarts() != 1 || !strings.Contains(string(f.files["/etc/docker/daemon.json"]), `"live-restore": true`) {
		t.Fatalf("first install: %d restarts, daemon.json %s", restarts(), f.files["/etc/docker/daemon.json"])
	}
	if err := r.Install(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if restarts() != 1 {
		t.Fatalf("a second start restarted dockerd: %v", f.cmds)
	}
	if f.last("systemctl enable --now") != "systemctl enable --now docker" {
		t.Fatal("docker not made sure to run")
	}
	f.files["/etc/docker/daemon.json"] = []byte(`{"iptables": true}`)
	_ = r.Install(context.Background(), nil)
	if restarts() != 2 {
		t.Fatal("a changed daemon.json didn't restart dockerd")
	}
}

// A fence kills: SIGKILL, no grace period (docker stop would wait out its 20s first).
func TestKillHasNoGrace(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := runtime(t, f)
	if err := r.Create(ctx, kri.Spec{ID: silo, Image: "ubuntu-24.04"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Start(ctx, silo); err != nil {
		t.Fatal(err)
	}
	n := NamesFor(silo)
	before := len(f.cmds)
	if err := kri.Kill(ctx, r, silo); err != nil {
		t.Fatal(err)
	}
	if indexOf(f.cmds[before:], "docker kill --signal KILL "+n.Main) < 0 || indexOf(f.cmds[before:], "docker kill --signal KILL "+n.Pause) < 0 {
		t.Fatalf("kill (the main container, then the pause container): %q", f.cmds[before:])
	}
	for _, c := range f.cmds[before:] {
		if strings.HasPrefix(c, "docker stop") {
			t.Fatalf("a graceful stop in a kill: %s", c)
		}
	}
	if st, _ := r.Status(ctx, silo); st.State != kri.Stopped {
		t.Fatalf("after kill: %v", st.State)
	}
	if err := r.Kill(ctx, silo); err != nil { // stopped already: a no-op
		t.Fatal(err)
	}
}

// Container silos get the engine's init as PID 1 (it reaps orphans: under a bare `sleep infinity`
// every daemon restart left a zombie) unless the image's own PID 1 is an init.
func TestNeedsInit(t *testing.T) {
	for _, c := range []struct {
		name              string
		ep, imageCmd, cmd []string
		want              bool
	}{
		{"ubuntu, sleep infinity", nil, []string{"/bin/bash"}, []string{"sleep", "infinity"}, true},
		{"an app's own entrypoint", []string{"/app/server"}, nil, nil, true},
		{"tini entrypoint", []string{"/usr/bin/tini", "--"}, []string{"app"}, nil, false},
		{"dumb-init entrypoint, silo command", []string{"dumb-init"}, nil, []string{"app"}, false},
		{"s6-overlay", []string{"/init"}, nil, nil, false},
		{"systemd image command", nil, []string{"/lib/systemd/systemd"}, nil, false},
		{"the silo's command over the image's init cmd", nil, []string{"/sbin/init"}, []string{"sleep", "infinity"}, true},
		{"nothing known", nil, nil, nil, true},
	} {
		if got := NeedsInit(c.ep, c.imageCmd, c.cmd); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	ctx := context.Background()
	f := newFake()
	f.pid1 = map[string]string{"ghcr.io/x/tini-app:1": "[\"/sbin/tini\",\"--\"]\n[\"app\"]"}
	r := runtime(t, f)
	if err := r.Create(ctx, kri.Spec{ID: silo, Image: "ghcr.io/x/tini-app:1"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Start(ctx, silo); err != nil {
		t.Fatal(err)
	}
	if main := f.last("docker run -d --name " + NamesFor(silo).Main); strings.Contains(main, "--init") {
		t.Fatalf("an image with its own init got another: %s", main)
	}
}
