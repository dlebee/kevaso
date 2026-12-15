package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

var bin = []byte("#!/bin/sh\necho side\n")

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func juicefs() *v1.Provider {
	p := &v1.Provider{Spec: v1.ProviderSpec{Version: "1.3.0", Drivers: []string{"ksi"},
		Config:    map[string]string{"cacheDir": "/var/cache/kevaso-provider-juicefs"},
		SecretRef: &v1.ClassSecretRef{Name: "juicefs-provider"},
		NodeSide: &v1.ProviderSide{Runtime: v1.RuntimeProcess,
			Needs:   v1.ProviderNeeds{Root: true, Capabilities: []string{"CAP_SYS_ADMIN"}, Devices: []string{"/dev/fuse"}, HostMounts: true},
			Sources: []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "http://src/node", SHA256: sum(bin)}}},
		ControllerSide: &v1.ProviderSide{Runtime: v1.RuntimeProcess,
			Sources: []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "http://src/controller", SHA256: sum(bin)}}},
	}}
	p.Kind, p.Name = "Provider", "juicefs"
	return p
}

func TestUnitDefaultsAreHardened(t *testing.T) {
	p := juicefs()
	u, err := Unit(p, v1.SideController, "/opt/kevaso/providers/juicefs/controller-abc", []string{"token", "access-key"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ExecStart=/opt/kevaso/providers/juicefs/controller-abc controller --socket /run/kevaso-providers/juicefs/controller.sock --config %d/config\n",
		"DynamicUser=yes", "RuntimeDirectory=kevaso-providers/juicefs\n", "RuntimeDirectoryPreserve=yes",
		"LoadCredential=config:/etc/kevaso/providers/juicefs/config.json\n",
		"LoadCredential=access-key:/etc/kevaso/providers/juicefs/secret/access-key\nLoadCredential=token:/etc/kevaso/providers/juicefs/secret/token\n",
		"CapabilityBoundingSet=\n", "AmbientCapabilities=\n", "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateDevices=yes",
		"SystemCallFilter=~@privileged", "UMask=0077",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", want, u)
		}
	}
	if _, err := Unit(p, v1.SideNode, "/b", []string{"token"}); err == nil {
		t.Error("a node side given the Provider's secret")
	}
	if _, err := Unit(p, v1.SideController, "/b", []string{"config"}); err == nil {
		t.Error("a secret key named config")
	}
}

// What a JuiceFS node side asks for (root, /dev/fuse, the host's mount namespace) is exactly what
// its unit grants, and nothing that would put its mounts in a namespace of its own.
func TestUnitGrantsWhatTheProviderAsks(t *testing.T) {
	u, err := Unit(juicefs(), v1.SideNode, "/b", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CapabilityBoundingSet=CAP_SYS_ADMIN\n", "AmbientCapabilities=\n", "DevicePolicy=closed\n",
		"DeviceAllow=/dev/fuse rw\n", "SystemCallFilter=@system-service @mount\n", "KillMode=process\n", "UMask=0022\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", want, u)
		}
	}
	for _, not := range []string{"DynamicUser", "ProtectSystem", "PrivateTmp", "LoadCredential=token"} {
		if strings.Contains(u, not) {
			t.Errorf("unit has %q:\n%s", not, u)
		}
	}
	p := juicefs()
	p.Spec.NodeSide.Needs.Root = false
	if _, err := Unit(p, v1.SideNode, "/b", nil); err == nil || !strings.Contains(err.Error(), "hostMounts needs root") {
		t.Errorf("hostMounts without root: %v", err)
	}
	p = juicefs()
	p.Spec.ControllerSide.Needs.WritePaths = []string{"/var/lib/kevaso"}
	if _, err := Unit(p, v1.SideController, "/b", nil); err == nil || !strings.Contains(err.Error(), "only its own folders") {
		t.Errorf("Kevaso's own folder: %v", err)
	}
}

// fakeHost records systemctl and serves sources.
type fakeHost struct {
	mu      sync.Mutex
	calls   []string
	sources map[string][]byte
}

func (f *fakeHost) systemctl(_ context.Context, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	return nil
}

func (f *fakeHost) fetch(_ context.Context, url string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(string(f.sources[url]))), nil
}

func (f *fakeHost) log() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, "\n")
}

func worker(name string) *v1.Host {
	h := &v1.Host{}
	h.Kind, h.Name = "Host", name
	h.Spec.Components.Worker = &v1.WorkerSpec{}
	h.Status.Conditions = []meta.Condition{{Type: "Ready", Status: meta.ConditionTrue}}
	return h
}

// cache is a fixed Cache.
type cache struct{ objs []meta.Object }

func (c *cache) List() []meta.Object           { return c.objs }
func (c *cache) AddHandler(func(informer.Key)) {}
func (c *cache) Synced() bool                  { return true }

func supervisor(t *testing.T, host string, p *v1.Provider, hosts ...*v1.Host) (*Supervisor, *fakeHost, *cache) {
	t.Helper()
	fh := &fakeHost{sources: map[string][]byte{"http://src/node": bin, "http://src/controller": bin}}
	provs := &cache{}
	if p != nil {
		provs.objs = []meta.Object{p}
	}
	hs := &cache{}
	for _, h := range hosts {
		hs.objs = append(hs.objs, h)
	}
	s := &Supervisor{Host: host, Worker: true, Providers: provs, Hosts: hs, Root: t.TempDir(), OS: "linux", Arch: "amd64",
		Systemctl: fh.systemctl, Fetch: fh.fetch,
		Secret: func(context.Context, string) (map[string][]byte, error) {
			return map[string][]byte{"token": []byte("t0k")}, nil
		}}
	return s, fh, provs
}

// A worker runs the node side, and the controller side when it is the first picked; the binary is
// kept by its sha256, the config and the secret are root's, and a rotated secret restarts the side.
func TestReconcileRunsTheSidesThisHostIsPickedFor(t *testing.T) {
	p := juicefs()
	s, fh, _ := supervisor(t, "w1", p, worker("w1"), worker("w2"))
	for _, side := range []string{v1.SideNode, v1.SideController} {
		if st := s.ensure(context.Background(), p, side); st.Status.State != v1.HostDaemonStarting {
			t.Fatalf("%s: %+v", side, st)
		}
	}
	s.Reconcile(context.Background())
	for _, u := range []string{UnitName("juicefs", "node"), UnitName("juicefs", "controller")} {
		b, err := os.ReadFile(s.path(filepath.Join(UnitDir, u)))
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		if !strings.Contains(string(b), "# kevaso-provider-state ") {
			t.Errorf("%s has no state line", u)
		}
		if !strings.Contains(fh.log(), "restart "+u) {
			t.Errorf("%s not started:\n%s", u, fh.log())
		}
	}
	if b, err := os.ReadFile(s.path(Binary("juicefs", "node", sum(bin)))); err != nil || string(b) != string(bin) {
		t.Fatalf("binary: %v", err)
	}
	if fi, err := os.Stat(s.path(filepath.Join(SecretDir("juicefs"), "token"))); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("secret file: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(s.path(ConfigFile("juicefs"))); !strings.Contains(string(b), "cacheDir") {
		t.Fatalf("config: %s", b)
	}

	// Nothing changed: nothing restarts.
	n := strings.Count(fh.log(), "restart")
	s.Reconcile(context.Background())
	if strings.Count(fh.log(), "restart") != n {
		t.Fatalf("restarted with nothing changed:\n%s", fh.log())
	}
	// The secret rotates: the controller side restarts, the node side doesn't.
	s.Secret = func(context.Context, string) (map[string][]byte, error) {
		return map[string][]byte{"token": []byte("new")}, nil
	}
	s.Reconcile(context.Background())
	if strings.Count(fh.log(), "restart "+UnitName("juicefs", "controller")) != 2 || strings.Count(fh.log(), "restart "+UnitName("juicefs", "node")) != 1 {
		t.Fatalf("after a rotation:\n%s", fh.log())
	}

	// w2 isn't picked for the controller side (copies 1): only the node side.
	s2, _, _ := supervisor(t, "w2", juicefs(), worker("w1"), worker("w2"))
	s2.Reconcile(context.Background())
	if _, err := os.Stat(s2.path(filepath.Join(UnitDir, UnitName("juicefs", "controller")))); err == nil {
		t.Fatal("w2 runs the controller side too")
	}
	if _, err := os.Stat(s2.path(filepath.Join(SecretDir("juicefs"), "token"))); err == nil {
		t.Fatal("w2 has the secret, which only the controller side gets")
	}
}

// A source whose sha256 isn't the Provider's is refused, saying so, and nothing is installed.
func TestABinaryWithAnotherSHA256IsRefused(t *testing.T) {
	p := juicefs()
	p.Spec.ControllerSide = nil
	s, fh, _ := supervisor(t, "w1", p, worker("w1"))
	fh.sources["http://src/node"] = []byte("something else")
	st := s.ensure(context.Background(), p, v1.SideNode)
	if st.Status.State != v1.HostDaemonRefused || !strings.Contains(st.Status.Message, "but the Provider says "+sum(bin)) {
		t.Fatalf("status %+v", st)
	}
	if _, err := os.Stat(s.path(Binary("juicefs", "node", sum(bin)))); err == nil {
		t.Fatal("the wrong binary was kept")
	}
	if strings.Contains(fh.log(), "restart") {
		t.Fatalf("started anyway:\n%s", fh.log())
	}
	p.Spec.NodeSide.Sources[0].OS = "darwin"
	if st := s.ensure(context.Background(), p, v1.SideNode); st.Status.State != v1.HostDaemonRefused || !strings.Contains(st.Status.Message, "no node side for linux/amd64") {
		t.Fatalf("no source for this host: %+v", st)
	}
}

// A Provider that goes takes its units and files with it.
func TestAProviderGoneIsRemoved(t *testing.T) {
	p := juicefs()
	s, fh, provs := supervisor(t, "w1", p, worker("w1"))
	s.Reconcile(context.Background())
	provs.objs = nil
	s.Reconcile(context.Background())
	for _, u := range []string{UnitName("juicefs", "node"), UnitName("juicefs", "controller")} {
		if !strings.Contains(fh.log(), "disable --now "+u) {
			t.Errorf("%s not stopped:\n%s", u, fh.log())
		}
		if _, err := os.Stat(s.path(filepath.Join(UnitDir, u))); err == nil {
			t.Errorf("%s left", u)
		}
	}
	for _, d := range []string{filepath.Join(EtcDir, "juicefs"), filepath.Join(BinDir, "juicefs")} {
		if _, err := os.Stat(s.path(d)); err == nil {
			t.Errorf("%s left", d)
		}
	}
}

func TestControllerHostsArePickedTheSameEverywhere(t *testing.T) {
	p := juicefs()
	p.Spec.ControllerSide.Placement = &v1.ProviderPlacement{Copies: 2}
	notReady := worker("w0")
	notReady.Status.Conditions = nil
	sys := &v1.Host{}
	sys.Name = "a-sys"
	got := ControllerHosts(p, []*v1.Host{worker("w3"), notReady, worker("w1"), sys, worker("w2")})
	if strings.Join(got, ",") != "w1,w2" {
		t.Fatalf("picked %v", got)
	}
	p.Spec.ControllerSide.Placement.On = v1.PlacementSystemNodes
	if got := ControllerHosts(p, []*v1.Host{worker("w1")}); len(got) != 0 {
		t.Fatalf("systemNodes placement picked workers %v", got)
	}
}

// A host that said its OS and CPU and that the Provider has no controller binary for (a Mac, for a
// Linux-only provider) is never picked: the side would be refused there and held. A host that
// hasn't said yet still is.
func TestControllerHostsSkipHostsWithNoBinary(t *testing.T) {
	p := juicefs()
	p.Spec.ControllerSide.Sources = []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "http://x/c", SHA256: "aa"}}
	mac := worker("mac1")
	mac.Status.OS, mac.Status.Arch = "darwin", "arm64"
	arm := worker("arm1")
	arm.Status.OS, arm.Status.Arch = "linux", "arm64"
	w1 := worker("w1")
	w1.Status.OS, w1.Status.Arch = "linux", "amd64"
	if got := ControllerHosts(p, []*v1.Host{mac, arm, w1}); strings.Join(got, ",") != "w1" {
		t.Fatalf("picked %v, want w1", got)
	}
	if got := ControllerHosts(p, []*v1.Host{mac, worker("old")}); strings.Join(got, ",") != "old" {
		t.Fatalf("picked %v, want old (no OS said yet)", got)
	}
	if got := ControllerHosts(p, []*v1.Host{mac}); len(got) != 0 {
		t.Fatalf("picked %v on a host with no binary", got)
	}
}

// A host's HostDaemon status read back from the API (empty drivers, a time decoded again) is the
// same as the one it works out: it must not write it again, or every watcher would look again.
func TestTheSameStatusIsNotWrittenAgain(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	again := now.Add(0)
	a := v1.HostDaemonStatus{State: v1.HostDaemonRunning, Drivers: map[string]string{}, LastStart: &now}
	b := v1.HostDaemonStatus{State: v1.HostDaemonRunning, LastStart: &again}
	if !SameStatus(a, b) {
		t.Fatal("the same status read back is a change")
	}
	b.Reason = "NotRegistered"
	if SameStatus(a, b) {
		t.Fatal("a new reason is no change")
	}
}

// Another runtime than process is refused on this kevasod, saying so in the HostDaemon.
func TestAnotherRuntimeIsRefused(t *testing.T) {
	p := juicefs()
	p.Spec.NodeSide.Runtime = v1.RuntimeOpenShell
	s, fh, _ := supervisor(t, "w1", p, worker("w1"))
	hd := s.ensure(context.Background(), p, v1.SideNode)
	if hd.Status.State != v1.HostDaemonRefused || hd.Status.Reason != "Runtime" || hd.Spec.Runtime != v1.RuntimeOpenShell ||
		!strings.Contains(hd.Status.Message, "unix socket") || !strings.Contains(hd.Status.Message, "/dev/fuse") {
		t.Fatalf("%+v", hd)
	}
	if strings.Contains(fh.log(), "restart") {
		t.Fatalf("started anyway:\n%s", fh.log())
	}
}
