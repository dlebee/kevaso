package agent_test

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/hostexec"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// hungMounts is a host whose node-side mounts hang while hung is set (a JuiceFS mount whose
// database is down): anything that looks at a mounted folder (mountpoint's stat) waits; the mount
// table answers.
type hungMounts struct {
	share  *drivertest.Fake
	handle *string
	mu     *sync.Mutex
	hung   *bool
}

func (h hungMounts) isHung() bool { h.mu.Lock(); defer h.mu.Unlock(); return *h.hung }

func (h hungMounts) Run(ctx context.Context, c hostexec.Cmd) (int, error) {
	if c.Name == "mountpoint" {
		for h.isHung() && ctx.Err() == nil {
			time.Sleep(10 * time.Millisecond)
		}
		return 0, ctx.Err()
	}
	return 0, nil
}
func (h hungMounts) ReadFile(p string) ([]byte, error) {
	if p != "/proc/self/mountinfo" {
		return nil, os.ErrNotExist
	}
	var b strings.Builder
	for i, m := range h.share.MountsOf(*h.handle) {
		if at, ok := strings.CutPrefix(m, "hv1:"); ok {
			b.WriteString(strings.Join([]string{"9" + string(rune('0'+i)), "22", "0:52", "/", at, "rw", "-", "fuse.juicefs", "JuiceFS:kevaso", "rw"}, " ") + "\n")
		}
	}
	return []byte(b.String()), nil
}
func (hungMounts) WriteFile(string, []byte, os.FileMode) error { return nil }
func (hungMounts) RemoveAll(string) error                      { return nil }
func (hungMounts) Glob(string) ([]string, error)               { return nil, nil }

// On Linode (provider-juicefs e2e, Postgres stopped): the silo's writes hung, but its status never
// said so. Each reconcile first checked the node side's mount with mountpoint, which stats the
// hung mount and waits with it, so it never got to the probe's VolumesResponding=False.
func TestAHungVolumeIsSaidWhileItsMountCantBeLookedAt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	defer cancel()
	c := client.New(ts.URL)
	_ = c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "dev"}})
	share := drivertest.New()
	var handle string
	var mu sync.Mutex
	hung := false
	host := hungMounts{share: share, handle: &handle, mu: &mu, hung: &hung}
	a := &agent.Agent{Client: c, HostName: "hv1", Runtimes: map[string]kri.Runtime{"docker": fake.New()}, Clock: clock.Real{},
		Nodes: &plugins.Registry{}, Host: host, ProbeTimeout: 300 * time.Millisecond, ProbeEvery: 100 * time.Millisecond,
		Probe: func(string) error {
			for host.isHung() {
				time.Sleep(10 * time.Millisecond)
			}
			return nil
		}}
	if err := a.Nodes.Add(ctx, plugins.Local("fake", "0.0.0", share.Node("hv1"))); err != nil {
		t.Fatal(err)
	}
	agent.RunForTest(t, ctx, a)
	vs, _ := share.EnsureVolume(ctx, kplugintestVolume())
	handle = vs.Handle
	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: "pad", Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "busybox"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}},
			Volumes: []v1.Volume{{Name: "home", Class: drivertest.ClassShare, Size: "1Gi", MountPath: "/home"}}}}
	claimVolumes(t, ctx, c, s)
	if err := c.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Status.Host, s.Status.Phase = "hv1", "Scheduled"
	s.Status.Volumes = []v1.VolumeStatus{{Name: "home", Class: drivertest.ClassShare, Handle: vs.Handle, AttachedTo: "hv1"}}
	if err := c.UpdateStatus(ctx, s); err != nil {
		t.Fatal(err)
	}
	wait := func(what string, ok func(*v1.Silo, *meta.Condition) bool) {
		t.Helper()
		var x v1.Silo
		for ctx.Err() == nil {
			if err := c.Get(ctx, "Silo", "dev", "pad", &x); err == nil && ok(&x, meta.FindCondition(x.Status.Conditions, "VolumesResponding")) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s: never; status %+v", what, x.Status)
	}
	wait("running, its volume answering", func(x *v1.Silo, c *meta.Condition) bool {
		return x.Status.Phase == agent.PhaseRunning && c != nil && c.Status == meta.ConditionTrue
	})
	mu.Lock()
	hung = true
	mu.Unlock()
	wait("said not answering, still Running", func(x *v1.Silo, c *meta.Condition) bool {
		return c != nil && c.Status == meta.ConditionFalse && c.Reason == "NotAnswering" && x.Status.Phase == agent.PhaseRunning
	})
	mu.Lock()
	hung = false
	mu.Unlock()
	wait("answering again", func(x *v1.Silo, c *meta.Condition) bool { return c != nil && c.Status == meta.ConditionTrue })
	if n := len(share.MountsOf(handle)); n != 1 {
		t.Errorf("mounted %d times (want once: a hung mount isn't mounted again)", n)
	}
}
