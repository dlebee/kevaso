package agent_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// What the runtime is told the silo's size is: a VM's requests (it is made that size), a
// container's limits (its caps; none with no limit, a request alone reserves without capping).
func TestTheRuntimeGetsAVMsRequestsAndAContainersLimits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { cancel(); ts.Close() })
	c := client.New(ts.URL)
	_ = c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "dev"}})
	vm, ctr := fake.New(), fake.New()
	agent.RunForTest(t, ctx, &agent.Agent{Client: c, HostName: "hv1", Runtimes: map[string]kri.Runtime{"cloud-hypervisor": vm, "docker": ctr}, Clock: clock.Real{}})
	place := func(name string, spec v1.SiloSpec) kri.ID {
		t.Helper()
		s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "dev"}, Spec: spec}
		if err := c.Create(ctx, s); err != nil {
			t.Fatal(err)
		}
		s.Status.Host, s.Status.Phase = "hv1", "Scheduled"
		if err := c.UpdateStatus(ctx, s); err != nil {
			t.Fatal(err)
		}
		return kri.ID{Namespace: "dev", Name: name, UID: s.UID}
	}
	box := func(r v1.Resources) v1.SiloSpec {
		return v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "nginx"}, Resources: r}
	}
	cases := []struct {
		rt   *fake.Runtime
		id   kri.ID
		cpu  int64
		mem  int64
		what string
	}{
		{vm, place("vm", v1.SiloSpec{Runtime: "cloud-hypervisor", VM: &v1.VMSource{Image: "ubuntu-24.04"},
			Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1500m", Memory: "2Gi"}}}), 1500, 2 << 30, "a VM: its requests"},
		{ctr, place("capped", box(v1.Resources{Requests: v1.ResourceList{CPU: "250m", Memory: "128Mi"}, Limits: v1.ResourceList{CPU: "500m", Memory: "256Mi"}})), 500, 256 << 20, "a container: its limits"},
		{ctr, place("asks", box(v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}})), 0, 0, "a container with a request alone: no cap"},
		{ctr, place("besteffort", box(v1.Resources{})), 0, 0, "best effort: no cap"},
	}
	for _, c := range cases {
		var spec kri.Spec
		for ok := false; !ok; {
			if spec, ok = c.rt.Spec(c.id); !ok {
				select {
				case <-ctx.Done():
					t.Fatalf("%s: never created", c.what)
				case <-time.After(10 * time.Millisecond):
				}
			}
		}
		if spec.CPUMilli != c.cpu || spec.Memory != c.mem {
			t.Errorf("%s: the runtime got %dm, %d bytes; want %dm, %d bytes", c.what, spec.CPUMilli, spec.Memory, c.cpu, c.mem)
		}
	}
}
