package drivertest_test

import (
	"context"
	"errors"
	"testing"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/kdi"
	"kevaso.com/core/sdk/khi"
	"kevaso.com/core/sdk/klbi"
	"kevaso.com/core/sdk/ksi"
)

// bare serves only DNS (no load balancers, volumes or hosts).
type bare struct{}

func (bare) DNSProviders(context.Context) ([]string, error) { return nil, nil }
func (bare) EnsureRecord(context.Context, kdi.Record) error { return nil }
func (bare) DeleteRecord(context.Context, kdi.Record) error { return nil }

func serve(t *testing.T, impl any) *drivertest.Client {
	t.Helper()
	return drivertest.ServeForTest(t, drivertest.Name, drivertest.Version, impl)
}

func TestWireRoundTrip(t *testing.T) {
	ctx := context.Background()
	f := drivertest.New()
	f.Machines["203.0.113.5"] = khi.HostInfo{ID: "42", Region: "ca-central", PrivateAddress: "192.168.1.5"}
	f.DetachSlow = 1
	c := serve(t, f)

	info, err := c.Info(ctx)
	if err != nil || info.Name != "fake" || len(info.Interfaces) != 5 || len(info.LoadBalancers) != 3 || !info.LoadBalancers[1].FiltersSources {
		t.Fatalf("info %+v %v", info, err)
	}
	hs, err := c.Hosts.DescribeHosts(ctx, []khi.Host{{Name: "w1", ExternalIP: "203.0.113.5"}, {Name: "home", ExternalIP: "198.51.100.9"}})
	if err != nil || len(hs) != 1 || hs[0].Name != "w1" || hs[0].ID != "42" {
		t.Fatalf("describe %+v %v", hs, err)
	}
	vs, err := c.Storage.EnsureVolume(ctx, ksi.Volume{Class: "fake-block", ID: "u1/data", SizeBytes: 10 << 30, Region: "ca-central"})
	if err != nil || vs.Handle == "" {
		t.Fatalf("ensure volume %+v %v", vs, err)
	}
	at, err := c.Storage.AttachVolume(ctx, ksi.Attachment{Class: "fake-block", Handle: vs.Handle, Host: hs[0]})
	if err != nil || at.Device == "" {
		t.Fatalf("attach %+v %v", at, err)
	}
	// A detach that takes a while: in progress first, done when asked again.
	err = c.Storage.DetachVolume(ctx, ksi.Attachment{Class: "fake-block", Handle: vs.Handle, Host: hs[0]})
	if !errors.Is(err, driver.ErrInProgress) || err.Error() != "volume vol-1 still detaching: in progress" {
		t.Fatalf("first detach: %v", err)
	}
	if err := c.Storage.DetachVolume(ctx, ksi.Attachment{Class: "fake-block", Handle: vs.Handle, Host: hs[0]}); err != nil {
		t.Fatalf("second detach: %v", err)
	}
	if err := c.Storage.DeleteVolume(ctx, ksi.VolumeRef{Class: "fake-block", Handle: vs.Handle}); err != nil {
		t.Fatal(err)
	}
	if err := c.Storage.DeleteVolume(ctx, ksi.VolumeRef{Class: "fake-block", Handle: vs.Handle}); !errors.Is(err, driver.ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	r := kdi.Record{Provider: "fake-dns", Name: "app.example.com", Type: "A", Values: []string{"198.51.100.10"}, Owner: "kevaso:a"}
	if err := c.DNS.EnsureRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	r2 := r
	r2.Owner = "kevaso:b"
	if err := c.DNS.EnsureRecord(ctx, r2); !errors.Is(err, driver.ErrConflict) {
		t.Fatalf("someone else's record: %v", err)
	}
	st, err := c.LBs.EnsureLoadBalancer(ctx, klbi.LoadBalancer{Class: drivertest.ClassFilteredLB, ID: "u1", Ports: []klbi.Port{{Name: "web", Protocol: "TCP", Port: 80, NodePort: 30000, Sources: []string{"203.0.113.0/24"},
		Service: "silo/web", Backends: hs, Annotations: map[string]string{"fake.kevaso.com/algorithm": "leastconn"}}}, Backends: hs,
		Annotations: map[string]string{"fake.kevaso.com/algorithm": "roundrobin", "other.example/x": "y"}})
	if err != nil || st.Address == "" || len(st.SourceRanges) != 1 {
		t.Fatalf("lb %+v %v", st, err)
	}
	if lbs, _, _ := f.Snapshot(); len(lbs["u1"].Ports) != 1 || len(lbs["u1"].Ports[0].Sources) != 1 || lbs["u1"].Ports[0].Sources[0] != "203.0.113.0/24" ||
		lbs["u1"].Ports[0].Service != "silo/web" || len(lbs["u1"].Ports[0].Backends) != 1 || lbs["u1"].Ports[0].Annotations["fake.kevaso.com/algorithm"] != "leastconn" ||
		lbs["u1"].Annotations["fake.kevaso.com/algorithm"] != "roundrobin" {
		t.Fatalf("the port's sources, service, backends and annotations didn't reach the plugin: %+v", lbs["u1"])
	}
}

func TestUnservedInterfaces(t *testing.T) {
	c := serve(t, bare{})
	if _, err := c.Storage.EnsureVolume(context.Background(), ksi.Volume{}); !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("volumes on a side without them: %v", err)
	}
	if _, err := c.Hosts.DescribeHosts(context.Background(), nil); !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("hosts on a side without them: %v", err)
	}
}

// The fake keeps the protocol's promises, the node side too (ADR 0001: fakes can't lie).
func TestFakeConformance(t *testing.T) {
	f := drivertest.New()
	host := khi.HostInfo{Name: "w1", ID: "42", Region: "ca-central"}
	f.Machines["203.0.113.5"] = host
	f.DetachSlow = 1
	drivertest.Conformance(t, drivertest.Suite{Name: drivertest.Name, Controller: f, Node: f.Node("w1"), Host: host, Region: "ca-central"})
}

// A mount class says so over the wire, and the node side's calls cross it.
func TestWireNode(t *testing.T) {
	ctx := context.Background()
	f := drivertest.New()
	c := serve(t, f)
	info, err := c.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var share ksi.Class
	for _, cl := range info.Storage {
		if cl.Name == drivertest.ClassShare {
			share = cl
		}
	}
	if !share.Mounted() || share.Topology != ksi.TopologyGlobal {
		t.Fatalf("share class over the wire: %+v", share)
	}
	vs, err := c.Storage.EnsureVolume(ctx, ksi.Volume{Class: share.Name, ID: "u1/home", Region: "ca-central"})
	if err != nil || vs.Region != "" {
		t.Fatalf("a global volume has no region: %+v %v", vs, err)
	}
	if _, err := c.Storage.AttachVolume(ctx, ksi.Attachment{Class: share.Name, Handle: vs.Handle}); !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("attaching a mount class: %v", err)
	}
	n := serve(t, f.Node("w1"))
	ni, err := n.Info(ctx)
	if err != nil || len(ni.Storage) != 1 || ni.Storage[0].Name != share.Name || len(ni.LoadBalancers) != 0 {
		t.Fatalf("node side info %+v %v", ni, err)
	}
	m := ksi.NodeMount{Class: share.Name, Handle: vs.Handle, ID: "u1/home", Path: "/var/lib/kevaso/volumes/u1/home"}
	if err := n.Node.MountVolume(ctx, m); err != nil {
		t.Fatal(err)
	}
	if got := f.MountsOf(vs.Handle); len(got) != 1 || got[0] != "w1:"+m.Path {
		t.Fatalf("mounts %v", got)
	}
	if err := n.Node.MountVolume(ctx, ksi.NodeMount{Class: share.Name, Handle: "share-404", Path: "/x"}); !errors.Is(err, driver.ErrNotFound) {
		t.Fatalf("mounting no volume: %v", err)
	}
	if err := c.Storage.DeleteVolume(ctx, ksi.VolumeRef{Class: share.Name, Handle: vs.Handle}); err == nil {
		t.Fatal("deleted while mounted")
	}
	if err := n.Node.UnmountVolume(ctx, m); err != nil || len(f.MountsOf(vs.Handle)) != 0 {
		t.Fatalf("unmount %v %v", err, f.MountsOf(vs.Handle))
	}
}
