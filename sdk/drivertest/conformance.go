package drivertest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kai"
	"kevaso.com/core/sdk/kdi"
	"kevaso.com/core/sdk/khi"
	"kevaso.com/core/sdk/klbi"
	"kevaso.com/core/sdk/ksi"
	"kevaso.com/core/sdk/provider"
)

// Suite is what Conformance needs to exercise a provider. Fakes and real providers run the same
// suite (ADR 0001: fakes can't lie), always over the wire: each side is served on a socket
// (provider.Side) and called through a Client, after registering like kevasod does.
type Suite struct {
	Name    string // the provider's name
	Version string // default 0.0.0
	// Controller is the controller side: a value implementing the interfaces it serves.
	Controller any
	// Node is the node side, for mount-reach storage classes (nil: those mounts aren't checked).
	Node any
	// Parameters and Secrets are a StorageClass's, handed to every storage call.
	Parameters map[string]string
	Secrets    map[string][]byte
	// Host is one of the provider's machines, for attaching device-reach volumes.
	Host   khi.HostInfo
	Region string // where volumes are created
	// MountDir is a folder for the node side's mounts (default: a temporary one).
	MountDir string
	// Classes limits the storage classes exercised (default: every one the plugin serves).
	Classes []string
	// Patience is how long a call answering ErrInProgress is asked again (default 10s).
	Patience time.Duration
}

var topologies = map[string]bool{"": true, ksi.TopologyHost: true, ksi.TopologyZone: true, ksi.TopologyRegion: true, ksi.TopologyGlobal: true}
var reaches = map[string]bool{"": true, ksi.ReachDevice: true, ksi.ReachMount: true}
var follows = map[string]bool{"": true, klbi.FollowsHost: true, klbi.FollowsRegion: true, klbi.FollowsGlobal: true}

// Conformance checks that a plugin keeps the protocol's promises: what Info says, services it
// doesn't serve answering ErrUnsupported, and for each storage class the whole life of a volume,
// every call idempotent (create, attach or mount, let go, delete; deleting twice is NotFound).
func Conformance(t *testing.T, s Suite) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c := ServeForTest(t, s.Name, s.Version, s.Controller)
	patience := s.Patience
	if patience <= 0 {
		patience = 10 * time.Second
	}
	// again asks while the plugin says it's still at it.
	again := func(call func() error) error {
		deadline := time.Now().Add(patience)
		for {
			err := call()
			if !errors.Is(err, driver.ErrInProgress) || time.Now().After(deadline) {
				return err
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	info, err := c.Info(ctx)
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	t.Run("info", func(t *testing.T) {
		if info.Name != s.Name || len(info.Interfaces) == 0 {
			t.Errorf("GetInfo: name %q (want %q), interfaces %v", info.Name, s.Name, info.Interfaces)
		}
		for name, vs := range info.Interfaces {
			if !slices.Contains(vs, driver.V1) {
				t.Errorf("interface %s: versions %v, want %s among them", name, vs, driver.V1)
			}
		}
		seen := map[string]bool{}
		var names []string
		for _, cl := range info.Storage {
			names = append(names, cl.Name)
		}
		for _, cl := range info.LoadBalancers {
			names = append(names, cl.Name)
		}
		for _, n := range names {
			if n == "" || seen[n] {
				t.Errorf("class name %q empty or twice", n)
			}
			seen[n] = true
		}
		for _, cl := range info.Storage {
			if !topologies[cl.Topology] || !reaches[cl.Reach] {
				t.Errorf("storage class %s: topology %q, reach %q", cl.Name, cl.Topology, cl.Reach)
			}
		}
		_, addresses := s.Controller.(kai.Addresses)
		for _, cl := range info.LoadBalancers {
			if !follows[cl.Follows] {
				t.Errorf("load-balancer class %s: follows %q", cl.Name, cl.Follows)
			}
			if cl.SendsFrom && cl.NodePorts && !cl.Announce {
				t.Errorf("load-balancer class %s sends from its address, yet a balancer in front (node ports) has it on no host", cl.Name)
			}
			if !addresses {
				t.Errorf("load-balancer class %s: a provider serving load balancers serves Addresses too (ReleaseAddress deletes an IP's balancer)", cl.Name)
			}
		}
	})

	t.Run("networking", func(t *testing.T) {
		lbs, ok := s.Controller.(klbi.LoadBalancers)
		if !ok {
			t.Skip("no KLBI")
		}
		n := info.Networking
		if n == nil {
			t.Fatal("KLBI's GetInfo declares no Networking: a load-balancer driver says what it does for services, even nothing (&klbi.Networking{})")
		}
		if err := n.Check(); err != nil {
			t.Fatalf("Networking: %v", err)
		}
		direct, err := lbs.LoadBalancerInfo(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(normal(direct.Networking), normal(n)) {
			t.Errorf("Networking changes over the wire:\n  declared %+v\n  received %+v", direct.Networking, n)
		}
		if n.FrontWithIP && !addressesServed(s.Controller) {
			t.Error("frontWithIP: fronting a balancer with a kept IP needs Addresses (ReserveAddress)")
		}
		if (n.ProviderIPs || n.LoadBalancers) && !addressesServed(s.Controller) {
			t.Error("providerIPs or loadBalancers: a provider making either serves Addresses")
		}
		domain := klbi.Domain(info.Name)
		for _, a := range n.Annotations {
			on := klbi.OnService
			if !a.Goes(on) {
				on = klbi.OnIP
			}
			if v, ok := sample(a); ok {
				if err := n.ValidateAnnotations(info.Name, on, map[string]string{domain + a.Key: v}); err != nil {
					t.Errorf("annotation %s: a good value refused: %v", a.Key, err)
				}
			}
			var ae *klbi.AnnotationError
			if err := n.ValidateAnnotations(info.Name, on, map[string]string{domain + a.Key + "x": "1"}); !errors.As(err, &ae) || ae.Name != domain+a.Key+"x" {
				t.Errorf("annotation %sx (a misspelling): %v, want it refused by name", a.Key, err)
			}
		}
	})

	t.Run("unserved services", func(t *testing.T) {
		if _, ok := s.Controller.(khi.Hosts); !ok {
			if _, err := c.Hosts.DescribeHosts(ctx, nil); !errors.Is(err, driver.ErrUnsupported) {
				t.Errorf("hosts: %v", err)
			}
		}
		if _, ok := s.Controller.(klbi.LoadBalancers); !ok {
			if err := c.LBs.DeleteLoadBalancer(ctx, klbi.LoadBalancerRef{ID: "x"}); !errors.Is(err, driver.ErrUnsupported) {
				t.Errorf("load balancers: %v", err)
			}
		}
		if _, ok := s.Controller.(kai.Addresses); !ok {
			if err := c.Addresses.ReleaseAddress(ctx, kai.AddressRef{ID: "x"}); !errors.Is(err, driver.ErrUnsupported) {
				t.Errorf("addresses: %v", err)
			}
		}
		if _, ok := s.Controller.(ksi.Controller); !ok {
			if err := c.Storage.DeleteVolume(ctx, ksi.VolumeRef{Handle: "x"}); !errors.Is(err, driver.ErrUnsupported) {
				t.Errorf("volumes: %v", err)
			}
		}
		if _, ok := s.Controller.(kdi.DNS); !ok {
			if err := c.DNS.DeleteRecord(ctx, kdi.Record{Name: "x"}); !errors.Is(err, driver.ErrUnsupported) {
				t.Errorf("dns: %v", err)
			}
		}
		if _, ok := s.Controller.(ksi.Node); !ok {
			if err := c.Node.UnmountVolume(ctx, ksi.NodeMount{Path: "/x"}); !errors.Is(err, driver.ErrUnsupported) {
				t.Errorf("node: %v", err)
			}
		}
	})

	var node *Client
	mounts := map[string]bool{}
	for _, cl := range info.Storage {
		mounts[cl.Name] = cl.Mounted()
	}
	if s.Node != nil {
		node = ServeForTest(t, s.Name, s.Version, s.Node)
		t.Run("node info", func(t *testing.T) {
			ni, err := node.Info(ctx)
			if err != nil || ni.Name != info.Name {
				t.Fatalf("node side info %+v %v (want the same name as the controller side)", ni, err)
			}
			for _, cl := range ni.Storage {
				if m, ok := mounts[cl.Name]; !ok || !m {
					t.Errorf("node side serves %s, which the controller side doesn't serve as a mount class", cl.Name)
				}
			}
		})
	}

	// Every class that reserves: an address held apart from a load balancer, idempotent by ID,
	// released once (again is NotFound). A class that can't says so (Unsupported).
	for _, cl := range info.LoadBalancers {
		if _, ok := s.Controller.(kai.Addresses); !ok {
			break
		}
		cl := cl
		t.Run("address "+cl.Name, func(t *testing.T) {
			r := kai.AddressReservation{Class: cl.Name, ID: "c0nf0rmance-ip-uid", Namespace: "conformance", Name: "ip", Region: s.Region}
			var st kai.AddressStatus
			err := again(func() (err error) { st, err = c.Addresses.ReserveAddress(ctx, r); return })
			if !cl.Reserve {
				if !errors.Is(err, driver.ErrUnsupported) {
					t.Fatalf("reserve on %s, which doesn't: %+v %v (want Unsupported)", cl.Name, st, err)
				}
				return
			}
			if err != nil || st.Address == "" {
				t.Fatalf("reserve: %+v %v", st, err)
			}
			var st2 kai.AddressStatus
			if err := again(func() (err error) { st2, err = c.Addresses.ReserveAddress(ctx, r); return }); err != nil || st2.Address != st.Address {
				t.Fatalf("reserve again: %+v %v (want the same address %s)", st2, err, st.Address)
			}
			ref := kai.AddressRef{Class: cl.Name, ID: r.ID, Address: st.Address, Handle: st.Handle}
			if err := again(func() error { return c.Addresses.ReleaseAddress(ctx, ref) }); err != nil {
				t.Fatalf("release: %v", err)
			}
			if err := again(func() error { return c.Addresses.ReleaseAddress(ctx, ref) }); !errors.Is(err, driver.ErrNotFound) {
				t.Fatalf("release again: %v (want NotFound)", err)
			}
		})
	}

	// A shared balancer behind one address: every service's ports on it, each with its own
	// backends; the same address as ports come and go; parked with none; gone on release.
	for _, cl := range info.LoadBalancers {
		if !cl.NodePorts || s.Host.ID == "" {
			continue
		}
		cl := cl
		t.Run("balancer "+cl.Name, func(t *testing.T) {
			lb := klbi.LoadBalancer{Class: cl.Name, ID: "c0nf0rmance-shared-ip-uid", Namespace: "conformance", Name: "default-" + cl.Name,
				Backends: []khi.HostInfo{s.Host}, Ports: []klbi.Port{
					{Name: "http", Protocol: "TCP", Port: 80, NodePort: 30000, Service: "silo/a", Backends: []khi.HostInfo{s.Host}},
					{Name: "rpc", Protocol: "TCP", Port: 8545, NodePort: 30001, Service: "silo/b", Backends: []khi.HostInfo{s.Host}}}}
			var st klbi.LoadBalancerStatus
			if err := again(func() (err error) { st, err = c.LBs.EnsureLoadBalancer(ctx, lb); return }); err != nil || st.Address == "" {
				t.Fatalf("ensure: %+v %v", st, err)
			}
			one := lb
			one.Ports = lb.Ports[:1]
			var st2 klbi.LoadBalancerStatus
			if err := again(func() (err error) { st2, err = c.LBs.EnsureLoadBalancer(ctx, one); return }); err != nil || st2.Address != st.Address {
				t.Fatalf("a service gone: %+v %v (want the same address %s)", st2, err, st.Address)
			}
			bad := one
			bad.Annotations = map[string]string{info.Name + ".kevaso.com/c0nf0rmance-no-such-knob": "x"}
			if _, err := c.LBs.EnsureLoadBalancer(ctx, bad); err == nil {
				t.Fatalf("an unknown annotation in its domain was taken")
			}
			parked := klbi.LoadBalancer{Class: cl.Name, ID: lb.ID, Namespace: lb.Namespace, Name: lb.Name}
			var st3 klbi.LoadBalancerStatus
			if err := again(func() (err error) { st3, err = c.LBs.EnsureLoadBalancer(ctx, parked); return }); err != nil || st3.Address != st.Address {
				t.Fatalf("parked: %+v %v (want the address %s kept)", st3, err, st.Address)
			}
			ref := kai.AddressRef{Class: cl.Name, ID: lb.ID, Address: st.Address}
			if err := again(func() error { return c.Addresses.ReleaseAddress(ctx, ref) }); err != nil {
				t.Fatalf("release: %v", err)
			}
			if err := again(func() error { return c.Addresses.ReleaseAddress(ctx, ref) }); !errors.Is(err, driver.ErrNotFound) {
				t.Fatalf("release again: %v (want NotFound)", err)
			}
		})
	}

	if _, ok := s.Controller.(ksi.Controller); !ok {
		return
	}
	want := map[string]bool{}
	for _, n := range s.Classes {
		want[n] = true
	}
	for _, cl := range info.Storage {
		if len(want) > 0 && !want[cl.Name] {
			continue
		}
		cl := cl
		t.Run("volume "+cl.Name, func(t *testing.T) {
			v := ksi.Volume{Class: cl.Name, ID: "c0nf0rmance-uid/data", Name: "kvo-conformance-data", SizeBytes: 1 << 30, Region: s.Region,
				Parameters: s.Parameters, Secrets: s.Secrets}
			var st ksi.VolumeStatus
			if err := again(func() (err error) { st, err = c.Storage.EnsureVolume(ctx, v); return }); err != nil || st.Handle == "" {
				t.Fatalf("ensure: %+v %v", st, err)
			}
			var st2 ksi.VolumeStatus
			if err := again(func() (err error) { st2, err = c.Storage.EnsureVolume(ctx, v); return }); err != nil || st2.Handle != st.Handle {
				t.Fatalf("ensure again: %+v %v (want the same handle %s)", st2, err, st.Handle)
			}
			// The silo's size grew: same volume, and a driver that enforces sizes enforces the new one.
			grown := v
			grown.SizeBytes = 2 << 30
			var st3 ksi.VolumeStatus
			if err := again(func() (err error) { st3, err = c.Storage.EnsureVolume(ctx, grown); return }); err != nil || st3.Handle != st.Handle {
				t.Fatalf("ensure grown: %+v %v (want the same handle %s)", st3, err, st.Handle)
			}
			if st3.SizeEnforced && st3.SizeBytes < grown.SizeBytes {
				t.Fatalf("ensure grown: enforces %d bytes, asked for %d", st3.SizeBytes, grown.SizeBytes)
			}
			if cl.Mounted() {
				if cl.OwnHostsOnly {
					t.Logf("%s is mounted by the node side yet only reaches the provider's machines", cl.Name)
				}
				if node == nil {
					t.Logf("no node side given: mounting %s not checked", cl.Name)
				} else {
					dir := s.MountDir
					if dir == "" {
						dir = t.TempDir()
					}
					m := ksi.NodeMount{Class: cl.Name, Handle: st.Handle, ID: v.ID, Path: filepath.Join(dir, "c0nf0rmance-uid", "data"),
						Parameters: s.Parameters, Secrets: s.Secrets}
					for i := 0; i < 2; i++ {
						if err := again(func() error { return node.Node.MountVolume(ctx, m) }); err != nil {
							t.Fatalf("mount (%d): %v", i+1, err)
						}
					}
					for i := 0; i < 2; i++ {
						if err := again(func() error { return node.Node.UnmountVolume(ctx, m) }); err != nil {
							t.Fatalf("unmount (%d): %v", i+1, err)
						}
					}
				}
			} else {
				a := ksi.Attachment{Class: cl.Name, Handle: st.Handle, Host: s.Host, Parameters: s.Parameters, Secrets: s.Secrets}
				var at ksi.AttachmentStatus
				if err := again(func() (err error) { at, err = c.Storage.AttachVolume(ctx, a); return }); err != nil || at.Device == "" {
					t.Fatalf("attach: %+v %v", at, err)
				}
				if err := ksi.DevicePathProblem(at.Device); err != nil { // core refuses it (K-038)
					t.Fatalf("attach: %v", err)
				}
				var at2 ksi.AttachmentStatus
				if err := again(func() (err error) { at2, err = c.Storage.AttachVolume(ctx, a); return }); err != nil || at2.Device != at.Device {
					t.Fatalf("attach again: %+v %v", at2, err)
				}
				for i := 0; i < 2; i++ {
					if err := again(func() error { return c.Storage.DetachVolume(ctx, a) }); err != nil {
						t.Fatalf("detach (%d): %v", i+1, err)
					}
				}
			}
			ref := ksi.VolumeRef{Class: cl.Name, Handle: st.Handle, Parameters: s.Parameters, Secrets: s.Secrets}
			// GetVolume only reads: it finds the volume, by its handle, and makes none. A side built
			// before it says ErrUnsupported (core then can't verify a restored Volume, and waits).
			var got ksi.VolumeStatus
			getErr := again(func() (err error) { got, err = c.Storage.GetVolume(ctx, ref); return })
			getting := !errors.Is(getErr, driver.ErrUnsupported)
			if getting && (getErr != nil || got.Handle != st.Handle) {
				t.Fatalf("get: %+v %v (want the volume, handle %s)", got, getErr, st.Handle)
			}
			// ExpandVolume grows it to at least the size asked, twice the same (idempotent), and a
			// smaller size never shrinks it; a volume with no size of its own (a folder) answers 0. A
			// side built before it says ErrUnsupported (core then says the claim can't grow).
			var ex ksi.ExpandStatus
			const bigger = 3 << 30
			expErr := again(func() (err error) { ex, err = c.Storage.ExpandVolume(ctx, ref, bigger); return })
			expanding := !errors.Is(expErr, driver.ErrUnsupported)
			if expanding {
				sized := ex.SizeBytes != 0
				if expErr != nil || sized && ex.SizeBytes < bigger {
					t.Fatalf("expand to %d: %+v %v", int64(bigger), ex, expErr)
				}
				var ex2 ksi.ExpandStatus
				if err := again(func() (err error) { ex2, err = c.Storage.ExpandVolume(ctx, ref, bigger); return }); err != nil || sized && ex2.SizeBytes < bigger {
					t.Fatalf("expand again: %+v %v", ex2, err)
				}
				var small ksi.ExpandStatus
				if err := again(func() (err error) { small, err = c.Storage.ExpandVolume(ctx, ref, 1<<30); return }); err != nil || sized && small.SizeBytes < bigger {
					t.Fatalf("expand to less: %+v %v (want it left at %d or more)", small, err, int64(bigger))
				}
			}
			if err := again(func() error { return c.Storage.DeleteVolume(ctx, ref) }); err != nil {
				t.Fatalf("delete: %v", err)
			}
			if err := again(func() error { return c.Storage.DeleteVolume(ctx, ref) }); !errors.Is(err, driver.ErrNotFound) {
				t.Fatalf("delete again: %v (want NotFound)", err)
			}
			if getting {
				if _, err := c.Storage.GetVolume(ctx, ref); !errors.Is(err, driver.ErrNotFound) {
					t.Fatalf("get after delete: %v (want NotFound: it never creates one)", err)
				}
			}
			if expanding {
				if _, err := c.Storage.ExpandVolume(ctx, ref, bigger); !errors.Is(err, driver.ErrNotFound) {
					t.Fatalf("expand after delete: %v (want NotFound: it never creates one)", err)
				}
			}
		})
	}
}

// ServeForTest serves impl as a side of provider name (provider.Side) on a socket in a short
// temporary folder (unix socket paths are short) until the test ends, registers it like kevasod
// does, and returns a client for it.
func ServeForTest(t testing.TB, name, version string, impl any) *Client {
	t.Helper()
	if version == "" {
		version = "0.0.0"
	}
	dir, err := os.MkdirTemp("", "kdt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "side.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = driver.Serve(ctx, sock, provider.Side(name, version, impl)) }()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	c := NewClient(driver.Dial(sock))
	t.Cleanup(func() { _ = c.Close(); cancel(); <-done })
	return c
}

func addressesServed(p any) bool {
	_, ok := p.(kai.Addresses)
	return ok
}

// normal makes empty lists nil, as the wire does.
func normal(n *klbi.Networking) *klbi.Networking {
	if n == nil {
		return nil
	}
	c := *n
	if len(c.Regions) == 0 {
		c.Regions = nil
	}
	c.Annotations = nil
	for _, a := range n.Annotations {
		if len(a.Values) == 0 {
			a.Values = nil
		}
		if len(a.On) == 0 {
			a.On = nil
		}
		c.Annotations = append(c.Annotations, a)
	}
	return &c
}

// sample is a value the annotation accepts, when one is easy to make (not for a pattern).
func sample(a klbi.Annotation) (string, bool) {
	switch a.Type {
	case klbi.AnnotationEnum:
		return a.Values[0], true
	case klbi.AnnotationBool:
		return "true", true
	case klbi.AnnotationInt:
		switch {
		case a.Min != nil:
			return strconv.FormatInt(*a.Min, 10), true
		case a.Max != nil:
			return strconv.FormatInt(*a.Max, 10), true
		}
		return "0", true
	}
	return "x", a.Pattern == ""
}
