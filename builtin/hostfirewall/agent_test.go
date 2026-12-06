package hostfirewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

func host(name, internal, external string, system, nat bool) *v1.Host {
	h := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: name}}
	h.Spec.InternalIP, h.Spec.ExternalIP = internal, external
	h.Spec.Network.BehindNAT = nat
	if system {
		h.Spec.Components.ControlPlane = &v1.ControlPlaneSpec{}
	}
	return h
}

// A worker's spec: its own SSH port too, the other hosts' addresses for the mesh, nothing of a
// system node's; a system node's adds the API and etcd's peers (the system nodes only, an
// annotated peer URL's address included); a NAT'd host anywhere opens the mesh port to all.
func TestSpecFor(t *testing.T) {
	cp1 := host("cp1", "10.0.0.1", "203.0.113.1", true, false)
	cp2 := host("cp2", "10.0.0.2", "", true, false)
	cp2.Annotations = map[string]string{etcdPeerURL: "https://192.0.2.22:2380"}
	w1 := host("w1", "10.0.0.11", "", false, false)
	w1.Annotations = map[string]string{v1.AnnotationSSH: "root@10.0.0.11:2222"}
	w1.Spec.Network.ListenPort = 51900
	hosts := []*v1.Host{cp1, cp2, w1}

	s := SpecFor(w1, hosts)
	if !slices.Equal(s.SSHPorts, []int{22, 2222}) || !slices.Equal(s.MeshPorts, []int{51900}) || s.SystemNode || s.AnyMeshPeer || len(s.EtcdPeers) != 0 {
		t.Fatalf("worker: %+v", s)
	}
	for _, want := range []string{"10.0.0.1", "203.0.113.1", "10.0.0.2"} {
		if !slices.ContainsFunc(s.MeshPeers, func(a netip.Addr) bool { return a.String() == want }) {
			t.Errorf("worker mesh peers %v miss %s", s.MeshPeers, want)
		}
	}
	if slices.ContainsFunc(s.MeshPeers, func(a netip.Addr) bool { return a.String() == "10.0.0.11" }) {
		t.Error("its own address among its peers")
	}

	s = SpecFor(cp1, hosts)
	if !s.SystemNode || !slices.Equal(s.MeshPorts, []int{MeshPort}) {
		t.Fatalf("system node: %+v", s)
	}
	var etcd []string
	for _, a := range s.EtcdPeers {
		etcd = append(etcd, a.String())
	}
	if !slices.Contains(etcd, "10.0.0.2") || !slices.Contains(etcd, "192.0.2.22") || slices.Contains(etcd, "10.0.0.11") {
		t.Fatalf("etcd peers %v", etcd)
	}
	hosts = append(hosts, host("mac", "", "", false, true))
	if s = SpecFor(cp1, hosts); !s.AnyMeshPeer {
		t.Fatal("a NAT'd host in the cluster: the mesh port from anywhere")
	}
}

// The agent applies the rules and keeps them; turned off it removes the table and forgets them;
// with UFW active it applies nothing and says why; a failed nft says so.
func TestAgentKeep(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	var applied []string
	removed := 0
	conflict := ""
	d := &fakeDriver{
		load:      func(r string) error { applied = append(applied, r); return nil },
		remove:    func() { removed++ },
		conflicts: func() string { return conflict }}
	a := &Agent{HostName: "w1", DataDir: dir, Driver: d}
	w1 := host("w1", "10.0.0.11", "", false, false)
	hosts := []*v1.Host{w1, host("cp1", "10.0.0.1", "", true, false)}

	st, reason, _ := a.keep(ctx, w1, hosts)
	if st != meta.ConditionTrue || reason != "Applied" || len(applied) != 1 || !strings.Contains(applied[0], "ssh=[22]") {
		t.Fatalf("applied: %v %s %d", st, reason, len(applied))
	}
	if b, err := os.ReadFile(filepath.Join(dir, KeptFile(d))); err != nil || string(b) != applied[0] {
		t.Fatalf("kept: %v", err)
	}
	conflict = "ufw is active on this host"
	if st, reason, msg := a.keep(ctx, w1, hosts); st != meta.ConditionFalse || reason != "Conflict" || msg != conflict || len(applied) != 1 {
		t.Fatalf("conflict: %v %s %q", st, reason, msg)
	}
	conflict, w1.Spec.Firewall = "", &v1.HostFirewall{Mode: v1.FirewallOff}
	if st, reason, _ := a.keep(ctx, w1, hosts); st != meta.ConditionFalse || reason != "Off" || removed != 1 {
		t.Fatalf("off: %v %s %d", st, reason, removed)
	}
	if _, err := os.Stat(filepath.Join(dir, KeptFile(d))); !os.IsNotExist(err) {
		t.Fatal("rules kept for a host turned off")
	}
	w1.Spec.Firewall = &v1.HostFirewall{Mode: v1.FirewallOn}
	d.load = func(string) error { return errors.New("nft: syntax error") }
	if st, reason, msg := a.keep(ctx, w1, hosts); st != meta.ConditionFalse || reason != "Failed" || !strings.Contains(msg, "syntax") {
		t.Fatalf("failed: %v %s %q", st, reason, msg)
	}
}

// fakeDriver renders a spec as a line of text and records what the agent asks of it.
type fakeDriver struct {
	load      func(string) error
	remove    func()
	conflicts func() string
}

func (*fakeDriver) Name() string { return "fake" }
func (*fakeDriver) Render(s Spec) (string, error) {
	if s.Open {
		return fmt.Sprintf("open ssh=%v", s.SSHPorts), nil
	}
	return fmt.Sprintf("ssh=%v mesh=%v peers=%v system=%v", s.SSHPorts, s.MeshPorts, s.MeshPeers, s.SystemNode), nil
}
func (d *fakeDriver) Load(_ context.Context, r string) error { return d.load(r) }
func (d *fakeDriver) Remove(context.Context) error           { d.remove(); return nil }
func (d *fakeDriver) Conflicts(context.Context) (string, error) {
	return d.conflicts(), nil
}

// The one switch: on unless the Host says firewall: {mode: off}.
func TestOn(t *testing.T) {
	for v, want := range map[string]bool{"": true, v1.FirewallOn: true, v1.FirewallOff: false} {
		h := host("h", "10.0.0.1", "", false, false)
		h.Spec.Firewall = &v1.HostFirewall{Mode: v}
		if On(h) != want {
			t.Errorf("%q: %v", v, On(h))
		}
	}
	if h := host("h", "10.0.0.1", "", false, false); !On(h) {
		t.Error("no spec.firewall: off")
	}
}

// Track, at kevasod's start: the kept rules when there are some, else (none, or they no longer
// load) an open table that only makes the kernel track connections from their first packet, so
// the rules applied later never meet a connection mid-stream (a rejoining etcd member's own
// connections to its peers, whose replies would be dropped as new).
func TestTrack(t *testing.T) {
	for _, tc := range []struct {
		name, kept string
		keptFails  bool
		want       []string
	}{
		{name: "nothing kept", want: []string{"open ssh=[22]"}},
		{name: "kept", kept: "the last rules", want: []string{"the last rules"}},
		{name: "kept, refused", kept: "the last rules", keptFails: true, want: []string{"the last rules", "open ssh=[22]"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			d := &fakeDriver{}
			if tc.kept != "" {
				if err := os.WriteFile(filepath.Join(dir, KeptFile(d)), []byte(tc.kept), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var loaded []string
			d.load = func(r string) error {
				loaded = append(loaded, r)
				if tc.keptFails && r == tc.kept {
					return errors.New("refused")
				}
				return nil
			}
			Track(context.Background(), d, dir, t.Logf)
			if !slices.Equal(loaded, tc.want) {
				t.Errorf("loaded %q, want %q", loaded, tc.want)
			}
		})
	}
}

// A host with no API (a db-only system node): the agent reads the Hosts through Hosts every Poll
// and says how it went through Report, and keeps the same firewall as one with an API.
func TestRunFromHostsAndReport(t *testing.T) {
	self := host("db-4", "10.0.0.4", "", true, false)
	peer := host("cp-1", "10.0.0.1", "", true, false)
	loads := make(chan string, 10)
	d := &fakeDriver{load: func(r string) error { loads <- r; return nil }, conflicts: func() string { return "" }}
	type report struct{ status, reason string }
	reports := make(chan report, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &Agent{HostName: "db-4", Driver: d, Tracked: true, Poll: 10 * time.Millisecond,
		Hosts: func(context.Context) ([]*v1.Host, error) { return []*v1.Host{self, peer}, nil },
		Report: func(_ context.Context, s meta.ConditionStatus, reason, _ string) error {
			reports <- report{string(s), reason}
			return nil
		}}
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	if got := <-loads; !strings.Contains(got, "system=true") || !strings.Contains(got, "10.0.0.1") {
		t.Errorf("loaded %q: want a system node's rules with cp-1 as a peer", got)
	}
	if r := <-reports; r != (report{"True", "Applied"}) {
		t.Errorf("reported %v", r)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run: %v", err)
	}
	if err := (&Agent{HostName: "x", Driver: d, Tracked: true}).Run(context.Background()); err == nil {
		t.Error("an agent with no Client and no Hosts ran")
	}
}

// spec.network.dns: the host's addresses on those networks get 53 (where the worker's DNS listens
// for outside askers); a network it has no address on, nothing.
func TestSpecForDNS(t *testing.T) {
	h := host("w", "10.0.0.5", "203.0.113.5", false, false)
	if s := SpecFor(h, nil); len(s.DNSAddrs) != 0 {
		t.Errorf("DNS opened with no spec.network.dns: %v", s.DNSAddrs)
	}
	h.Spec.Network.DNS = []string{v1.NetworkExternal}
	if s := SpecFor(h, nil); !slices.Equal(s.DNSAddrs, []netip.Addr{netip.MustParseAddr("203.0.113.5")}) {
		t.Errorf("external: %v", s.DNSAddrs)
	}
	h.Spec.Network.DNS = []string{v1.NetworkInternal, v1.NetworkExternal}
	if s := SpecFor(h, nil); len(s.DNSAddrs) != 2 {
		t.Errorf("internal and external: %v", s.DNSAddrs)
	}
	h.Spec.ExternalIP = ""
	h.Spec.Network.DNS = []string{v1.NetworkExternal}
	if s := SpecFor(h, nil); len(s.DNSAddrs) != 0 {
		t.Errorf("no external address, yet: %v", s.DNSAddrs)
	}
}

// spec.firewall's openings and trusted interfaces reach the spec: each allow entry parsed, and the
// trusted interfaces added to the default inside ones (never in their place).
func TestSpecForAllowAndTrust(t *testing.T) {
	h := host("w", "10.0.0.5", "", false, false)
	if s := SpecFor(h, nil); len(s.Allow) != 0 || s.Inside != nil {
		t.Fatalf("no spec.firewall: %+v %v", s.Allow, s.Inside)
	}
	h.Spec.Firewall = &v1.HostFirewall{
		Allow: []v1.FirewallAllow{{Port: "9100", Protocol: "tcp", From: []string{"10.0.0.0/8", "2001:db8::/32"}}, {Port: "8000-8100", Protocol: "UDP", From: []string{"192.0.2.7"}}},
		Trust: []string{"eth1", "wg*"},
	}
	s := SpecFor(h, nil)
	if len(s.Allow) != 2 || s.Allow[0].Ports != (v1.PortRange{From: 9100, To: 9100}) || s.Allow[0].Protocol != "tcp" || len(s.Allow[0].From) != 2 ||
		s.Allow[1].Ports != (v1.PortRange{From: 8000, To: 8100}) || s.Allow[1].Protocol != "udp" || s.Allow[1].From[0].String() != "192.0.2.7/32" {
		t.Errorf("allow %+v", s.Allow)
	}
	if want := append(slices.Clone(DefaultInside), "eth1", "wg*"); !slices.Equal(s.Inside, want) {
		t.Errorf("inside %v, want %v", s.Inside, want)
	}
}
