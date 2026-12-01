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
	conflict, w1.Spec.Firewall = "", v1.FirewallOff
	if st, reason, _ := a.keep(ctx, w1, hosts); st != meta.ConditionFalse || reason != "Off" || removed != 1 {
		t.Fatalf("off: %v %s %d", st, reason, removed)
	}
	if _, err := os.Stat(filepath.Join(dir, KeptFile(d))); !os.IsNotExist(err) {
		t.Fatal("rules kept for a host turned off")
	}
	w1.Spec.Firewall = v1.FirewallOn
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
	return fmt.Sprintf("ssh=%v mesh=%v peers=%v system=%v", s.SSHPorts, s.MeshPorts, s.MeshPeers, s.SystemNode), nil
}
func (d *fakeDriver) Load(_ context.Context, r string) error { return d.load(r) }
func (d *fakeDriver) Remove(context.Context) error           { d.remove(); return nil }
func (d *fakeDriver) Conflicts(context.Context) (string, error) {
	return d.conflicts(), nil
}

// The one switch: on unless the Host says firewall: off.
func TestOn(t *testing.T) {
	for v, want := range map[string]bool{"": true, v1.FirewallOn: true, v1.FirewallOff: false} {
		h := host("h", "10.0.0.1", "", false, false)
		h.Spec.Firewall = v
		if On(h) != want {
			t.Errorf("%q: %v", v, On(h))
		}
	}
}
