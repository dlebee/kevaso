package worker

import (
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

func TestNetworkView(t *testing.T) {
	h := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: "metal-1"}, Spec: v1.HostSpec{InternalIP: "10.0.0.5", ExternalIP: "198.51.100.10"}}
	mk := func(name, host, addr string, f func(*v1.Silo)) *v1.Silo {
		s := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "web3", UID: "u-" + name}}
		s.Status.Host, s.Status.SiloIP = host, addr
		if f != nil {
			f(s)
		}
		return s
	}
	node := mk("eth-node", "metal-1", "10.64.0.2", func(s *v1.Silo) {
		s.Spec.Ports = []v1.SiloPort{{Name: "p2p", Port: 30303}}
		s.Spec.Services = []v1.SiloService{{Type: v1.ServiceHostPort, HostPort: &v1.HostPortSource{IP: "eth"}, Ports: []v1.ServicePort{{Port: "p2p"}}}}
		s.Spec.Network.Egress.Source = &v1.EgressSource{IP: "eth"}
		s.Status.Service = v1.SiloServiceStatus{EgressIP: "198.51.100.10"}
	})
	plain := mk("plain", "metal-1", "10.64.0.3", func(s *v1.Silo) { s.Status.Service.EgressIP = "198.51.100.10" })
	pooled := mk("pooled", "metal-1", "10.64.0.4", func(s *v1.Silo) {
		s.Status.Service.HostAddresses = []string{"198.51.100.17"}
		s.Status.Service.LoadBalancerIP = "198.51.100.17"
	})
	elsewhere := mk("far", "metal-2", "10.64.9.2", nil)
	pending := mk("pending", "", "", nil)
	node.Labels = map[string]string{"app": "eth"}
	pols := []*v1.EgressPolicy{
		{ObjectMeta: meta.ObjectMeta{Name: "p2p-anywhere", Namespace: "web3"}, Spec: v1.EgressPolicySpec{SiloSelector: map[string]string{"app": "eth"},
			Egress: []v1.EgressRule{{To: "0.0.0.0/0", Ports: []string{"30303"}, Protocols: []string{"tcp", "udp"}}}}},
		{ObjectMeta: meta.ObjectMeta{Name: "p2p-anywhere", Namespace: "other"}, Spec: v1.EgressPolicySpec{Egress: []v1.EgressRule{{To: "10.0.0.0/8"}}}},
	}
	v := NetworkView("metal-1", h, []*v1.Silo{node, plain, pooled, elsewhere, pending}, pols, map[string]map[string][]string{"web3/eth-node": {"p2p": {"web3/far"}}})
	if len(v.Local) != 3 || len(v.All) != 4 || v.ExternalIP.String() != "198.51.100.10" || v.InternalIP.String() != "10.0.0.5" {
		t.Fatalf("view %+v", v)
	}
	for _, s := range v.Local {
		if !strings.HasPrefix(s.Tap, "kvt") {
			t.Errorf("%s has no tap", s.Key)
		}
		switch s.Key {
		case "web3/eth-node":
			if s.LoadBalancerIP.IsValid() || s.EgressIP.IsValid() || len(s.Paths["p2p"]) != 1 { // its IP's address comes with WithIPs
				t.Errorf("eth-node %+v", s)
			}
			if !s.Restricted || len(s.Egress) != 1 || s.Egress[0].Prefix.String() != "0.0.0.0/0" { // its namespace's policy only
				t.Errorf("eth-node egress %v %+v", s.Restricted, s.Egress)
			}
		case "web3/pooled":
			if s.LoadBalancerIP.String() != "198.51.100.17" {
				t.Errorf("pooled load-balancer address %v", s.LoadBalancerIP)
			}
		case "web3/plain":
			if s.EgressIP.IsValid() { // source host: the masquerade does it
				t.Errorf("plain got an SNAT address")
			}
			if s.Restricted || len(s.Egress) != 0 { // no policy selects it: anything outside
				t.Errorf("plain egress %v %+v", s.Restricted, s.Egress)
			}
		}
	}
	if got := PoolAddresses("metal-1", []*v1.Silo{node, pooled, elsewhere}); len(got) != 1 || got[0] != "198.51.100.17" {
		t.Fatalf("pool addresses %v", got)
	}
}

func TestWithIngressPaths(t *testing.T) {
	api := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "api", Namespace: "payments"}, Spec: v1.SiloSpec{
		Ports:    []v1.SiloPort{{Name: "http", Port: 8080}},
		Services: []v1.SiloService{{Ports: []v1.ServicePort{{Port: "http", AllowFrom: []string{"worker"}}}}}}}
	other := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "other", Namespace: "payments"}, Spec: v1.SiloSpec{
		Ports:    []v1.SiloPort{{Name: "http", Port: 8080}},
		Services: []v1.SiloService{{Ports: []v1.ServicePort{{Port: "http"}}}}}}
	class := &v1.IngressClass{ObjectMeta: meta.ObjectMeta{Name: "public"}, Spec: v1.IngressClassSpec{Controller: v1.IngressController{Driver: "nginx", Silo: "ingress-public", Namespace: "kevaso-system"}}}
	ing := &v1.Ingress{ObjectMeta: meta.ObjectMeta{Name: "api", Namespace: "payments"}, Spec: v1.IngressSpec{IngressClass: "public",
		Rules: []v1.IngressRule{{Path: "/", Service: v1.IngressTarget{Name: "api", Port: "http"}}}}}
	stray := &v1.Ingress{ObjectMeta: meta.ObjectMeta{Name: "x", Namespace: "payments"}, Spec: v1.IngressSpec{IngressClass: "missing",
		Rules: []v1.IngressRule{{Service: v1.IngressTarget{Name: "other", Port: "http"}}}}}
	ctl := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "ingress-public", Namespace: "kevaso-system"}}
	got := WithIngressPaths([]*v1.Silo{api, other, ctl}, nil, []*v1.Ingress{ing, stray}, []*v1.IngressClass{class})
	if p := got["payments/api"]["http"]; len(p) != 1 || p[0] != "kevaso-system/ingress-public" {
		t.Fatalf("api paths %+v", got)
	}
	if len(api.Spec.Services[0].Ports[0].AllowFrom) != 1 {
		t.Fatal("the silo given was changed")
	}
	if len(got["payments/other"]) != 0 {
		t.Fatal("an Ingress of a class that doesn't exist opened a path")
	}
	// A SiloSet runs the controller: every one of its silos gets the path.
	class.Spec.Controller = v1.IngressController{Driver: "nginx", SiloSet: "edge", Namespace: "kevaso-system"}
	e0 := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "edge-0", Namespace: "kevaso-system", Labels: map[string]string{v1.LabelSiloSet: "edge"}}}
	e1 := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "edge-1", Namespace: "kevaso-system", Labels: map[string]string{v1.LabelSiloSet: "edge"}}}
	got = WithIngressPaths([]*v1.Silo{api, e0, e1, ctl}, nil, []*v1.Ingress{ing}, []*v1.IngressClass{class})
	if p := got["payments/api"]["http"]; len(p) != 2 || p[0] != "kevaso-system/edge-0" || p[1] != "kevaso-system/edge-1" {
		t.Fatalf("a SiloSet's silos: %+v", got)
	}
}

// Addresses a silo's status asks this host to hold go on its interfaces only as IPv4 /32s or
// global IPv6 /128s (marked as Kevaso's, so they are taken off again): a malformed, link-local or
// unique local one (a plugin's answer, K-045) is never added. Announced ones (the loopback, for a
// provider's BGP) stay IPv4 only.
func TestPoolAndAnnouncedAddresses(t *testing.T) {
	s := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "x", Namespace: "dev"}}
	s.Status.Host = "hv1"
	s.Status.Service.HostAddresses = []string{"198.51.100.17", "2001:db8::17", "::", "0.0.0.0", "198.51.100.18/24", "1.2.3.4 dev lo", "169.254.1.1", "fe80::1", "fd00::5"}
	s.Status.Service.Announce, s.Status.Service.LoadBalancerIP = true, "2001:db8::18"
	if got := PoolAddresses("hv1", []*v1.Silo{s}); len(got) != 2 || got[0] != "198.51.100.17" || got[1] != "2001:db8::17" {
		t.Errorf("pool addresses %v", got)
	}
	if got := AnnouncedAddresses("hv1", []*v1.Silo{s}); len(got) != 0 {
		t.Errorf("announced %v", got)
	}
	s.Status.Service.LoadBalancerIP = "198.51.100.19"
	if got := AnnouncedAddresses("hv1", []*v1.Silo{s}); len(got) != 1 || got[0] != "198.51.100.19" {
		t.Errorf("announced %v", got)
	}
}

func TestNetworkViewCarriesAHostPortRefusalAndTheHostsOwnListeners(t *testing.T) {
	h := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: "metal-1", Annotations: map[string]string{v1.AnnotationSSH: "root@10.0.0.5:2222"}},
		Spec: v1.HostSpec{InternalIP: "10.0.0.5", Network: v1.HostNetwork{ListenPort: 51822}}}
	refused := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "a", Namespace: "web3"}}
	refused.Status.Host, refused.Status.SiloIP = "metal-1", "10.64.0.2"
	refused.Status.Conditions = []meta.Condition{{Type: "HostPorts", Status: meta.ConditionFalse}}
	open := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "b", Namespace: "web3"}}
	open.Status.Host, open.Status.SiloIP = "metal-1", "10.64.0.3"
	view := NetworkView("metal-1", h, []*v1.Silo{refused, open}, nil, nil)
	if len(view.Local) != 2 || !view.Local[0].HostPortsRefused || view.Local[1].HostPortsRefused {
		t.Fatalf("HostPorts false is the only silo with no host-port rules: %+v", view.Local)
	}
	if view.Reserved[2222] != "the SSH port" || view.Reserved[51822] != "the mesh" {
		t.Fatalf("this host's listeners: %+v", view.Reserved)
	}
	if _, ok := view.Reserved[22]; ok {
		t.Fatalf("22 is in the fixed set: %+v", view.Reserved)
	}
	if v1.ReservedHostPort(GatePort) == "" {
		t.Fatal("the egress gate's port is not reserved")
	}
}
