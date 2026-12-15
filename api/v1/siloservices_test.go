package v1

import (
	"testing"

	"kevaso.com/core/api/meta"
)

// A silo's services become one Service each: named as the service (or after the silo), owned by
// and labelled with the silo, each port named after the declared port it opens, numbered as the
// world sees it (as on HostPort and LoadBalancer, the declared number on Internal), with its
// protocol. They select nothing.
func TestSiloServiceObjects(t *testing.T) {
	s := &Silo{ObjectMeta: meta.ObjectMeta{Name: "game", Namespace: "play", UID: "u1"}, Spec: SiloSpec{
		Ports: []SiloPort{{Name: "web", Port: 8000}, {Name: "enet1", Port: 7777, Protocol: "UDP"}, {Name: "api", Port: 8080}},
		Services: []SiloService{
			{Name: "web", Ports: []ServicePort{{Port: "web"}}},                          // Internal
			{Name: "udp", Type: ServiceHostPort, Ports: []ServicePort{{Port: "enet1"}}}, // { worker: external }
			{Type: ServiceLoadBalancer, LoadBalancer: &LoadBalancerSpec{Provider: "cloud"}, // unnamed: the silo's name
				Ports: []ServicePort{{Port: "api", As: 443}}, Annotations: map[string]string{"cloud/x": "y"}},
		}}}
	got := SiloServiceObjects(s)
	if len(got) != 3 {
		t.Fatalf("%d services, want 3", len(got))
	}
	for _, g := range got {
		if g.Namespace != "play" || g.Spec.Silo != "game" || g.Labels[LabelSilo] != "game" || len(g.Spec.Selector) != 0 || !g.OfSilo() {
			t.Fatalf("%s: not the silo's: %+v %+v", g.Name, g.ObjectMeta, g.Spec)
		}
		if r := g.OwnerReferences; len(r) != 1 || r[0].Kind != "Silo" || r[0].Name != "game" || r[0].UID != "u1" || !r[0].Controller {
			t.Fatalf("%s: owner %+v", g.Name, r)
		}
	}
	web, udp, lb := got[0], got[1], got[2]
	if web.Name != "web" || web.Spec.Type != ServiceInternal || web.Spec.Ports[0] != (ServicePortSpec{Name: "web", Port: 8000, TargetPort: "web"}) || web.Spec.HostPort != nil {
		t.Fatalf("web: %+v", web.Spec)
	}
	if udp.Name != "udp" || udp.Spec.Type != ServiceHostPort || udp.Spec.HostPort == nil || udp.Spec.HostPort.Worker != NetworkExternal ||
		udp.Spec.Ports[0] != (ServicePortSpec{Name: "enet1", Port: 7777, TargetPort: "enet1", Protocol: "UDP"}) {
		t.Fatalf("udp: %+v %+v", udp.Spec, udp.Spec.HostPort)
	}
	if lb.Name != "game" || lb.Spec.Type != ServiceLoadBalancer || lb.Spec.LoadBalancer.Provider != "cloud" || lb.Spec.Ports[0].Port != 443 || lb.Annotations["cloud/x"] != "y" {
		t.Fatalf("lb: %+v %+v", lb.ObjectMeta, lb.Spec)
	}
	// Changing the copy changes nothing of the silo's.
	lb.Spec.LoadBalancer.Provider, lb.Annotations["cloud/x"] = "other", "z"
	if s.Spec.Services[2].LoadBalancer.Provider != "cloud" || s.Spec.Services[2].Annotations["cloud/x"] != "y" {
		t.Fatal("the Service shares memory with its silo")
	}
	if n := len(Standalone(append(got, &Service{ObjectMeta: meta.ObjectMeta{Name: "x"}}))); n != 1 {
		t.Fatalf("Standalone kept %d, want only the standalone one", n)
	}
	if SiloServiceObjects(&Silo{ObjectMeta: meta.ObjectMeta{Name: "quiet"}}) != nil {
		t.Fatal("a silo with no service got Services")
	}
}
