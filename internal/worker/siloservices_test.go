package worker

import (
	"fmt"
	"reflect"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kni"
	"kevaso.com/core/internal/names"
)

// The Services a silo's services show as change nothing a worker does: the same cluster with and
// without them gives byte-identical firewall rules, the same DNS answer for every name, the same
// ingress paths and the same cluster addresses. Routing comes from the silos alone.
func TestASilosServicesChangeNoRuleOrName(t *testing.T) {
	host := &v1.Host{ObjectMeta: meta.ObjectMeta{Name: "w2"}, Spec: v1.HostSpec{ExternalIP: "198.51.100.10", ExternalIPv6: "2001:db8:e::10"}}
	host.Status.Network.SiloSubnet, host.Status.Network.SiloSubnetIPv6, host.Status.Network.MeshIP = "10.64.3.0/24", "fd00:aa:bb:3::/64", "10.63.0.3"
	running := func(s *v1.Silo, ip string) *v1.Silo {
		s.Status.Host, s.Status.SiloIP, s.Status.Phase = "w2", ip, "Running"
		return s
	}
	game := running(&v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "game", Namespace: "play", UID: "u-game", Labels: map[string]string{"app": "game"}},
		Spec: v1.SiloSpec{Ports: []v1.SiloPort{{Name: "web", Port: 8000}, {Name: "api", Port: 8080}, {Name: "enet1", Port: 7777, Protocol: "UDP"}, {Name: "enet2", Port: 7778, Protocol: "UDP"}},
			Services: []v1.SiloService{
				{Name: "web", Ports: []v1.ServicePort{{Port: "web"}}},
				{Name: "api", Ports: []v1.ServicePort{{Port: "api", AllowFrom: []string{"tools"}}}},
				{Name: "game", Type: v1.ServiceHostPort, Ports: []v1.ServicePort{{Port: "enet1"}, {Port: "enet2"}}},
				{Name: "edge", Type: v1.ServiceHostPort, Ports: []v1.ServicePort{{Port: "web", As: 8443}}},
			}}}, "10.64.3.2")
	tools := running(&v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "tools", Namespace: "play", UID: "u-tools"},
		Spec: v1.SiloSpec{Ports: []v1.SiloPort{{Name: "ssh", Port: 22}}, Services: []v1.SiloService{{Ports: []v1.ServicePort{{Port: "ssh"}}}}}}, "10.64.3.3")
	proxy := running(&v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "ingress-public", Namespace: v1.SystemNamespace, UID: "u-ing"},
		Spec: v1.SiloSpec{Ports: []v1.SiloPort{{Name: "http", Port: 80}, {Name: "https", Port: 443}},
			Services: []v1.SiloService{{Type: v1.ServiceHostPort, Ports: []v1.ServicePort{{Port: "http"}, {Port: "https"}}}}}}, "10.64.3.4")
	// A standalone Service in the same cluster, with its own virtual IP and endpoint: it still routes.
	pool := &v1.Service{ObjectMeta: meta.ObjectMeta{Name: "pool", Namespace: "play", UID: "u-pool"},
		Spec:   v1.ServiceSpec{Selector: map[string]string{"app": "game"}, Ports: []v1.ServicePortSpec{{Name: "api", Port: 80, TargetPort: "api"}}},
		Status: v1.ServiceStatus{ClusterIP: "10.65.0.9", Endpoints: []v1.ServiceEndpoint{{Silo: "game", Host: "w2", SiloIP: "10.64.3.2", Ports: []v1.NodePort{{Name: "api", Port: 80, NodePort: 8080}}}}}}
	class := &v1.IngressClass{ObjectMeta: meta.ObjectMeta{Name: "public"},
		Spec: v1.IngressClassSpec{Controller: v1.IngressController{Driver: "nginx", Namespace: v1.SystemNamespace, Silo: "ingress-public"}, Public: true}}
	ing := &v1.Ingress{ObjectMeta: meta.ObjectMeta{Name: "site", Namespace: "play"},
		Spec: v1.IngressSpec{IngressClass: "public", Hosts: []string{"example.com"}, Rules: []v1.IngressRule{
			{Path: "/", Service: v1.IngressTarget{Name: "web", Port: "web"}},
			{Path: "/v1", Service: v1.IngressTarget{Name: "api", Port: "api"}},
		}}}

	base := map[string][]meta.Object{"Host": {host}, "Silo": {game, tools, proxy}, "Service": {pool}, "Ingress": {ing}, "IngressClass": {class}}
	with := map[string][]meta.Object{}
	for k, l := range base {
		with[k] = append([]meta.Object(nil), l...)
	}
	for _, s := range []*v1.Silo{game, tools, proxy} {
		for _, sv := range v1.SiloServiceObjects(s) {
			sv.Status = v1.ServiceStatus{Name: sv.Name + "." + sv.Namespace + ".kevaso",
				Endpoints: []v1.ServiceEndpoint{{Silo: s.Name, Host: s.Status.Host, SiloIP: s.Status.SiloIP}}}
			with["Service"] = append(with["Service"], sv)
		}
	}
	if len(with["Service"]) < 6 {
		t.Fatalf("only %d Services: the silos' weren't added", len(with["Service"]))
	}

	type seen struct {
		rules string
		dns   map[string]string
		paths map[string]map[string][]string
		addrs string
	}
	look := func(m map[string][]meta.Object) seen {
		st := stateOf(m)
		me := st.me("w2")
		view := NetworkView("w2", me, st.silos, st.policies, WithIngressPaths(st.silos, st.svcs, st.ings, st.classes))
		view.Services = ServiceView("w2", st.svcs)
		view = WithIPs(view, "w2", me, st.silos, st.ips)
		view.Self = "system.slice/kevasod.service"
		rules, problems := kni.Generate(view)
		if len(problems) > 0 {
			t.Fatalf("problems: %v", problems)
		}
		dns := map[string]string{}
		for _, n := range []string{"web", "api", "game", "edge", "tools", "pool", "ingress-public"} {
			for _, ns := range []string{"play", v1.SystemNamespace} {
				for _, from := range []names.Asker{names.FromSilo, names.FromHost, names.FromOutside} {
					for _, net := range []string{"", ".mesh", ".internal", ".external"} {
						q := names.Question{Name: n + "." + ns + net + ".kevaso", From: from, Namespace: "play"}
						a := names.Resolve(q, st.names())
						dns[fmt.Sprint(q)] = fmt.Sprint(a)
					}
				}
			}
		}
		return seen{rules: rules, dns: dns, paths: WithIngressPaths(st.silos, st.svcs, st.ings, st.classes),
			addrs: fmt.Sprint(ClusterAddresses(nil, st.hosts, st.silos, st.svcs))}
	}
	without, withThem := look(base), look(with)
	if withThem.rules != without.rules {
		t.Fatalf("the silos' Services changed the rules:\n--- without\n%s\n--- with\n%s", without.rules, withThem.rules)
	}
	if !reflect.DeepEqual(withThem.dns, without.dns) {
		for q, a := range without.dns {
			if withThem.dns[q] != a {
				t.Errorf("%s: %s without them, %s with them", q, a, withThem.dns[q])
			}
		}
		t.FailNow()
	}
	if !reflect.DeepEqual(withThem.paths, without.paths) || withThem.addrs != without.addrs {
		t.Fatalf("ingress paths or cluster addresses changed: %v / %v, %s / %s", without.paths, withThem.paths, without.addrs, withThem.addrs)
	}
	// And the standalone Service still routes: its virtual IP is in the rules.
	if !contains(without.rules, "10.65.0.9") {
		t.Fatal("the standalone Service's virtual IP isn't in the rules: the test doesn't exercise Services")
	}
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
