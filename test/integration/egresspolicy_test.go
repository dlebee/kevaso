package integration

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kni"
	"kevaso.com/core/internal/worker"
)

// Egress through the API and the worker's rules (design §7.1): a silo no EgressPolicy selects
// reaches anything outside; once policies select it, only the union of what they open; a policy
// gone, it reaches anything again.
func TestEgressPolicyRestrictsTheSilosItSelects(t *testing.T) {
	r := newModelRig(t)
	mk := func(name, app string) {
		t.Helper()
		s := &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "shop", Labels: map[string]string{"app": app}},
			Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "docker.io/library/nginx:1.27"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "256Mi"}},
				Placement: v1.Placement{HostSelector: map[string]string{"site": "lan"}}}}
		if err := r.admin.Create(r.ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	mk("free", "free")
	mk("locked", "locked")
	var lan v1.Host
	r.eventually("lan-1's silo subnet", func() (bool, string) {
		_ = r.admin.Get(r.ctx, "Host", "", "lan-1", &lan)
		return lan.Status.Network.SiloSubnet != "", fmt.Sprintf("%+v", lan.Status.Network)
	})
	first := netip.MustParsePrefix(lan.Status.Network.SiloSubnet).Addr().Next().Next()
	freeIP, lockedIP := first.String(), first.Next().String()
	r.running("free", freeIP)
	r.running("locked", lockedIP)

	rules := func() string {
		t.Helper()
		silos, hosts, _ := r.all()
		var me *v1.Host
		for _, h := range hosts {
			if h.Name == "lan-1" {
				me = h
			}
		}
		var policies []*v1.EgressPolicy
		l, err := r.admin.List(r.ctx, "EgressPolicy", "")
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range l.Items {
			if o, _, err := v1.Decode(raw); err == nil {
				policies = append(policies, o.(*v1.EgressPolicy))
			}
		}
		return kni.Rules(worker.NetworkView("lan-1", me, silos, policies, nil))
	}
	anything := func(ip string) string { return `iifname "kvbr0" ip saddr ` + ip + " accept" } // from the bridge: its egress
	check := func(when string, want, not []string) {
		t.Helper()
		text := rules()
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("%s: no %q in the rules", when, w)
			}
		}
		for _, n := range not {
			if strings.Contains(text, n) {
				t.Errorf("%s: %q in the rules", when, n)
			}
		}
	}

	check("no policy", []string{anything(freeIP), anything(lockedIP)}, nil)

	web := egressPolicy("web", "shop", map[string]string{"app": "locked"}, v1.EgressRule{To: "203.0.113.0/24", Ports: []string{"443"}})
	if err := r.admin.Create(r.ctx, web); err != nil {
		t.Fatal(err)
	}
	toWeb := func(ip string) string { return "ip saddr " + ip + " ip daddr 203.0.113.0/24 tcp dport 443 accept" }
	toDNS := func(ip string) string { return "ip saddr " + ip + " ip daddr 198.51.100.7/32 udp dport 53 accept" }
	check("a policy selecting locked", []string{anything(freeIP), toWeb(lockedIP)}, []string{anything(lockedIP), toWeb(freeIP)})

	dns := egressPolicy("dns", "shop", nil, v1.EgressRule{To: "198.51.100.7/32", Ports: []string{"53"}, Protocols: []string{"udp"}})
	if err := r.admin.Create(r.ctx, dns); err != nil {
		t.Fatal(err)
	}
	check("a second policy selecting every silo", []string{toDNS(freeIP), toDNS(lockedIP), toWeb(lockedIP)},
		[]string{anything(freeIP), anything(lockedIP), toWeb(freeIP)})

	for _, n := range []string{"web", "dns"} {
		if err := r.admin.Delete(r.ctx, "EgressPolicy", "shop", n); err != nil {
			t.Fatal(err)
		}
	}
	check("the policies gone", []string{anything(freeIP), anything(lockedIP)}, []string{toWeb(lockedIP), toDNS(freeIP)})
}
