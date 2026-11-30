package kni

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// A host port answers on the host's internal and/or external IP only, as its service port asks
// (design §7.0): never on Kevaso's mesh or silo ranges, and only for traffic to those addresses,
// so a local silo's own connection to the same port elsewhere isn't caught.
func TestHostPortOnTheHostsIPs(t *testing.T) {
	spec := func(networks ...string) v1.SiloSpec {
		s := v1.SiloSpec{Ports: []v1.SiloPort{{Name: "p2p", Port: 30303}}}
		for _, n := range networks {
			sv := service(n, v1.ServicePort{Port: "p2p"})
			sv.Name = "p2p-" + n
			s.Services = append(s.Services, sv)
		}
		return s
	}
	node := Silo{Key: "web3/node", IP: a("10.64.2.2"), Spec: spec(v1.NetworkInternal, v1.NetworkExternal)}
	client := Silo{Key: "web3/client", IP: a("10.64.2.3"), Spec: v1.SiloSpec{}}
	r := Rules(host(node, client))
	rs := parseNFT(t, r)
	dnatIn := func(chain string) []string {
		var dnat []string
		for _, rule := range rs.chains[chain] {
			l := strings.Join(rule, " ")
			if strings.Contains(l, "dport 30303") && strings.Contains(l, "dnat ip to") {
				dnat = append(dnat, l)
			}
		}
		return dnat
	}
	want := []string{"ip daddr 10.0.0.5 tcp dport 30303 dnat ip to 10.64.2.2:30303", "ip daddr 198.51.100.10 tcp dport 30303 dnat ip to 10.64.2.2:30303"}
	// Arriving (prerouting), and from the host itself (hostnat: the port has no sources, so anyone
	// who reaches the address, the host too).
	for _, chain := range []string{"inet prerouting", "inet hostnat"} {
		if dnat := dnatIn(chain); strings.Join(dnat, "\n") != strings.Join(want, "\n") {
			t.Fatalf("the host port's DNAT in %s:\n%s\nwant\n%s", chain, strings.Join(dnat, "\n"), strings.Join(want, "\n"))
		}
	}
	// Every rule taking port 30303 matches on its destination being the host's own: a connection
	// from the client silo to 30303 on some other machine goes out untouched.
	for _, l := range strings.Split(r, "\n") {
		if strings.Contains(l, "dport 30303") && (strings.Contains(l, "dnat") && !strings.Contains(l, "ct status dnat") || strings.Contains(l, "redirect")) &&
			!strings.Contains(l, "ip daddr 10.0.0.5 ") && !strings.Contains(l, "ip daddr 198.51.100.10 ") {
			t.Errorf("a rule on 30303 without the host's own destination: %s", l)
		}
	}
	// One network: only that address. (worker-ip is gone: hostPort external is its equivalent.)
	ext := Rules(host(Silo{Key: "web3/e", IP: a("10.64.2.4"), Spec: spec(v1.NetworkExternal)}))
	has(t, ext, "ip daddr 198.51.100.10 tcp dport 30303 dnat ip to 10.64.2.4:30303")
	hasNot(t, ext, "10.0.0.5 tcp dport 30303")
	in := Rules(host(Silo{Key: "web3/i", IP: a("10.64.2.6"), Spec: spec(v1.NetworkInternal)}))
	has(t, in, "ip daddr 10.0.0.5 tcp dport 30303 dnat ip to 10.64.2.6:30303")
	hasNot(t, in, "198.51.100.10 tcp dport 30303")
	// A load-balancer address on this host: on that address only.
	pool := v1.SiloSpec{Ports: []v1.SiloPort{{Name: "p2p", Port: 30303}}, Services: []v1.SiloService{service(lbWay, v1.ServicePort{Port: "p2p"})}}
	pr := Rules(host(Silo{Key: "web3/p", IP: a("10.64.2.5"), Spec: pool, LoadBalancerIP: a("192.168.1.50")}))
	has(t, pr, "ip daddr 192.168.1.50 tcp dport 30303 dnat ip to 10.64.2.5:30303")
	hasNot(t, pr, "10.0.0.5 tcp dport 30303", "198.51.100.10 tcp dport 30303")
}
