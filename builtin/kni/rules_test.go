package kni

import (
	"net/netip"
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

var (
	a = netip.MustParseAddr
)

func p2p() v1.SiloSpec {
	return v1.SiloSpec{
		Ports: []v1.SiloPort{{Name: "p2p", Port: 30303}, {Name: "disc", Port: 30303, Protocol: "UDP"}, {Name: "rpc", Port: 8545}},
		Services: []v1.SiloService{
			service(v1.NetworkExternal, v1.ServicePort{Port: "p2p"}, v1.ServicePort{Port: "disc"}),
			{Name: "rpc", Ports: []v1.ServicePort{{Port: "rpc"}}}},
		Network: v1.SiloNetwork{Egress: v1.Egress{Source: &v1.EgressSource{IP: "eth"}}}}
}

// lbWay is opens' and service's way for a LoadBalancer service.
const lbWay = "loadBalancer"

// service is one service with ports, its way in: "" Internal, internal or external a HostPort on
// the worker's address there, lbWay a LoadBalancer (a provider's balancer).
func service(way string, ports ...v1.ServicePort) v1.SiloService {
	switch way {
	case "":
		return v1.SiloService{Ports: ports}
	case lbWay:
		return v1.SiloService{Type: v1.ServiceLoadBalancer, LoadBalancer: &v1.LoadBalancerSpec{Provider: "linode"}, Ports: ports}
	}
	return v1.SiloService{Type: v1.ServiceHostPort, HostPort: &v1.HostPortSource{Worker: way}, Ports: ports}
}

// opens is a silo that declares one TCP port and opens it as sp says, one service per way (none:
// Internal); with more than one way each service is named after its way.
func opens(number int, sp v1.ServicePort, ways ...string) v1.SiloSpec {
	sp.Port = "web"
	s := v1.SiloSpec{Ports: []v1.SiloPort{{Name: "web", Port: number}}}
	if len(ways) == 0 {
		ways = []string{""}
	}
	for _, w := range ways {
		sv := service(w, sp)
		if len(ways) > 1 {
			sv.Name = "web-" + strings.ToLower(w)
		}
		s.Services = append(s.Services, sv)
	}
	return s
}

// Rule generation per case (design §7.0): a port opens on exactly the addresses it asks for, at
// its as number, from its sources; a declared port nothing opens, or a silo without a service, has
// no rule at all.
func TestOutsideRulesPerCase(t *testing.T) {
	const ip = "10.64.2.2"
	internalOnly := host()
	internalOnly.ExternalIP = netip.Addr{}
	cases := []struct {
		name     string
		h        Host
		spec     v1.SiloSpec
		lb       netip.Addr
		want     []string
		wantNone []string
	}{
		{"external only, as 443", host(), opens(8443, v1.ServicePort{As: 443}, v1.NetworkExternal), netip.Addr{},
			[]string{"ip daddr 198.51.100.10 tcp dport 443 dnat ip to 10.64.2.2:8443",
				`oifname "kvbr0" ip daddr 10.64.2.2 tcp dport 8443 ct original ip daddr 198.51.100.10 ct status dnat accept`},
			[]string{"ip daddr 10.0.0.5", "dport 8443 dnat"}},
		{"internal only", host(), opens(9090, v1.ServicePort{}, v1.NetworkInternal), netip.Addr{},
			[]string{"ip daddr 10.0.0.5 tcp dport 9090 dnat ip to 10.64.2.2:9090"},
			[]string{"ip daddr 198.51.100.10"}},
		{"both", host(), opens(9229, v1.ServicePort{}, v1.NetworkInternal, v1.NetworkExternal), netip.Addr{},
			[]string{"ip daddr 10.0.0.5 tcp dport 9229 dnat ip to 10.64.2.2:9229", "ip daddr 198.51.100.10 tcp dport 9229 dnat ip to 10.64.2.2:9229"}, nil},
		{"external asked, host has none: nothing", internalOnly, opens(443, v1.ServicePort{}, v1.NetworkExternal), netip.Addr{},
			nil, []string{"dnat ip to 10.64.2.2"}},
		{"sources", host(), opens(3000, v1.ServicePort{Sources: []string{"10.0.0.0/24", "192.0.2.7"}}, v1.NetworkInternal), netip.Addr{},
			[]string{`oifname "kvbr0" ip daddr 10.64.2.2 ip saddr { 10.0.0.0/24, 192.0.2.7 } tcp dport 3000 ct original ip daddr 10.0.0.5 ct status dnat accept`}, nil},
		{"allowFrom only: nothing outside", host(), opens(8080, v1.ServicePort{AllowFrom: []string{"worker"}}), netip.Addr{},
			nil, []string{"dnat ip to 10.64.2.2"}},
		{"declared, not opened", host(), v1.SiloSpec{Ports: []v1.SiloPort{{Name: "web", Port: 8080}}, Services: []v1.SiloService{{}}}, netip.Addr{},
			nil, []string{"dport 8080"}},
		{"no service", host(), v1.SiloSpec{Ports: []v1.SiloPort{{Name: "web", Port: 8080}}}, netip.Addr{},
			nil, []string{"dport 8080"}},
		{"load balancer on this host's address, as 30000", host(), opens(30303, v1.ServicePort{As: 30000}, lbWay), a("198.51.100.17"),
			[]string{"ip daddr 198.51.100.17 tcp dport 30000 dnat ip to 10.64.2.2:30303"},
			[]string{"ip daddr 198.51.100.10", "ip daddr 10.0.0.5"}},
		// 5353, not 53: 53 is the platform's DNS, which a host port may not take.
		{"on the host and the load balancer", host(), func() v1.SiloSpec {
			s := opens(5353, v1.ServicePort{}, lbWay, v1.NetworkInternal)
			s.Ports[0].Protocol = "UDP"
			return s
		}(), a("198.51.100.17"),
			[]string{"ip daddr 198.51.100.17 udp dport 5353 dnat ip to 10.64.2.2:5353", "ip daddr 10.0.0.5 udp dport 5353 dnat ip to 10.64.2.2:5353"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := c.h
			h.Local = []Silo{{Key: "dev/api", IP: a(ip), Spec: c.spec, LoadBalancerIP: c.lb}}
			r := Rules(h)
			has(t, r, c.want...)
			hasNot(t, r, c.wantNone...)
		})
	}
}

// A silo-range source is dropped on the way out of the host unless it arrived from the bridge or
// the mesh, whichever interface it would leave on.
func TestSiloSourceFromTheUplinkIsDroppedWhateverTheOutput(t *testing.T) {
	r := Rules(host())
	want := `    ip saddr 10.64.0.0/16 iifname != { "kvbr0", "kevaso0", "kevaso1" } drop`
	if !strings.Contains(r, "\n"+want+"\n") {
		t.Fatalf("missing the drop of a silo-range source from any other interface:\n%s", r)
	}
	if strings.Contains(r, `oifname "kvbr0" `+strings.TrimSpace(want)) {
		t.Fatal("the drop still names the bridge as the only output")
	}
}

// agentCgroup is the test host's own agent (Host.Self).
const agentCgroup = "system.slice/kevasod.service"

func host(local ...Silo) Host {
	return Host{Bridge: "kvbr0", Subnet: netip.MustParsePrefix("10.64.2.0/24"), Gateway: a("10.64.2.1"), InternalIP: a("10.0.0.5"), ExternalIP: a("198.51.100.10"), Local: local,
		Self: agentCgroup}
}

func has(t *testing.T, rules string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(rules, w) {
			t.Errorf("missing %q in:\n%s", w, rules)
		}
	}
}

func hasNot(t *testing.T, rules string, bad ...string) {
	t.Helper()
	for _, w := range bad {
		if strings.Contains(rules, w) {
			t.Errorf("unexpected %q in:\n%s", w, rules)
		}
	}
}

// Example 03's P2P node: TCP+UDP 30303 public on the host's IP, rpc private, outbound from the
// same IP.
func TestHostPortAndSameAsService(t *testing.T) {
	s := Silo{Key: "web3/eth-node", IP: a("10.64.2.2"), Tap: "kvt0011223344", Spec: p2p(), EgressIP: a("198.51.100.10")}
	r := Rules(host(s))
	has(t, r,
		"ip daddr 198.51.100.10 tcp dport 30303 dnat ip to 10.64.2.2:30303",
		"ip daddr 198.51.100.10 udp dport 30303 dnat ip to 10.64.2.2:30303",
		`oifname "kvbr0" ip daddr 10.64.2.2 tcp dport 30303 ct original ip daddr 198.51.100.10 ct status dnat accept`,
		`ip saddr 10.64.2.2 ip daddr != { 10.64.0.0/16, 10.62.0.0/16, 10.63.0.0/16 } oifname != "kvbr0" snat ip to 198.51.100.10`,
		`iifname "kvt0011223344" ip saddr 10.64.2.2 accept`,
		`iifname "kvt0011223344" arp saddr ip 10.64.2.2 accept`,
		"type filter hook prerouting priority filter; policy drop;",
		"ether type arp accept",
		`oifname "kvbr0" drop`, // everything else to silos
	)
	hasNot(t, r, "dport 8545") // rpc stays private
	// SNAT before the general masquerade.
	if strings.Index(r, "snat ip to") > strings.Index(r, "masquerade") {
		t.Error("the silo's SNAT comes after the masquerade and would never match")
	}
}

// Two silos, both 30303, each on its own load-balancer address on this host, in and out.
func TestPoolAddresses(t *testing.T) {
	spec := v1.SiloSpec{Ports: []v1.SiloPort{{Name: "p2p", Port: 30303}, {Name: "disc", Port: 30303, Protocol: "UDP"}},
		Services: []v1.SiloService{service(lbWay, v1.ServicePort{Port: "p2p"}, v1.ServicePort{Port: "disc"})},
		Network:  v1.SiloNetwork{Egress: v1.Egress{Source: &v1.EgressSource{IP: "eth"}}}}
	r := Rules(host(
		Silo{Key: "web3/eth-node-a", IP: a("10.64.2.2"), Spec: spec, LoadBalancerIP: a("198.51.100.17"), EgressIP: a("198.51.100.17")},
		Silo{Key: "web3/eth-node-b", IP: a("10.64.2.3"), Spec: spec, LoadBalancerIP: a("198.51.100.18"), EgressIP: a("198.51.100.18")},
	))
	has(t, r,
		"ip daddr 198.51.100.17 tcp dport 30303 dnat ip to 10.64.2.2:30303",
		"ip daddr 198.51.100.18 tcp dport 30303 dnat ip to 10.64.2.3:30303",
		"ip saddr 10.64.2.2 ip daddr", "snat ip to 198.51.100.17",
		"ip saddr 10.64.2.3 ip daddr", "snat ip to 198.51.100.18",
	)
}

// The address out (design §7.2b), as the host's rules write it from the silo's status: an
// address on this host (an announced shared IP, a host address) sends from itself; behind a
// balancer (node ports) the silo sends from the host's address, and nothing ever sends from the
// balancer's.
func TestEgressCases(t *testing.T) {
	lb := func() v1.SiloSpec {
		s := opens(30303, v1.ServicePort{}, lbWay)
		s.Network.Egress.Source = &v1.EgressSource{IP: "out"}
		return s
	}
	shared := Silo{Key: "web3/shared", IP: a("10.64.2.2"), Spec: lb(), LoadBalancerIP: a("203.0.113.100"), EgressIP: a("203.0.113.100")}
	pooled := Silo{Key: "web3/pooled", IP: a("10.64.2.3"), Spec: lb(), LoadBalancerIP: a("198.51.100.17"), EgressIP: a("198.51.100.17")}
	behind := Silo{Key: "web3/behind", IP: a("10.64.2.4"), Spec: lb(), EgressIP: a("198.51.100.10"),
		NodePorts: []v1.NodePort{{Name: "web", Port: 30303, NodePort: 30000}}, SourceRanges: []string{"192.168.255.0/24"}}
	plain := Silo{Key: "web3/plain", IP: a("10.64.2.5")}
	r := Rules(host(shared, pooled, behind, plain))
	has(t, r,
		"ip saddr 10.64.2.2 ip daddr", "snat ip to 203.0.113.100",
		"ip saddr 10.64.2.3 ip daddr", "snat ip to 198.51.100.17",
		"ip saddr 10.64.2.4 ip daddr", "snat ip to 198.51.100.10",
	)
	for _, l := range strings.Split(r, "\n") {
		if strings.Contains(l, "ip saddr 10.64.2.5 ") && strings.Contains(l, "snat") {
			t.Errorf("a silo with egress.source host gets the host's default, no snat of its own: %s", l)
		}
		if strings.Contains(l, "ip saddr 10.64.2.4 ") && strings.Contains(l, "snat") && !strings.Contains(l, "198.51.100.10") {
			t.Errorf("behind a balancer, out is the host's address: %s", l)
		}
	}
}

// allowFrom: same host (bridged) and across the mesh (routed), port by port; the source must be
// running. An Ingress's path (Paths) opens the same way.
func TestAllowFrom(t *testing.T) {
	api := Silo{Key: "payments/api", IP: a("10.64.2.2"), Spec: v1.SiloSpec{
		Ports: []v1.SiloPort{{Name: "http", Port: 8080}, {Name: "admin", Port: 9090}, {Name: "debug", Port: 9229}},
		Services: []v1.SiloService{{Ports: []v1.ServicePort{
			{Port: "http", AllowFrom: []string{"worker", "research/crawler", "ghost"}},
			{Port: "admin", AllowFrom: []string{"research/crawler"}}, {Port: "debug"}}}},
	}, Paths: map[string][]string{"debug": {"kevaso-system/ingress-public"}}}
	worker := Silo{Key: "payments/worker", IP: a("10.64.2.5")}   // same host
	crawler := Silo{Key: "research/crawler", IP: a("10.64.7.9")} // another host
	h := host(api, worker)
	ingress := Silo{Key: "kevaso-system/ingress-public", IP: a("10.64.4.4")}
	h.All = []Silo{api, worker, crawler, ingress, {Key: "payments/ghost"}} // ghost has no address: not running
	r := Rules(h)
	has(t, r,
		"ip saddr 10.64.2.5 ip daddr 10.64.2.2 tcp dport 8080 accept",                 // worker → http, bridged
		`oifname "kvbr0" ip saddr 10.64.7.9 ip daddr 10.64.2.2 tcp dport 8080 accept`, // crawler → http and admin, routed
		`oifname "kvbr0" ip saddr 10.64.7.9 ip daddr 10.64.2.2 tcp dport 9090 accept`,
		`oifname "kvbr0" ip saddr 10.64.4.4 ip daddr 10.64.2.2 tcp dport 9229 accept`, // the ingress's path
		`iifname "kvt*" oifname "kvt*" drop`,
	)
	hasNot(t, r, "ip saddr 10.64.2.5 ip daddr 10.64.2.2 tcp dport 9090", // worker only got http
		"ip saddr 10.64.4.4 ip daddr 10.64.2.2 tcp dport 8080") // the ingress only its path
	// The bridged rule lives in the bridge table, before its default drop.
	_, bt, _ := strings.Cut(r, "table bridge kevaso {")
	if i, j := strings.Index(bt, "ip saddr 10.64.2.5"), strings.Index(bt, `oifname "kvt*" drop`); i < 0 || i > j {
		t.Error("the same-host allow isn't in the bridge table before its drop")
	}
}

func TestDefaultsAndIsolation(t *testing.T) {
	r := Rules(host(Silo{Key: "dev/plain", IP: a("10.64.2.2")}))
	has(t, r,
		`iifname "kvbr0" ip daddr { 10.62.0.0/16, 10.63.0.0/16 } drop`, // no mesh host addresses
		`iifname "kvbr0" ip daddr 10.64.2.1 udp dport 53 accept`,       // DNS on the gateway
		`iifname "kvbr0" drop`, // nothing else of the host
		"ip saddr 10.64.2.0/24 ip daddr != { 10.64.0.0/16, 10.62.0.0/16, 10.63.0.0/16 } oifname != \"kvbr0\" masquerade",
		"table inet kevaso_nat\ndelete table inet kevaso_nat", // old tables cleaned up
	)
	hasNot(t, r, "dnat ip to", "snat ip to")
	if Rules(host(Silo{Key: "dev/plain", IP: a("10.64.2.2")})) != r {
		t.Error("not deterministic")
	}
}

// Default-deny egress: a silo reaches outside the cluster only what its egress rules open (example 03's
// p2p-anywhere), while other silos over the mesh and replies always pass.
func TestEgressGrants(t *testing.T) {
	parse := func(r v1.EgressRule) v1.ParsedEgress {
		e, err := r.Parse()
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	node := Silo{Key: "web3/eth-node", IP: a("10.64.2.2"), Restricted: true, Egress: []v1.ParsedEgress{
		parse(v1.EgressRule{To: "0.0.0.0/0", Ports: []string{"30303"}, Protocols: []string{"tcp", "udp"}}),
		parse(v1.EgressRule{To: "203.0.113.0/24", Ports: []string{"8000-8100", "9000"}}),
		parse(v1.EgressRule{To: "198.51.100.7"}),
		parse(v1.EgressRule{To: "api.github.com"}), // a name: the gate's job, not a firewall rule
	}}
	plain := Silo{Key: "web3/plain", IP: a("10.64.2.3")}
	r := Rules(host(node, plain))
	_, fwd, _ := strings.Cut(r, "chain forward {")
	fwd, _, _ = strings.Cut(fwd, "\n  }")
	has(t, fwd,
		`iifname "kvbr0" ip saddr 10.64.2.2 ip daddr 0.0.0.0/0 tcp dport 30303 accept`,
		`iifname "kvbr0" ip saddr 10.64.2.2 ip daddr 0.0.0.0/0 udp dport 30303 accept`,
		`iifname "kvbr0" ip saddr 10.64.2.2 ip daddr 203.0.113.0/24 tcp dport { 8000-8100, 9000 } accept`,
		`iifname "kvbr0" ip saddr 10.64.2.2 ip daddr 198.51.100.7/32 meta l4proto tcp accept`,
		`iifname "kvbr0" ct state established,related accept`,
		`iifname "kvbr0" ip daddr 10.64.0.0/16 accept`,
	)
	// plain: no policy selects it, so anything but link-local (the other side's ingress decides).
	has(t, fwd, `iifname "kvbr0" ip saddr 10.64.2.3 ip daddr 169.254.0.0/16 drop`, `iifname "kvbr0" ip saddr 10.64.2.3 accept`)
	hasNot(t, fwd, "10.64.2.3 ip daddr 0.0.0.0", "github")
	// Order: the mesh-host drop first, the default drop last.
	if i, j := strings.Index(fwd, "ip daddr { 10.62.0.0/16, 10.63.0.0/16 } drop"), strings.Index(fwd, "0.0.0.0/0 tcp dport 30303"); i < 0 || i > j {
		t.Error("a grant comes before the mesh-host drop: 0.0.0.0/0 would open the mesh")
	}
	lines := strings.Split(strings.TrimSpace(fwd), "\n")
	if last := strings.TrimSpace(lines[len(lines)-1]); last != `iifname "kvbr0" drop` {
		t.Errorf("forward chain ends with %q, want the default-deny drop", last)
	}
}

// Egress by host name and intercepted secrets: the silo's TLS to outside the cluster goes to the gate.
func TestGateRedirect(t *testing.T) {
	s := Silo{Key: "dev/claude-1", IP: a("10.64.2.2"), GatePorts: []v1.PortRange{{From: 443, To: 443}, {From: 8443, To: 8443}}}
	plain := Silo{Key: "dev/plain", IP: a("10.64.2.3")}
	h := host(s, plain)
	h.GatePort = 15001
	r := Rules(h)
	has(t, r,
		`iifname "kvbr0" ip saddr 10.64.2.2 ip daddr != { 10.64.0.0/16, 10.65.0.0/16, 10.62.0.0/16, 10.63.0.0/16 } tcp dport { 443, 8443 } redirect to :15001`,
		`iifname "kvbr0" ip daddr 10.64.2.1 tcp dport 15001 accept`,
	)
	hasNot(t, r, "ip saddr 10.64.2.3 ip daddr != { 10.64.0.0/16, 10.62.0.0/16, 10.63.0.0/16 } tcp dport")
	// The gate's port opens only on the input chain, before its drop.
	_, in, _ := strings.Cut(r, "chain input {")
	if i, j := strings.Index(in, "dport 15001 accept"), strings.Index(in, `iifname "kvbr0" drop`); i < 0 || i > j {
		t.Error("gate port not accepted before the input drop")
	}
	h.GatePort = 0
	hasNot(t, Rules(h), "redirect", "15001")
}

// A plugin's load balancer (a NodeBalancer) reaches the silo through node ports, from its own
// addresses only; nothing opens on the host's public address.
func TestNodePortRules(t *testing.T) {
	spec := v1.SiloSpec{Ports: []v1.SiloPort{{Name: "web", Port: 80}, {Name: "dns", Port: 53, Protocol: "UDP"}},
		Services: []v1.SiloService{service(lbWay, v1.ServicePort{Port: "web"}, v1.ServicePort{Port: "dns"})}}
	r := Rules(host(Silo{Key: "dev/web", IP: a("10.64.2.5"), Spec: spec,
		NodePorts:    []v1.NodePort{{Name: "web", Port: 80, NodePort: 30000}, {Name: "dns", Port: 53, NodePort: 30001}},
		SourceRanges: []string{"192.168.255.0/24"}}))
	has(t, r,
		"ip saddr 192.168.255.0/24 tcp dport 30000 dnat ip to 10.64.2.5:80",
		"ip saddr 192.168.255.0/24 udp dport 30001 dnat ip to 10.64.2.5:53",
		`oifname "kvbr0" ip daddr 10.64.2.5 ip saddr 192.168.255.0/24 tcp dport 80 ct status dnat accept`)
	hasNot(t, r, "ip daddr 198.51.100.10")
}

func TestServiceRules(t *testing.T) {
	h := host(Silo{Key: "web3/rpc-0", IP: a("10.64.2.2"), Spec: v1.SiloSpec{Ports: []v1.SiloPort{{Name: "rpc", Port: 8545}},
		Services: []v1.SiloService{{Ports: []v1.ServicePort{{Port: "rpc", AllowFrom: []string{"client"}}}}}}})
	h.All = []Silo{{Key: "web3/client", IP: a("10.64.2.9")}}
	h.Local = append(h.Local, Silo{Key: "web3/client", IP: a("10.64.2.9")})
	h.Services = []Service{{Key: "web3/rpc", ClusterIP: a("10.65.0.1"), SourceRanges: []string{"192.168.255.0/24"},
		Ports: []ServicePort{{Proto: "tcp", Port: 8545, NodePort: 32000, Targets: []Target{
			{IP: a("10.64.2.2"), Port: 8545, Local: true}, {IP: a("10.64.3.2"), Port: 8545}}}}}}
	r := Rules(h)
	has(t, r,
		// The virtual IP from this host's silos, to any endpoint, at random.
		`iifname "kvbr0" ip daddr 10.65.0.1 tcp dport 8545 dnat ip to numgen random mod 2 map { 0 : 10.64.2.2 . 8545, 1 : 10.64.3.2 . 8545 }`,
		// The node port from the load balancer: only this host's endpoints (client address kept).
		`ip saddr 192.168.255.0/24 tcp dport 32000 dnat ip to 10.64.2.2:8545`,
		`oifname "kvbr0" ip daddr 10.64.2.2 ip saddr 192.168.255.0/24 tcp dport 8545 ct status dnat accept`,
		// A same-host client reaching it through the virtual IP is routed: allowFrom still decides.
		`oifname "kvbr0" ip saddr 10.64.2.9 ip daddr 10.64.2.2 tcp dport 8545 ct status dnat accept`,
		// …and masqueraded, so the reply comes back through the translation.
		`ip saddr 10.64.2.0/24 ip daddr 10.64.2.0/24 oifname "kvbr0" ct status dnat masquerade`,
	)
	// No endpoints: no rule (a connection is refused rather than sent nowhere).
	h.Services[0].Ports[0].Targets = nil
	hasNot(t, Rules(h), "10.65.0.1")
}

// The local endpoint (ADR 0009): only the silos that have one reach it, only from the bridge; and
// the anti-spoofing rules sit where frames for the host itself pass too, so the source address
// the endpoint goes by is the silo's own.
func TestLocalEndpoint(t *testing.T) {
	h := host(
		Silo{Key: "web3/node", IP: a("10.64.2.2"), Tap: "kvt0011223344", Endpoint: true},
		Silo{Key: "web3/plain", IP: a("10.64.2.3"), Tap: "kvt5566778899"},
	)
	h.Endpoint = a("169.254.42.1")
	r := Rules(h)
	has(t, r,
		`iifname != "kvbr0" ip daddr 169.254.42.1 drop`,
		`iifname "kvbr0" ip saddr 10.64.2.2 ip daddr 169.254.42.1 tcp dport 80 accept`,
	)
	hasNot(t, r, "ip saddr 10.64.2.3 ip daddr 169.254.42.1")
	_, in, _ := strings.Cut(r, "chain input {")
	if i, j := strings.Index(in, "169.254.42.1 tcp dport 80 accept"), strings.Index(in, `iifname "kvbr0" drop`); i < 0 || i > j {
		t.Error("the endpoint's accept isn't before the input chain's drop")
	}
	_, bt, _ := strings.Cut(r, "table bridge kevaso {")
	pre, _, _ := strings.Cut(bt, "chain forward {")
	if !strings.Contains(pre, "type filter hook prerouting priority filter; policy drop;") || !strings.Contains(pre, `iifname "kvt0011223344" ip saddr 10.64.2.2 accept`) ||
		!strings.Contains(pre, `iifname "kvt5566778899" arp saddr ip 10.64.2.3 accept`) {
		t.Errorf("anti-spoofing isn't in the bridge's prerouting hook:\n%s", bt)
	}
	if hasEP := Rules(host(Silo{Key: "web3/node", IP: a("10.64.2.2"), Endpoint: true})); strings.Contains(hasEP, "tcp dport 80") {
		t.Error("an endpoint rule on a host without the endpoint")
	}
}

// The firewall's silo, service and mesh ranges are the network model's (KevasoRanges).
func TestFirewallRangesMatchTheNetworkModel(t *testing.T) {
	got := []string{"10.62.0.0/16", "10.63.0.0/16", silosAll, servicesAll}
	if len(got) != len(v1.KevasoRanges) {
		t.Fatalf("firewall %v, network model %v", got, v1.KevasoRanges)
	}
	for i := range got {
		if got[i] != v1.KevasoRanges[i] {
			t.Errorf("firewall %s, network model %s", got[i], v1.KevasoRanges[i])
		}
	}
	if meshHosts != "{ "+v1.KevasoRanges[0]+", "+v1.KevasoRanges[1]+" }" {
		t.Fatalf("mesh hosts %s", meshHosts)
	}
	if servicesAll != v1.ServiceCIDR {
		t.Fatalf("services %s, ServiceCIDR %s", servicesAll, v1.ServiceCIDR)
	}
}
