package kni

import (
	"net/netip"
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// providerCgroup is a process on the host that isn't its agent: a provider's side.
const providerCgroup = "system.slice/kevaso-provider-juicefs-controller.service"

// A process on the worker itself (a provider's side) reaching a silo's host port on the worker's
// own address: the nat output hook translates it, but the host's address is not let in on its own
// account. It passes only where the port's sources list it, like any other source.
func TestAHostPortIsReachedFromItsOwnHostOnlyWhenItsSourcesListTheHost(t *testing.T) {
	const silo = "10.64.2.2"
	run := func(sources ...string) (nftRuleset, Host) {
		h := host(Silo{Key: "jfs-meta/pg", IP: a(silo), Spec: opens(5432, v1.ServicePort{Sources: sources}, v1.NetworkInternal)})
		return parseNFT(t, Rules(h)), h
	}
	// The host's internal IP, to itself, from a provider's process.
	fromHost := pkt{saddr: a("10.0.0.5"), daddr: a("10.0.0.5"), proto: "tcp", dport: 5432, cgroup: providerCgroup}

	t.Run("listed: reaches it", func(t *testing.T) {
		rs, h := run("10.0.0.5/32", "10.0.0.7/32")
		got, ok := rs.fromHost(t, h, fromHost)
		if !ok || got != netip.MustParseAddrPort(silo+":5432") {
			t.Fatalf("from the host, listed in sources: %v %v, want %s:5432", got, ok, silo)
		}
		// Another listed source, from outside, still comes in through prerouting.
		if got, ok := rs.reaches(t, h, pkt{iif: "eth0", saddr: a("10.0.0.7"), daddr: a("10.0.0.5"), proto: "tcp", dport: 5432}); !ok || got.Addr() != a(silo) {
			t.Fatalf("from a listed peer: %v %v", got, ok)
		}
	})
	t.Run("not listed: refused", func(t *testing.T) {
		rs, h := run("10.0.0.7/32")
		if got, ok := rs.fromHost(t, h, fromHost); ok {
			t.Fatalf("the host reached %v, not being in the port's sources", got)
		}
		if got, ok := rs.reaches(t, h, pkt{iif: "eth0", saddr: a("10.0.0.7"), daddr: a("10.0.0.5"), proto: "tcp", dport: 5432}); !ok || got.Addr() != a(silo) {
			t.Fatalf("from the listed peer: %v %v", got, ok)
		}
	})
	t.Run("no sources: anyone who reaches the address, the host too", func(t *testing.T) {
		rs, h := run()
		if _, ok := rs.fromHost(t, h, fromHost); !ok {
			t.Fatal("a port open to anyone wasn't reached from its own host")
		}
	})
	t.Run("a load balancer's address is not translated from the host", func(t *testing.T) {
		h := host(Silo{Key: "dev/p2p", IP: a(silo), LoadBalancerIP: a("198.51.100.17"), Spec: opens(30303, v1.ServicePort{}, lbWay)})
		rs := parseNFT(t, Rules(h))
		if got, ok := rs.fromHost(t, h, pkt{saddr: a("10.0.0.5"), daddr: a("198.51.100.17"), proto: "tcp", dport: 30303, cgroup: providerCgroup}); ok {
			t.Fatalf("the load balancer's address was translated from the host: %v", got)
		}
	})
}

// The same host, straight to a silo's own address: before, a host process reached any silo on its
// host this way, unchecked (it passes output, never forward, where allowFrom is). A host is never
// an allowFrom source, so it is refused now; the host's own agent (its probes, panes, a VM's SSH)
// still reaches its silos.
func TestTheSameHostReachesItsSilosOnlyAsAllowFromWould(t *testing.T) {
	const silo = "10.64.2.2"
	s := Silo{Key: "jfs-meta/pg", IP: a(silo), Tap: "kvt02", Spec: opens(5432, v1.ServicePort{AllowFrom: []string{"app"}})}
	app := Silo{Key: "jfs-meta/app", IP: a("10.64.2.3"), Tap: "kvt03"}
	h := host(s, app)
	h.All = []Silo{s, app}
	rs := parseNFT(t, Rules(h))
	direct := pkt{saddr: a("10.0.0.5"), daddr: a(silo), proto: "tcp", dport: 5432}

	p := direct
	p.cgroup = providerCgroup
	if _, ok := rs.fromHost(t, h, p); ok {
		t.Fatal("a provider's process on the host reached a silo's own address, the host not being an allowFrom source")
	}
	p.dport = 22 // any port: nothing on the host besides its agent opens a connection to a silo
	if _, ok := rs.fromHost(t, h, p); ok {
		t.Fatal("a host process reached a silo port no service opens")
	}
	p = direct
	p.cgroup = agentCgroup + "/probes" // the agent, or a cgroup below its own
	if _, ok := rs.fromHost(t, h, p); !ok {
		t.Fatal("the host's agent can't reach its silo (probes, panes)")
	}
	// The silo allowFrom lists still reaches it, bridged.
	if !rs.bridged(t, pkt{iif: "kvt03", saddr: a("10.64.2.3"), daddr: a(silo), proto: "tcp", dport: 5432}) {
		t.Fatal("the allowFrom silo no longer reaches it")
	}
}

// An agent whose cgroup isn't known can't be told apart from the host's other processes: nothing
// is refused (that would cut the agent's own probes), and the problem says so.
func TestAHostWhoseAgentIsUnknownSaysSoAndHoldsNothingBack(t *testing.T) {
	h := host(Silo{Key: "dev/a", IP: a("10.64.2.2"), Spec: opens(8080, v1.ServicePort{AllowFrom: []string{"b"}})})
	for _, self := range []string{"", "/", `a"b/c.service`, "system.slice/../x"} {
		h.Self = self
		r, problems := Generate(h)
		if strings.Contains(r, "ct state new drop") || strings.Contains(r, "socket cgroupv2") {
			t.Errorf("Self %q: the host's output is held back:\n%s", self, r)
		}
		if !problemHas(problems, "agent's cgroup isn't known") {
			t.Errorf("Self %q: no problem reported: %+v", self, problems)
		}
	}
	h.Self = "/system.slice/kevasod.service/"
	r, problems := Generate(h)
	has(t, r, `oifname "kvbr0" socket cgroupv2 level 2 "system.slice/kevasod.service" accept`, `oifname "kvbr0" ct state new drop`)
	if problemHas(problems, "agent's cgroup") {
		t.Errorf("a known agent reported: %+v", problems)
	}
}
