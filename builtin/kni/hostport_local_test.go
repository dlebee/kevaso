package kni

import (
	"net/netip"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// A process on the worker itself (a provider's side) reaching a silo's host port on the worker's
// own address: the nat output hook translates it, but the host's address is not let in on its own
// account. It passes only where the port's sources list it, like any other source.
func TestAHostPortIsReachedFromItsOwnHostOnlyWhenItsSourcesListTheHost(t *testing.T) {
	const silo = "10.64.2.2"
	run := func(sources ...string) (nftRuleset, Host) {
		h := host(Silo{Key: "jfs-meta/pg", IP: a(silo), Spec: opens(5432, v1.ServicePort{Sources: sources}, v1.NetworkInternal)})
		return parseNFT(t, Rules(h)), h
	}
	fromHost := pkt{saddr: a("10.0.0.5"), daddr: a("10.0.0.5"), proto: "tcp", dport: 5432} // the host's internal IP, to itself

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
		if got, ok := rs.fromHost(t, h, pkt{saddr: a("10.0.0.5"), daddr: a("198.51.100.17"), proto: "tcp", dport: 30303}); ok {
			t.Fatalf("the load balancer's address was translated from the host: %v", got)
		}
	})
}
