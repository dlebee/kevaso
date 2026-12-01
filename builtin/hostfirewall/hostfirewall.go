// Package hostfirewall is the hostfirewall provider: a host's own firewall, built into Kevaso and
// on by default. It is an nftables table of its own (inet kevaso-hostfirewall, never UFW or
// firewalld: a host where either is active is refused, see Conflicts) whose input chain drops what
// it doesn't let in, for IPv4 and IPv6 alike:
//
//   - replies (established, related) and the loopback;
//   - SSH, from anywhere (a firewall that locks its operator out is worse than none);
//   - the mesh's WireGuard port (UDP), from the cluster's own hosts only, kept current as hosts
//     join and leave (with a host behind NAT in the cluster, whose address no Host says, from
//     anywhere: WireGuard answers nothing to a packet that isn't from a peer it knows);
//   - the API (6443) on a system node, and etcd's peer port (2380) from the other system nodes;
//   - what reaches the host from inside: its silo bridge, the mesh's interfaces, the sandbox
//     endpoint's interface, and the container engines' bridges (each filtered by its own rules:
//     kni's table for Kevaso's);
//   - the ICMP that keeps a network working (unreachable, too big, time exceeded, echo; IPv6's
//     neighbour and router discovery) and a DHCP client's replies.
//
// Its forward chain drops a new connection from outside that no DNAT made: a HostPort Service's
// port is DNAT'd to its silo by kni (which checks its source ranges, on the worker the silo runs
// on, following it when it moves), a LoadBalancer Service's only on its own address, never the
// host's; a silo's port with no Service is reached by nothing outside. Everything else forwarded
// (silos' egress, the mesh, the engines' containers) is kni's or the engine's to decide.
//
// The two tables see every packet: nftables runs each base chain of a hook, and a drop in either
// is final. This table only ever narrows what kni's lets through.
package hostfirewall

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Table is the firewall's nftables table (family inet).
const Table = "kevaso-hostfirewall"

// Ports Kevaso's own listeners use between hosts.
const (
	APIPort      = 6443
	EtcdPeerPort = 2380
	MeshPort     = 51820 // the default; a host may set another (Spec.MeshPorts)
	SSHPort      = 22
)

// Spec is one host's firewall.
type Spec struct {
	// SSHPorts are the ports SSH listens on: 22, and the host's own if it says another. Always
	// open, from anywhere. Rules refuses a spec with none.
	SSHPorts []int
	// MeshPorts are the WireGuard ports to open (the outer mesh's: this host's listen port).
	MeshPorts []int
	// MeshPeers are the other hosts' addresses their WireGuard packets come from (their reach
	// addresses). AnyMeshPeer: a host behind NAT is in the cluster, whose packets come from an
	// address no Host says, so the mesh port is open from anywhere.
	MeshPeers   []netip.Addr
	AnyMeshPeer bool
	// SystemNode: this host serves the API (6443, from anywhere) and is an etcd member (2380, from
	// EtcdPeers: the other system nodes).
	SystemNode bool
	EtcdPeers  []netip.Addr
	// Inside are the interfaces whose traffic to the host is someone else's to filter: the silo
	// bridge, the mesh's, the sandbox endpoint's, the container engines' (a trailing * matches a
	// prefix, as nftables does).
	Inside []string
}

// DefaultInside are the interfaces of Kevaso's and the container engines' that are always inside.
var DefaultInside = []string{"lo", "kvbr0", "kevaso0", "kevaso1", "kvo-sandbox", "docker0", "br-*", "podman*", "cni-*"}

// Rules is the nftables script for s: the table made afresh, in one transaction (nft -f), so
// there is no moment with half of it. Pure.
func Rules(s Spec) (string, error) {
	ssh := ports(s.SSHPorts)
	if len(ssh) == 0 {
		return "", fmt.Errorf("hostfirewall: no SSH port: a firewall without one would lock its operator out")
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("table inet %s", Table)
	w("delete table inet %s", Table)
	w("table inet %s {", Table)
	w("  chain input {")
	w("    type filter hook input priority filter - 1; policy drop;")
	w("    ct state established,related accept")
	w("    ct state invalid drop")
	w("    iifname %s accept", ifaceSet(inside(s.Inside)))
	w("    tcp dport %s accept", portSet(ssh))
	if mesh := ports(s.MeshPorts); len(mesh) > 0 {
		v4, v6 := split(s.MeshPeers)
		switch {
		case s.AnyMeshPeer:
			w("    udp dport %s accept", portSet(mesh))
		default:
			if len(v4) > 0 {
				w("    ip saddr %s udp dport %s accept", addrSet(v4), portSet(mesh))
			}
			if len(v6) > 0 {
				w("    ip6 saddr %s udp dport %s accept", addrSet(v6), portSet(mesh))
			}
		}
	}
	if s.SystemNode {
		w("    tcp dport %d accept", APIPort)
		v4, v6 := split(s.EtcdPeers)
		if len(v4) > 0 {
			w("    ip saddr %s tcp dport %d accept", addrSet(v4), EtcdPeerPort)
		}
		if len(v6) > 0 {
			w("    ip6 saddr %s tcp dport %d accept", addrSet(v6), EtcdPeerPort)
		}
	}
	w("    icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } accept")
	w("    icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query } accept")
	w("    udp sport 67 udp dport 68 accept")                       // a DHCP client's replies (often broadcast: not a tracked reply)
	w("    ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept") // DHCPv6, from a link-local server
	w("  }")
	w("  chain forward {")
	w("    type filter hook forward priority filter - 1; policy accept;")
	w("    ct state established,related accept")
	w("    ct status dnat accept")
	w("    iifname %s accept", ifaceSet(inside(s.Inside)))
	w("    ct state new drop")
	w("  }")
	w("}")
	return b.String(), nil
}

// inside is the interface list, the defaults when none is given.
func inside(l []string) []string {
	if len(l) == 0 {
		return DefaultInside
	}
	return l
}

// ports are the valid ports of l, sorted, once each.
func ports(l []int) []int {
	var out []int
	for _, p := range l {
		if p > 0 && p < 65536 && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// split puts the valid addresses of l into IPv4 and IPv6, sorted, once each (an IPv4-mapped
// IPv6 address is IPv4).
func split(l []netip.Addr) (v4, v6 []netip.Addr) {
	for _, a := range l {
		if !a.IsValid() || a.IsUnspecified() {
			continue
		}
		a = a.Unmap().WithZone("")
		if a.Is4() {
			if !slices.Contains(v4, a) {
				v4 = append(v4, a)
			}
		} else if !slices.Contains(v6, a) {
			v6 = append(v6, a)
		}
	}
	slices.SortFunc(v4, netip.Addr.Compare)
	slices.SortFunc(v6, netip.Addr.Compare)
	return v4, v6
}

func portSet(l []int) string {
	s := make([]string, len(l))
	for i, p := range l {
		s[i] = fmt.Sprint(p)
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

func addrSet(l []netip.Addr) string {
	s := make([]string, len(l))
	for i, a := range l {
		s[i] = a.String()
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// ifaceSet is an nftables set of interface names, each quoted (a trailing * is a prefix match).
func ifaceSet(l []string) string {
	s := make([]string, 0, len(l))
	for _, n := range l {
		if okIface(n) {
			s = append(s, fmt.Sprintf("%q", n))
		}
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// okIface: a Linux interface name (at most 15 bytes, no space, quote or slash), a trailing * allowed.
func okIface(n string) bool {
	base := strings.TrimSuffix(n, "*")
	if base == "" || len(base) > 15 {
		return false
	}
	return !strings.ContainsAny(base, " \t\"'/\\*;{}")
}
