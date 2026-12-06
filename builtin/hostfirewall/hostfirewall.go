// Package hostfirewall is the hostfirewall provider: a host's own firewall, built into Kevaso and
// on by default (ADR 0015). It runs in-process on every Linux host (the Agent), and says what the
// host lets in as a Spec, which a Driver turns into the host's own firewall. nftables (package
// hostfirewall/nftables) is the first driver; another kind of firewall plugs in as another Driver,
// with no change here. What every driver must make of a Spec, for IPv4 and IPv6 alike:
//
//   - an input policy that drops what isn't let in;
//   - replies (established, related) and the loopback;
//   - SSH, from anywhere (a firewall that locks its operator out is worse than none);
//   - the mesh's WireGuard port (UDP), from the cluster's own hosts only, kept current as hosts
//     join and leave (with a host behind NAT in the cluster, whose address no Host says, from
//     anywhere: WireGuard answers nothing to a packet that isn't from a peer it knows);
//   - the API (6443) on a system node, and etcd's peer port (2380) from the other system nodes;
//   - DNS (53, UDP and TCP) on the addresses the host answers names on for its network or for
//     anyone, when its spec.network.dns turns them on (ADR 0010 §5: the operator's opt-in);
//   - what reaches the host from inside (Spec.Inside): each filtered by its own rules; the
//     operator's trusted interfaces (spec.firewall.trust) are inside too;
//   - the operator's openings (Spec.Allow, spec.firewall.allow): a port from its sources only;
//   - the ICMP that keeps a network working and a DHCP client's replies;
//   - Open (Track, at start): everything let in, but connections tracked;
//   - forwarded: a new connection from outside that no DNAT made is dropped (a HostPort Service's
//     port is DNAT'd to its silo by kni, on the worker the silo runs on; a LoadBalancer Service's
//     only on its own address, never the host's).
//
// A driver only ever narrows what kni's own rules let through.
package hostfirewall

import (
	"context"
	"net/netip"

	v1 "kevaso.com/core/api/v1"
)

// Driver is one kind of host firewall: what turns a Spec into the host's own rules.
type Driver interface {
	// Name is the driver's name ("nftables"): the file the agent keeps its last rules in is
	// named after it.
	Name() string
	// Render is the driver's rules for s (refusing a spec with no SSH port). Pure.
	Render(s Spec) (string, error)
	// Load makes rendered rules (Render's, or the kept ones at a start) the host's, in one step.
	Load(ctx context.Context, rules string) error
	// Remove takes the firewall off the host (nothing there is not an error).
	Remove(ctx context.Context) error
	// Conflicts says why this host can't take the firewall ("" when it can): another firewall
	// that is active and would fight it.
	Conflicts(ctx context.Context) (string, error)
}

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
	// open, from anywhere. A driver refuses a spec with none.
	SSHPorts []int
	// MeshPorts are the WireGuard ports to open (the outer mesh's: this host's listen port).
	MeshPorts []int
	// MeshPeers are the other hosts' addresses their WireGuard packets come from (their reach
	// addresses). AnyMeshPeer: a host behind NAT is in the cluster, whose packets come from an
	// address no Host says, so the mesh port is open from anywhere.
	MeshPeers   []netip.Addr
	AnyMeshPeer bool
	// Open: nothing filtered yet, every packet let in, but each connection tracked from its first
	// packet (Track, at kevasod's start). A connection made before tracking began is picked up
	// mid-stream as a new one when the real rules load, and its replies are dropped: a host's own
	// connections out (an etcd member's to its peers) would hang until redialled. The other fields
	// still say the SSH port (a driver refuses a spec without one).
	Open bool
	// SystemNode: this host serves the API (6443, from anywhere) and is an etcd member (2380, from
	// EtcdPeers: the other system nodes).
	SystemNode bool
	EtcdPeers  []netip.Addr
	// DNSAddrs are the host's addresses its spec.network.dns turns a DNS listener on at (internal,
	// external): 53, UDP and TCP, open to them from anywhere. The operator's opt-in (ADR 0010 §5);
	// an internal address is reached only from its own network anyway.
	DNSAddrs []netip.Addr
	// Allow are the operator's openings (Host spec.firewall.allow): a port or range, over one
	// protocol, from the sources given only; an IPv4 source opens it over IPv4, an IPv6 one over IPv6.
	Allow []Allow
	// Inside are the interfaces whose traffic to the host is someone else's to filter: the silo
	// bridge, the mesh's, the sandbox endpoint's, the container engines' (a trailing * matches a
	// prefix).
	Inside []string
}

// Allow is one opening: Ports over Protocol (tcp, udp) from From.
type Allow struct {
	Ports    v1.PortRange
	Protocol string
	From     []netip.Prefix
}

// DefaultInside are the interfaces of Kevaso's and the container engines' that are always inside.
var DefaultInside = []string{"lo", "kvbr0", "kevaso0", "kevaso1", "kvo-sandbox", "docker0", "br-*", "podman*", "cni-*"}
