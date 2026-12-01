package worker

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/internal/gate"
)

// GatePort is where the egress gate listens on the silo bridge's gateway.
const GatePort = 15001

// egress runs this host's egress gate (design §8.1 tier 2, E025) for the silos EgressPolicies
// restrict to names.
type egress struct {
	hostName string
	log      func(string, ...any)
	bound    *loadedBindings // the loaded ruleset's ports and addresses

	silos    func() []*v1.Silo
	policies func() []*v1.EgressPolicy
	hosts    func() []*v1.Host    // nil: none known
	services func() []*v1.Service // nil: none known
}

// ClusterAddresses are the addresses of this host and its cluster that a name a policy allows must
// not lead to (K-057, K-092), beyond the private, loopback and link-local ranges the gate refuses
// anyway: every address this host has (ifaces), every Host's internal, external and mesh
// address, and the silos' and Services' load-balancer, egress and pool addresses. Pure.
func ClusterAddresses(ifaces []netip.Addr, hosts []*v1.Host, silos []*v1.Silo, svcs []*v1.Service) []netip.Prefix {
	var out []netip.Prefix
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr) {
		a = a.Unmap().WithZone("")
		if a.IsValid() && !a.IsUnspecified() && !seen[a] {
			seen[a] = true
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	parse := func(ss ...string) {
		for _, s := range ss {
			if a, err := netip.ParseAddr(s); err == nil {
				add(a)
			}
		}
	}
	for _, a := range ifaces {
		add(a)
	}
	for _, h := range hosts {
		parse(h.Internal(), h.External(), h.Status.Network.MeshIP)
	}
	for _, s := range silos {
		parse(s.Status.SiloIP, s.Status.Service.LoadBalancerIP, s.Status.Service.EgressIP)
		parse(s.Status.Service.HostAddresses...)
	}
	for _, sv := range svcs {
		parse(sv.Status.ClusterIP, sv.Status.LoadBalancerIP)
	}
	return out
}

// interfaceAddrs are this host's own addresses, every interface's.
func interfaceAddrs() []netip.Addr {
	as, _ := net.InterfaceAddrs()
	var out []netip.Addr
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip)
			}
		}
	}
	return out
}

// internal is ClusterAddresses now.
func (e *egress) internal() []netip.Prefix {
	var hosts []*v1.Host
	var svcs []*v1.Service
	if e.hosts != nil {
		hosts = e.hosts()
	}
	if e.services != nil {
		svcs = e.services()
	}
	return ClusterAddresses(interfaceAddrs(), hosts, e.silos(), svcs)
}

// local finds the silo on this host a connection from ip came from: the one whose port the
// loaded rules bind ip to (K-002). The bridge drops any other source on that port, so this is the
// port the packet came in on, which the silo can't choose; status.siloIP, which a stale or forged
// status could make anything, plays no part. Nothing is bound before the first ruleset loads.
func (e *egress) local(ip netip.Addr) (*v1.Silo, bool) {
	if e.bound == nil {
		return nil, false
	}
	tap, ok := e.bound.tap(ip)
	if !ok {
		return nil, false
	}
	return siloOnTap(e.hostName, e.silos(), tap)
}

// run serves the gate on the bridge's gateway until ctx ends.
func (e *egress) run(ctx context.Context) {
	addr := net.JoinHostPort(cloudhypervisor.Gateway.String(), strconv.Itoa(GatePort))
	var l net.Listener
	for {
		var err error
		if l, err = net.Listen("tcp", addr); err == nil {
			break
		}
		e.log("egress gate: %v (retrying)", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
	go func() { <-ctx.Done(); _ = l.Close() }()
	g := &gate.Gate{
		Silo: func(ip netip.Addr) (gate.Policy, bool) {
			s, ok := e.local(ip)
			if !ok {
				return gate.Policy{}, false
			}
			return gate.PolicyFor(s, e.policies()), true
		},
		Internal: e.internal,
		OrigDst:  gate.OriginalDst,
		Log:      e.log,
	}
	e.log("egress gate on %s", addr)
	_ = g.Serve(ctx, l)
}
