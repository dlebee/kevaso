package worker

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/tart"
	"kevaso.com/core/internal/gate"
	"kevaso.com/core/sdk/kri"
)

// macGuests is what a Mac knows of its running macOS silos: each guest's address on its bridge.
type macGuests struct {
	mu   sync.Mutex
	byIP map[netip.Addr]*v1.Silo
}

func (m *macGuests) set(byIP map[netip.Addr]*v1.Silo) {
	m.mu.Lock()
	m.byIP = byIP
	m.mu.Unlock()
}

func (m *macGuests) get(ip netip.Addr) (*v1.Silo, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.byIP[ip]
	return s, ok
}

// RunMacEgress is a Mac's egress for its macOS silos (ADR 0012), what the network loop and the
// egress gate are on a Linux worker: the packet filter (pf, tart.PFRules) kept current for every
// running guest, and the egress gate on 127.0.0.1:GatePort, where pf sends each guest's gated
// ports (intercept, a selected silo's names). The gate knows a guest by its address on the Mac's
// NAT (softnet keeps a guest from forging another's) and reads where it was going from pf. It
// runs until ctx ends.
func RunMacEgress(ctx context.Context, c *client.Client, hostName string, log func(string, ...any), rt *tart.Runtime, cas *gate.SiloCAs, upstream *x509.CertPool, held func() bool) {
	silos, policies, hosts, svcs := informer.New(c, "Silo"), informer.New(c, "EgressPolicy"), informer.New(c, "Host"), informer.New(c, "Service")
	kept := []*informer.Informer{silos, policies, hosts, svcs}
	sv := newServed(held, kept...)
	eg := &egress{c: c, hostName: hostName, log: log, cas: cas, upstream: upstream, held: held,
		silos:    func() []*v1.Silo { return sv.state().silos },
		policies: func() []*v1.EgressPolicy { return sv.state().policies },
		hosts:    func() []*v1.Host { return sv.state().hosts },
		services: func() []*v1.Service { return sv.state().svcs }}
	changed := make(chan struct{}, 1)
	poke := func(informer.Key) {
		eg.invalidate()
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	silos.AddHandler(poke)
	policies.AddHandler(poke)
	secretsInf := informer.New(c, "Secret")
	secretsInf.AddHandler(func(informer.Key) { eg.invalidate() })
	for _, inf := range append(kept, secretsInf) {
		go inf.Run(ctx)
	}
	for _, inf := range kept {
		if !inf.WaitReady(ctx) {
			return
		}
	}
	guests := &macGuests{}
	g := eg.gate()
	g.Silo = func(ip netip.Addr) (gate.Policy, bool) {
		s, ok := guests.get(ip.Unmap())
		if !ok {
			return gate.Policy{}, false
		}
		return gate.PolicyFor(s, eg.policies()), true
	}
	go func() {
		if l := eg.listen(ctx, "egress gate (macOS silos)", net.JoinHostPort("127.0.0.1", strconv.Itoa(GatePort))); l != nil {
			_ = g.Serve(ctx, l)
		}
	}()
	tick := time.NewTicker(10 * time.Second) // a guest's address changes with each start
	defer tick.Stop()
	var last string
	for {
		if sv.state().held { // K-097: what was trusted stays loaded; nothing is narrowed or widened now
			select {
			case <-ctx.Done():
				return
			case <-changed:
			case <-tick.C:
			}
			continue
		}
		var pf []tart.PFSilo
		byIP := map[netip.Addr]*v1.Silo{}
		ps := eg.policies()
		for _, s := range eg.silos() {
			if s.Status.Host != hostName || s.Spec.Runtime != v1.RuntimeTart || s.DeletionTimestamp != nil {
				continue
			}
			addr, err := rt.LocalAddress(ctx, kri.ID{Namespace: s.Namespace, Name: s.Name, UID: s.UID})
			if err != nil {
				continue // not running (no address yet)
			}
			ip, err := netip.ParseAddr(addr)
			if err != nil {
				continue
			}
			iface, own, err := rt.Bridge(ctx, ip)
			if err != nil {
				log("macOS silo %s/%s: %v", s.Namespace, s.Name, err)
				continue
			}
			byIP[ip] = s
			e := v1.EgressOf(s, ps)
			p := tart.PFSilo{Key: s.Namespace + "/" + s.Name, Iface: iface, IP: ip, Resolver: own, Restricted: e.Restricted,
				GatePorts: gate.PolicyFor(s, ps).Ports()}
			for _, r := range e.Rules {
				if pe, err := r.Parse(); err == nil {
					p.Egress = append(p.Egress, pe)
				}
			}
			pf = append(pf, p)
		}
		guests.set(byIP)
		if rules := tart.PFRules(pf, GatePort); rules != last {
			if err := rt.ApplyPF(ctx, rules); err != nil {
				log("pf for macOS silos: %v", err)
			} else {
				last = rules
				log("pf for macOS silos: %d guests", len(pf))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-tick.C:
		}
	}
}
