package worker

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/internal/gate"
)

// GatePort is where the egress gate listens on the silo bridge's gateway.
const GatePort = 15001

// egress runs this host's egress gate (design §8.1 tier 2, E025): for the silos EgressPolicies
// restrict to names, for their intercepted hosts (deliver: intercept), and its egress proxy
// (deliver: proxy) at ProxyAddress.
type egress struct {
	c        *client.Client
	hostName string
	log      func(string, ...any)
	bound    *loadedBindings // the loaded ruleset's ports and addresses
	cas      *gate.SiloCAs   // the silos' intercept CAs
	upstream *x509.CertPool  // nil: the system roots

	silos    func() []*v1.Silo
	policies func() []*v1.EgressPolicy
	hosts    func() []*v1.Host    // nil: none known
	services func() []*v1.Service // nil: none known
	now      func() time.Time     // nil: time.Now
	held     func() bool          // nil: never held

	mu       sync.Mutex
	injected map[string]cachedInjections // by silo namespace/name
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

// listen listens on addr, again every 5s until it can (the address may not be on the bridge
// yet), or nil once ctx ends.
func (e *egress) listen(ctx context.Context, what, addr string) net.Listener {
	for {
		l, err := net.Listen("tcp", addr)
		if err == nil {
			go func() { <-ctx.Done(); _ = l.Close() }()
			e.log("%s on %s", what, addr)
			return l
		}
		e.log("%s: %v (retrying)", what, err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
	}
}

// gate is the egress gate and proxy of this host.
func (e *egress) gate() *gate.Gate {
	return &gate.Gate{
		Silo: func(ip netip.Addr) (gate.Policy, bool) {
			s, ok := e.local(ip)
			if !ok {
				return gate.Policy{}, false
			}
			return gate.PolicyFor(s, e.policies()), true
		},
		CAs:        e.cas,
		Injections: e.injections,
		Ask:        e.ask,
		Internal:   e.internal,
		OrigDst:    gate.OriginalDst,
		Upstream:   e.upstream,
		Log:        e.log,
	}
}

// run serves the gate on the bridge's gateway, and the proxy at ProxyAddress, until ctx ends.
func (e *egress) run(ctx context.Context) {
	g := e.gate()
	go func() {
		if l := e.listen(ctx, "egress proxy", net.JoinHostPort(v1.ProxyAddress, strconv.Itoa(v1.ProxyPort))); l != nil {
			_ = g.ServeProxy(ctx, l)
		}
	}()
	if l := e.listen(ctx, "egress gate", net.JoinHostPort(cloudhypervisor.Gateway.String(), strconv.Itoa(GatePort))); l != nil {
		_ = g.Serve(ctx, l)
	}
}

// proxyAs serves one proxied request for silo namespace/name on this host (the sandbox endpoint's
// /proxy/HOST/…).
func (e *egress) proxyAs(w http.ResponseWriter, r *http.Request, namespace, name, host string) {
	s := e.localSilo(namespace + "/" + name)
	if s == nil {
		http.Error(w, "egress proxy: no such silo on this host", http.StatusNotFound)
		return
	}
	e.gate().ProxyFor(w, r, gate.PolicyFor(s, e.policies()), host)
}

// ProxyHandle hands the egress proxy to the agent's sandbox endpoint once the network runs it.
type ProxyHandle struct {
	mu sync.Mutex
	fn func(w http.ResponseWriter, r *http.Request, namespace, name, host string)
}

func (h *ProxyHandle) set(fn func(w http.ResponseWriter, r *http.Request, namespace, name, host string)) {
	h.mu.Lock()
	h.fn = fn
	h.mu.Unlock()
}

// Serve serves one proxied request for a silo, or 503 while the proxy isn't running yet.
func (h *ProxyHandle) Serve(w http.ResponseWriter, r *http.Request, namespace, name, host string) {
	h.mu.Lock()
	fn := h.fn
	h.mu.Unlock()
	if fn == nil {
		http.Error(w, "egress proxy: not running on this host yet", http.StatusServiceUnavailable)
		return
	}
	fn(w, r, namespace, name, host)
}

// RunProxyOnly serves the egress proxy to the agent's sandbox endpoint on a host with no silo
// bridge (OpenShell runtimes only), where the network, and so the gate, doesn't run: only the
// proxy's view of the cluster's silos and EgressPolicies, kept current, and the secrets it adds,
// fetched again when a secret or a silo changes. While held it answers from nothing (K-097: a
// held worker keeps no trusted state here), so it refuses rather than serve a stale view.
func RunProxyOnly(ctx context.Context, c *client.Client, hostName string, log func(string, ...any), cas *gate.SiloCAs, upstream *x509.CertPool, held func() bool, proxy *ProxyHandle) {
	silos, policies, hosts, svcs := informer.New(c, "Silo"), informer.New(c, "EgressPolicy"), informer.New(c, "Host"), informer.New(c, "Service")
	kept := []*informer.Informer{silos, policies, hosts, svcs}
	sv := newServed(held, kept...)
	eg := &egress{c: c, hostName: hostName, log: log, cas: cas, upstream: upstream, held: held,
		silos:    func() []*v1.Silo { return sv.state().silos },
		policies: func() []*v1.EgressPolicy { return sv.state().policies },
		hosts:    func() []*v1.Host { return sv.state().hosts },
		services: func() []*v1.Service { return sv.state().svcs }}
	silos.AddHandler(func(informer.Key) { eg.invalidate() })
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
	log("egress proxy for the sandbox endpoint (no silo bridge on this host)")
	proxy.set(eg.proxyAs)
}
