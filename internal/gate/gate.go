// Package gate is the egress gate on a worker (design §8.1 tier 2, research E025): the outbound
// TLS of a silo that EgressPolicies restrict, to the ports their rules name by host, is redirected
// here (nftables), and the gate decides by the name the client asks for (SNI), never by the
// address it dialled:
//
//   - a host a policy allows by name: the TLS stream is passed through untouched, to the name the
//     client asked for (resolved here, so an address can't be smuggled in);
//   - a name is never followed to an address the outside can't reach from the internet (private,
//     the host's own: Special), unless a policy selecting the silo names that address itself
//     (K-057, K-092). The cluster's own ranges (silos, services, the mesh), loopback, link-local,
//     this-network, multicast and reserved are never opened, whatever a policy says. Every
//     address is checked when it is dialled, so a name that changes its answer (DNS rebinding)
//     gets no further;
//   - an address a policy allows by CIDR: passed through to where the client dialled, except an
//     address a policy never opens, or this host's own address unless the policy names that
//     address;
//   - anything else, including no SNI: refused.
//
// A silo no EgressPolicy selects never reaches the gate: the host firewall lets it out directly.
// The gate knows which silo is calling from the source address: the bridge drops any packet a
// silo sends with an address that isn't its own.
package gate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	v1 "kevaso.com/core/api/v1"
)

// Policy is what one silo may reach through the gate and its proxy.
type Policy struct {
	Key string // namespace/name, for logs
	UID string // the silo's: its own intercept CA
	// Restricted: EgressPolicies select the silo, and it reaches only Names and CIDRs (and the
	// hosts it intercepts or proxies). Not restricted, it reaches anything.
	Restricted bool
	Names      []v1.ParsedEgress // host-name rules
	CIDRs      []v1.ParsedEgress // CIDR rules (passthrough when the redirect caught them too)
	// Intercept are the hosts the gate ends TLS for and adds a secret to (deliver: intercept);
	// Proxy those the proxy adds a secret for (deliver: proxy). Lower-case.
	Intercept map[string]bool
	Proxy     map[string]bool
}

// PolicyFor builds a silo's gate policy from the EgressPolicies that select it and its own proxy
// and intercept entries. Pure.
func PolicyFor(s *v1.Silo, policies []*v1.EgressPolicy) Policy {
	eg := v1.EgressOf(s, policies)
	p := Policy{Key: s.Namespace + "/" + s.Name, UID: s.UID, Restricted: eg.Restricted, Intercept: map[string]bool{}, Proxy: map[string]bool{}}
	for _, h := range s.Spec.InterceptHosts() {
		p.Intercept[h] = true
	}
	for _, e := range s.Spec.Secrets {
		if e.Delivery() == v1.DeliverProxy && e.To != nil {
			p.Proxy[strings.ToLower(strings.TrimSuffix(e.To.Host, "."))] = true
		}
	}
	for _, r := range eg.Rules {
		e, err := r.Parse()
		if err != nil {
			continue
		}
		if e.Host != "" {
			p.Names = append(p.Names, e)
		} else {
			p.CIDRs = append(p.CIDRs, e)
		}
	}
	return p
}

// Ports are the TCP ports the host redirects to the gate for this silo (none: no redirect).
func (p Policy) Ports() []v1.PortRange {
	var out []v1.PortRange
	seen := map[v1.PortRange]bool{}
	add := func(r v1.PortRange) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	if len(p.Intercept) > 0 {
		add(v1.PortRange{From: 443, To: 443})
	}
	if p.Restricted {
		for _, n := range p.Names {
			for _, r := range n.Ports {
				add(r)
			}
		}
	}
	return out
}

// Decision is what the gate does with one connection.
type Decision int

const (
	Refuse      Decision = iota
	Intercept            // end TLS with the silo's intercept CA, add the secret, call the host
	PassName             // pass through to the SNI name
	PassAddress          // pass through to the original destination
	PassOpen             // pass through to the original destination: no policy selects the silo
)

// Decide is the gate's rule for one connection. Pure.
func (p Policy) Decide(sni string, dst netip.AddrPort) Decision {
	sni = strings.ToLower(strings.TrimSuffix(sni, "."))
	if sni != "" && dst.Port() == 443 && p.Intercept[sni] {
		return Intercept
	}
	if !p.Restricted {
		return PassOpen // no policy selects the silo: anything but link-local (the redirect caught it for intercept)
	}
	if sni != "" {
		for _, n := range p.Names {
			if v1.MatchHost(n.Host, sni) && n.AllowsPort(int(dst.Port())) {
				return PassName
			}
		}
	}
	for _, c := range p.CIDRs {
		if c.Prefix.Contains(dst.Addr()) && c.AllowsPort(int(dst.Port())) && contains(c.Protocols, "tcp") {
			return PassAddress
		}
	}
	return Refuse
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// Gate serves redirected connections, and the egress proxy (ServeProxy).
type Gate struct {
	// CAs are the silos' intercept CAs (deliver: intercept).
	CAs *SiloCAs
	// Injections gives the headers to add for a silo, by host, for mode (proxy or intercept),
	// fetched from the control plane. One host can carry several headers.
	Injections func(ctx context.Context, siloKey, mode string) (map[string][]Injection, error)
	// Ask, for an injection that needs a person's yes, waits until this request may have the
	// secret: nil once approved, an error when denied, expired or not possible.
	Ask func(ctx context.Context, siloKey, mode, secret, host, method, path string) error
	// Silo finds the policy of the local silo with this address (false: not one of ours).
	Silo func(ip netip.Addr) (Policy, bool)
	// OrigDst is where the client meant to go (SO_ORIGINAL_DST after an nftables redirect).
	OrigDst func(net.Conn) (netip.AddrPort, error)
	// Dial reaches the outside; Resolve is used for names (default: the system's).
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Internal are addresses of this host and its cluster that a name must not lead to, on top of
	// the ranges Special always refuses (the host's own public addresses, the cluster's hosts and
	// load balancers): each is refused unless a policy names exactly it. Nil: none.
	Internal func() []netip.Prefix
	// Own are this host's own addresses (nil: its interfaces'): never dialled for a name.
	Own func() []netip.Addr
	// Upstream verifies the real hosts (nil: the system roots).
	Upstream *x509.CertPool
	Log      func(string, ...any)
}

func (g *Gate) log(f string, a ...any) {
	if g.Log != nil {
		g.Log(f, a...)
	}
}

// Serve accepts redirected connections until l closes.
func (g *Gate) Serve(ctx context.Context, l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go g.handle(ctx, c)
	}
}

func (g *Gate) handle(ctx context.Context, c net.Conn) {
	defer func() { _ = c.Close() }()
	src, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return
	}
	p, ok := g.Silo(src.Addr().Unmap())
	if !ok {
		g.log("gate: BLOCKED %s: not a silo on this host", src)
		return
	}
	dst, err := g.OrigDst(c)
	if err != nil {
		g.log("gate: %s: original destination: %v", p.Key, err)
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	hello, sni, err := peekClientHello(c)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		sni = "" // not TLS: only a CIDR rule can let it through
	}
	switch p.Decide(sni, dst) {
	case Intercept:
		g.intercept(ctx, c, hello, p, strings.ToLower(strings.TrimSuffix(sni, ".")), dst)
	case PassName:
		g.pass(ctx, c, hello, p, net.JoinHostPort(sni, strconv.Itoa(int(dst.Port()))), true)
	case PassAddress:
		g.pass(ctx, c, hello, p, dst.String(), false)
	case PassOpen:
		if a := dst.Addr().Unmap(); a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
			g.log("gate: BLOCKED %s → %s: link-local", p.Key, dst)
			return
		}
		if err := g.refused(p, dst.Addr(), dst.Port()); err != nil { // where it dialled is held to the rule of its intercept hosts: never a closed range or this host
			g.log("gate: BLOCKED %s → %s: %v", p.Key, dst, err)
			return
		}
		g.passOpen(ctx, c, hello, p, dst.String())
	default:
		g.log("gate: BLOCKED %s → %s sni=%q (no egress policy allows it)", p.Key, dst, sni)
	}
}

func (g *Gate) dial(ctx context.Context, p Policy, addr string, byName bool) (net.Conn, error) {
	d := g.Dial
	if d == nil {
		var nd net.Dialer
		if byName {
			nd.Control = g.atConnect(p)
		}
		d = nd.DialContext
	}
	if !byName { // a CIDR rule's address, where the client dialled: still never a closed range or this host
		if err := g.cidrRefused(p, addr); err != nil { // a CIDR rule never opens a closed range or this host
			return nil, err
		}
		return d(ctx, "tcp", addr)
	}
	host, port, _ := net.SplitHostPort(addr)
	pn, _ := strconv.Atoi(port)
	resolve := g.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", h)
		}
	}
	ips, err := resolve(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: %v", host, err)
	}
	// Every address the name resolves to is checked, and only one that passes is dialled.
	var refusals []string
	for _, ip := range ips {
		if err := g.refused(p, ip, uint16(pn)); err != nil {
			refusals = append(refusals, err.Error())
			continue
		}
		return d(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
	}
	return nil, fmt.Errorf("%s: %s", host, strings.Join(refusals, "; "))
}

// atConnect is the default dialer's last check, at connect time, on the socket's own address:
// whatever chose the address, it is checked again just before the connection is made.
func (g *Gate) atConnect(p Policy) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		return g.refused(p, a.Addr(), a.Port())
	}
}

// refused says why a name may not lead to a on port (nil: it may). The cluster's own ranges,
// loopback, link-local, this-network, multicast and reserved are never opened, whatever a policy
// says. Any other address Special refuses, or one in Internal, is opened only by a CIDR rule of
// a policy selecting the silo that names it: inside the refused range, for that port, over TCP (a wider
// rule, 0.0.0.0/0, doesn't name it).
//
// For a silo no policy selects (its intercept and proxy hosts), only those ranges and this host's
// own addresses are refused: a private address, or another host's, is the other side's to accept
// or not, as the silo's own traffic is.
func (g *Gate) refused(p Policy, resolved netip.Addr, port uint16) error {
	a := resolved.Unmap().WithZone("") // a zone would make every range miss it
	if _, why := neverOpened(a); why != "" {
		return fmt.Errorf("it resolves to %s (%s), which an egress policy never opens", resolved, why)
	}
	if !p.Restricted {
		own := g.Own
		if own == nil {
			own = localAddrs
		}
		for _, o := range own() {
			if o.Unmap().WithZone("") == a {
				return fmt.Errorf("it resolves to %s, an address of this host", resolved)
			}
		}
		return nil
	}
	r, why := Special(a)
	if why == "" && g.Internal != nil {
		for _, pr := range g.Internal() {
			if pr.Contains(a) && (!r.IsValid() || pr.Bits() > r.Bits()) {
				r, why = pr, "an address of this host or its cluster"
			}
		}
	}
	if why == "" {
		return nil
	}
	if namedByCIDR(p, a, port, r) {
		return nil
	}
	return fmt.Errorf("it resolves to %s (%s), which a name never leads to: name the address itself in an egress policy's `to` (as %s) to allow it", resolved, why, netip.PrefixFrom(a, a.BitLen()))
}

// localAddrs are this host's interfaces' addresses.
func localAddrs() []netip.Addr {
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

// cidrRefused says why a CIDR rule may not dial addr (nil: it may). The same ranges a name never
// opens are refused here too, before the dial. This host's own addresses, the ones Internal
// lists, are refused unless a CIDR rule names that address itself: a wide rule does not.
func (g *Gate) cidrRefused(p Policy, addr string) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return err
	}
	a := ap.Addr().Unmap().WithZone("")
	if _, closed := neverOpened(a); closed != "" {
		return fmt.Errorf("%s is %s, which an egress policy never opens", a, closed)
	}
	if g.Internal == nil {
		return nil
	}
	var own netip.Prefix
	why := ""
	for _, pr := range g.Internal() {
		if pr.Contains(a) && (!own.IsValid() || pr.Bits() > own.Bits()) {
			own, why = pr, "an address of this host or its cluster"
		}
	}
	if why == "" || namedByCIDR(p, a, ap.Port(), own) {
		return nil
	}
	return fmt.Errorf("%s is %s, which an egress policy never opens", a, why)
}

// namedByCIDR reports whether a CIDR rule of p names a itself: the rule is inside r, covers a,
// and allows port over TCP. A wider rule (0.0.0.0/0) does not name it.
func namedByCIDR(p Policy, a netip.Addr, port uint16, r netip.Prefix) bool {
	for _, c := range p.CIDRs {
		if c.Prefix.Contains(a) && c.Prefix.Bits() >= r.Bits() && r.Contains(c.Prefix.Addr()) &&
			c.AllowsPort(int(port)) && contains(c.Protocols, "tcp") {
			return true
		}
	}
	return false
}

// carriedIPv4 is the IPv4 address inside a NAT64 (64:ff9b::/96) or 6to4 (2002::/16) address.
func carriedIPv4(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	switch {
	case netip.MustParsePrefix("64:ff9b::/96").Contains(a): // the IPv4 address in its last 32 bits
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case netip.MustParsePrefix("2002::/16").Contains(a): // the IPv4 address after 2002:
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	default:
		return netip.Addr{}, false
	}
}

// neverOpened reports the range a policy never opens when a is inside one: the cluster's own
// ranges, loopback, link-local, this-network, multicast or reserved, including an IPv4 address
// carried in NAT64 or 6to4. why is "" when a policy may still name it (an ordinary private
// address, the host's own public address).
func neverOpened(a netip.Addr) (netip.Prefix, string) {
	a = a.Unmap().WithZone("")
	if v4, ok := carriedIPv4(a); ok {
		if _, why := v1.ClosedRange(netip.PrefixFrom(v4, v4.BitLen())); why != "" {
			return netip.PrefixFrom(a, a.BitLen()), why + " (as " + v4.String() + ")"
		}
	}
	return v1.ClosedRange(netip.PrefixFrom(a, a.BitLen()))
}

// Special says whether a host name may never lead to a, and why: the smallest range of the
// refused ones holding it, else "" (an ordinary internet address). Pure. The ranges are
// v1.Special, so a VM disk fetch refuses the same addresses.
func Special(a netip.Addr) (netip.Prefix, string) { return v1.Special(a) }

// pass splices the client to addr, replaying the ClientHello already read.
func (g *Gate) pass(ctx context.Context, c net.Conn, hello []byte, p Policy, addr string, byName bool) {
	up, err := g.dial(ctx, p, addr, byName)
	if err != nil {
		g.log("gate: BLOCKED %s → %s: %v", p.Key, addr, err)
		return
	}
	defer func() { _ = up.Close() }()
	if _, err := up.Write(hello); err != nil {
		return
	}
	g.log("gate: ALLOWED %s → %s (passthrough)", p.Key, addr)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); closeWrite(up); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
	<-done
	<-done
}

// passOpen splices the client to addr, where it dialled, for a silo no policy selects: the other
// side's ingress decides.
func (g *Gate) passOpen(ctx context.Context, c net.Conn, hello []byte, p Policy, addr string) {
	d := g.Dial
	if d == nil {
		var nd net.Dialer
		d = nd.DialContext
	}
	up, err := d(ctx, "tcp", addr)
	if err != nil {
		g.log("gate: %s → %s: %v", p.Key, addr, err)
		return
	}
	defer func() { _ = up.Close() }()
	if _, err := up.Write(hello); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); closeWrite(up); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); closeWrite(c); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// ── reading the ClientHello without answering it ─────────────────────────────

var errHelloRead = errors.New("client hello read")

// recordConn records what's read and refuses writes, so a tls.Server can parse a ClientHello
// without the client seeing anything.
type recordConn struct {
	net.Conn
	r   io.Reader
	buf bytes.Buffer
}

func (r *recordConn) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.buf.Write(p[:n])
	return n, err
}

func (r *recordConn) Write([]byte) (int, error) { return 0, errHelloRead }

// peekClientHello reads the client's first TLS record(s) and returns them and the SNI.
func peekClientHello(c net.Conn) ([]byte, string, error) {
	rc := &recordConn{Conn: c, r: bufio.NewReader(c)}
	var sni string
	err := tls.Server(rc, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		sni = h.ServerName
		return nil, errHelloRead
	}}).Handshake()
	if sni == "" && !errors.Is(err, errHelloRead) {
		return rc.buf.Bytes(), "", err
	}
	return rc.buf.Bytes(), sni, nil
}
