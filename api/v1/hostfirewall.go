package v1

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// HostFirewall is Kevaso's host firewall for one host (ADR 0015): on unless mode says off. On, it
// drops what reaches the host from outside, but for what Kevaso needs (SSH, the mesh from the
// cluster's hosts, the API and etcd's peers on a system node, DNS where spec.network.dns asks) and
// what this says: ports let in from given sources (allow), and interfaces trusted like the mesh
// (trust).
//
// Off is possible and never recommended, not even behind a private network: a host can be attacked
// from its own LAN, and nothing should need it. Let in what a host must take with allow and trust.
type HostFirewall struct {
	// Mode: on (the default, when absent) or off (its rules removed, nothing applied).
	Mode string `json:"mode,omitempty"`
	// Allow lets in a port, over one protocol, from the given sources only.
	Allow []FirewallAllow `json:"allow,omitempty"`
	// Trust are interfaces whose traffic to the host is let in like the mesh's: a tunnel or network
	// of the operator's own (VXLAN, GRE, WireGuard, a private NIC). A name, or a prefix ending in *.
	Trust []string `json:"trust,omitempty"`
}

// FirewallAllow lets in port, over protocol, from the sources in from. An IPv4 source makes an
// IPv4 rule and an IPv6 source an IPv6 one: 0.0.0.0/0 is anyone over IPv4, and ::/0 over IPv6.
// With no from it would open nothing, so it is refused: anyone must be written out.
type FirewallAllow struct {
	// Port is one port (9100) or a range ("8000-8100").
	Port FirewallPort `json:"port"`
	// Protocol: tcp or udp.
	Protocol string `json:"protocol"`
	// From are the sources let in: CIDRs, or addresses (one host each).
	From []string `json:"from"`
}

// FirewallPort is a port (a number) or a range of ports ("8000-8100"), as written.
type FirewallPort string

// UnmarshalJSON takes a number or a string.
func (p *FirewallPort) UnmarshalJSON(b []byte) error {
	var n json.Number
	if err := json.Unmarshal(b, &n); err == nil {
		*p = FirewallPort(n.String())
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("port: a number or a range like \"8000-8100\"")
	}
	*p = FirewallPort(s)
	return nil
}

// MarshalJSON writes a single port as a number, a range as a string.
func (p FirewallPort) MarshalJSON() ([]byte, error) {
	if n, err := strconv.Atoi(string(p)); err == nil {
		return json.Marshal(n)
	}
	return json.Marshal(string(p))
}

// The values of HostFirewall.Mode, and the Host condition the firewall keeps (True Applied; False
// Conflict, Failed or Off).
const (
	FirewallOn            = "on"
	FirewallOff           = "off"
	ConditionHostFirewall = "HostFirewall"
)

// FirewallIsOn: the host firewall is on for h (unless spec.firewall.mode is off).
func (h *Host) FirewallIsOn() bool {
	return h.Spec.Firewall == nil || h.Spec.Firewall.Mode != FirewallOff
}

// ParsedAllow is a checked FirewallAllow.
type ParsedAllow struct {
	Ports    PortRange
	Protocol string // tcp, udp
	From     []netip.Prefix
}

// Parse checks and parses the entry.
func (a FirewallAllow) Parse() (ParsedAllow, error) {
	var p ParsedAllow
	pr, err := parsePorts(string(a.Port))
	if err != nil {
		return p, err
	}
	p.Ports = pr
	switch proto := strings.ToLower(a.Protocol); proto {
	case "tcp", "udp":
		p.Protocol = proto
	case "":
		return p, fmt.Errorf("port %s: protocol is required: tcp or udp", a.Port)
	default:
		return p, fmt.Errorf("port %s: protocol %q: tcp or udp", a.Port, a.Protocol)
	}
	if len(a.From) == 0 {
		return p, fmt.Errorf("port %s/%s: from is required: with no source it would open nothing; anyone is 0.0.0.0/0 (IPv4) and ::/0 (IPv6), written out", a.Port, p.Protocol)
	}
	for _, f := range a.From {
		pf, err := sourcePrefix(strings.TrimSpace(f))
		if err != nil {
			return p, fmt.Errorf("port %s/%s: from %q: %w", a.Port, p.Protocol, f, err)
		}
		p.From = append(p.From, pf)
	}
	return p, nil
}

// sourcePrefix is a CIDR, or an address as its own one-host prefix.
func sourcePrefix(s string) (netip.Prefix, error) {
	var a netip.Addr
	pf, err := netip.ParsePrefix(s)
	if err == nil {
		a = pf.Addr()
		pf = pf.Masked()
	} else if a, err = netip.ParseAddr(s); err == nil {
		pf = netip.PrefixFrom(a, a.BitLen())
	} else {
		return pf, fmt.Errorf("not a CIDR or an address")
	}
	switch {
	case a.Is4In6():
		return pf, fmt.Errorf("an IPv4-mapped IPv6 address: write the IPv4 one (%s)", a.Unmap())
	case a.Zone() != "":
		return pf, fmt.Errorf("an address with a zone: write the address alone")
	}
	return pf, nil
}

// ValidInterfaceName: a Linux interface name (1 to 15 bytes, no space, quote, slash or colon), or a
// prefix of one ending in *.
func ValidInterfaceName(n string) bool {
	base := strings.TrimSuffix(n, "*")
	if base == "" || len(base) > 15 || base == "." || base == ".." {
		return false
	}
	return !strings.ContainsAny(base, " \t\n\"'/:*\\")
}

// Problems are what's wrong with f, for spec.firewall's admission. Pure.
func (f *HostFirewall) Problems() []string {
	if f == nil {
		return nil
	}
	var out []string
	switch f.Mode {
	case "", FirewallOn:
	case FirewallOff:
		if len(f.Allow) > 0 || len(f.Trust) > 0 {
			out = append(out, "spec.firewall: mode off with allow or trust: they do nothing while it's off; remove them, or leave the firewall on (off is never recommended)")
		}
	default:
		out = append(out, fmt.Sprintf("spec.firewall.mode: %q: want on or off (absent: on)", f.Mode))
	}
	for i, a := range f.Allow {
		if _, err := a.Parse(); err != nil {
			out = append(out, fmt.Sprintf("spec.firewall.allow[%d]: %v", i, err))
		}
	}
	for i, n := range f.Trust {
		if !ValidInterfaceName(n) {
			out = append(out, fmt.Sprintf("spec.firewall.trust[%d]: %q: an interface name (at most 15 characters, no space, quote, slash or colon), or a prefix of one ending in *", i, n))
		}
	}
	return out
}
