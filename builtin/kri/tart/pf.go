package tart

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	v1 "kevaso.com/core/api/v1"
)

// The Mac's packet filter for its macOS silos (ADR 0012): pf, as a sub-anchor of Apple's own
// (com.apple/kevaso: /etc/pf.conf evaluates com.apple/* for filter and rdr, so nothing of the
// Mac's configuration is edited), on the bridge the guests are on. What the Linux host firewall
// and egress gate do on a silo bridge, for each guest by its address there:
//
//   - every guest: the local endpoint and egress proxy (169.254.42.1, 80 and 3128), and nothing
//     else link-local;
//   - its gated TCP ports (intercept's 443; a selected silo's name rules' ports) go to the egress
//     gate on 127.0.0.1 (rdr: the gate reads the original destination back from pf);
//   - a silo an EgressPolicy selects: its resolver (the bridge's address, vmnet's DNS) and its
//     CIDR rules, and nothing else; never a closed range, whatever a rule says.
//
// softnet still keeps guests apart and off the LAN; this narrows what it lets through.

// PFAnchor is the anchor Kevaso loads its rules into.
const PFAnchor = "com.apple/kevaso"

// PFSilo is one macOS silo as the packet filter sees it.
type PFSilo struct {
	Key        string     // namespace/name, for the comment
	Iface      string     // the bridge it is on
	IP         netip.Addr // its address there
	Resolver   netip.Addr // the bridge's own address (its DNS)
	Restricted bool       // an EgressPolicy selects it
	Egress     []v1.ParsedEgress
	GatePorts  []v1.PortRange
}

// PFRules is the anchor's ruleset: translation, then filtering. Pure.
func PFRules(silos []PFSilo, gatePort int) string {
	sort.Slice(silos, func(i, j int) bool { return silos[i].Key < silos[j].Key })
	var rdr, filter []string
	for _, s := range silos {
		if !s.IP.Is4() || !okIface(s.Iface) {
			continue
		}
		on := fmt.Sprintf("on %s inet", s.Iface)
		if ports := pfPorts(s.GatePorts); ports != "" && gatePort > 0 {
			rdr = append(rdr, fmt.Sprintf("rdr pass %s proto tcp from %s to ! 169.254.0.0/16 port %s -> 127.0.0.1 port %d # %s", on, s.IP, ports, gatePort, s.Key))
		}
		filter = append(filter,
			fmt.Sprintf("pass in quick %s proto tcp from %s to %s port { %d, %d } # %s: the local endpoint and proxy", on, s.IP, v1.EndpointAddress, v1.EndpointPort, v1.ProxyPort, s.Key),
			fmt.Sprintf("block drop in quick %s from %s to 169.254.0.0/16", on, s.IP))
		if !s.Restricted {
			continue
		}
		if s.Resolver.Is4() {
			filter = append(filter, fmt.Sprintf("pass in quick %s proto { tcp, udp } from %s to %s port 53", on, s.IP, s.Resolver))
		}
		var closed []string
		for _, p := range v1.ClosedPrefixes() {
			if p.Addr().Is4() {
				closed = append(closed, p.String())
			}
		}
		if len(closed) > 0 {
			filter = append(filter, fmt.Sprintf("block drop in quick %s from %s to { %s }", on, s.IP, strings.Join(closed, ", ")))
		}
		for _, e := range s.Egress {
			if e.Host != "" || !e.Prefix.Addr().Is4() {
				continue // names go through the gate (rdr above); IPv6 has no route from a guest
			}
			protos := e.Protocols
			if len(protos) == 0 {
				protos = []string{"tcp", "udp"}
			}
			ports := pfPorts(e.Ports)
			for _, proto := range protos {
				if proto != "tcp" && proto != "udp" {
					continue
				}
				if ports == "" {
					filter = append(filter, fmt.Sprintf("pass in quick %s proto %s from %s to %s", on, proto, s.IP, e.Prefix))
				} else {
					filter = append(filter, fmt.Sprintf("pass in quick %s proto %s from %s to %s port %s", on, proto, s.IP, e.Prefix, ports))
				}
			}
		}
		filter = append(filter, fmt.Sprintf("block drop in quick %s from %s # %s: selected, nothing else", on, s.IP, s.Key))
	}
	var b strings.Builder
	for _, l := range rdr {
		b.WriteString(l + "\n")
	}
	for _, l := range filter {
		b.WriteString(l + "\n")
	}
	return b.String()
}

// pfPorts is a pf port list ("{ 443, 8000:8100 }"), "" for none.
func pfPorts(rs []v1.PortRange) string {
	var out []string
	for _, r := range rs {
		switch {
		case r.From < 1 || r.To > 65535 || r.From > r.To:
		case r.From == r.To:
			out = append(out, fmt.Sprint(r.From))
		default:
			out = append(out, fmt.Sprintf("%d:%d", r.From, r.To))
		}
	}
	if len(out) == 0 {
		return ""
	}
	return "{ " + strings.Join(out, ", ") + " }"
}

// okIface: a BSD interface name (letters then digits, at most 15).
func okIface(n string) bool {
	if n == "" || len(n) > 15 {
		return false
	}
	for _, c := range n {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// ApplyPF loads rules into PFAnchor (replacing what it had) and makes sure pf is on.
func (r *Runtime) ApplyPF(ctx context.Context, rules string) error {
	var out bytes.Buffer
	if code, err := r.Host.Run(ctx, Cmd{Name: "pfctl", Args: []string{"-a", PFAnchor, "-f", "-"}, Stdin: strings.NewReader(rules), Stdout: &out, Stderr: &out}); err != nil || code != 0 {
		return fmt.Errorf("pfctl -a %s: %v (exit %d): %s", PFAnchor, err, code, pfErrors(out.String()))
	}
	out.Reset()
	if code, err := r.Host.Run(ctx, Cmd{Name: "pfctl", Args: []string{"-s", "info"}, Stdout: &out, Stderr: &out}); err == nil && code == 0 && !strings.Contains(out.String(), "Status: Enabled") {
		if code, err := r.Host.Run(ctx, Cmd{Name: "pfctl", Args: []string{"-e"}, Stdout: &out, Stderr: &out}); err != nil || code != 0 {
			return fmt.Errorf("pfctl -e: %v: %s", err, strings.TrimSpace(out.String()))
		}
	}
	return nil
}

// pfErrors drops pfctl's warnings about -f and ALTQ, which it prints on every load.
func pfErrors(s string) string {
	var keep []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.Contains(l, "-f option") || strings.Contains(l, "ALTQ") || strings.Contains(l, "present in the main ruleset") || strings.Contains(l, "/etc/pf.conf") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, "; ")
}
