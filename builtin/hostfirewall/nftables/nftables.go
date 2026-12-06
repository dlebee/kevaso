// Package nftables is the host firewall's nftables driver (hostfirewall.Driver): an nftables
// table of its own (inet kevaso-hostfirewall, never UFW or firewalld: a host where either is
// active is refused, see Conflicts), whose input chain (priority filter - 1, policy drop) lets in
// what the Spec says, and whose forward chain drops a new connection from outside that no DNAT
// made. Its rules load in one transaction (nft -f), so there is no moment with half of them.
//
// kni's table and this one see every packet: nftables runs each base chain of a hook, and a drop
// in either is final. This table only ever narrows what kni's lets through.
package nftables

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"sort"
	"strings"

	"kevaso.com/core/builtin/hostfirewall"
)

// Table is the firewall's nftables table (family inet).
const Table = "kevaso-hostfirewall"

// Driver is the nftables driver; the zero value runs the host's nft and systemctl.
type Driver struct {
	// Run runs a command (Conflicts' systemctl and ufw); nil: the host's.
	Run Run
}

var _ hostfirewall.Driver = Driver{}

// Name is "nftables".
func (Driver) Name() string { return "nftables" }

// Render is Rules.
func (Driver) Render(s hostfirewall.Spec) (string, error) { return Rules(s) }

// Load loads rules with nft -f - (one transaction).
func (Driver) Load(ctx context.Context, rules string) error {
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return errors.New("nft: " + err.Error() + ": " + strings.TrimSpace(out.String()))
	}
	return nil
}

// Remove deletes the table, if it's there.
func (Driver) Remove(ctx context.Context) error {
	out, err := exec.CommandContext(ctx, "nft", "delete", "table", "inet", Table).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such file") {
		return errors.New("nft: " + err.Error() + ": " + strings.TrimSpace(string(out)))
	}
	return nil
}

// Conflicts: UFW or firewalld active.
func (d Driver) Conflicts(ctx context.Context) (string, error) {
	run := d.Run
	if run == nil {
		run = hostRun
	}
	return Conflicts(ctx, run)
}

// hostRun runs a command on this host.
func hostRun(ctx context.Context, name string, args ...string) (string, int, error) {
	if _, err := exec.LookPath(name); err != nil {
		return "", 127, nil // not installed: not active
	}
	out, err := exec.CommandContext(ctx, name, args...).Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode(), nil
	}
	return string(out), 0, err
}

// Rules is the nftables script for s: the table made afresh, in one transaction (nft -f), so
// there is no moment with half of it. Pure.
func Rules(s hostfirewall.Spec) (string, error) {
	ssh := ports(s.SSHPorts)
	if len(ssh) == 0 {
		return "", fmt.Errorf("hostfirewall: no SSH port: a firewall without one would lock its operator out")
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("table inet %s", Table)
	w("delete table inet %s", Table)
	w("table inet %s {", Table)
	if s.Open { // tracking only: the ct rule is what makes the kernel track this namespace's connections
		w("  chain input {")
		w("    type filter hook input priority filter - 1; policy accept;")
		w("    ct state established,related accept")
		w("  }")
		w("}")
		return b.String(), nil
	}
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
		w("    tcp dport %d accept", hostfirewall.APIPort)
		v4, v6 := split(s.EtcdPeers)
		if len(v4) > 0 {
			w("    ip saddr %s tcp dport %d accept", addrSet(v4), hostfirewall.EtcdPeerPort)
		}
		if len(v6) > 0 {
			w("    ip6 saddr %s tcp dport %d accept", addrSet(v6), hostfirewall.EtcdPeerPort)
		}
	}
	if v4, v6 := split(s.DNSAddrs); len(v4) > 0 || len(v6) > 0 {
		if len(v4) > 0 {
			w("    ip daddr %s meta l4proto { tcp, udp } th dport 53 accept", addrSet(v4))
		}
		if len(v6) > 0 {
			w("    ip6 daddr %s meta l4proto { tcp, udp } th dport 53 accept", addrSet(v6))
		}
	}
	for _, a := range s.Allow { // the operator's openings: from their sources only, per family
		if a.Protocol != "tcp" && a.Protocol != "udp" || a.Ports.From < 1 || a.Ports.To > 65535 || a.Ports.From > a.Ports.To {
			continue
		}
		v4, v6 := splitPrefixes(a.From)
		if len(v4) > 0 {
			w("    ip saddr %s %s dport %s accept", prefixSet(v4), a.Protocol, a.Ports)
		}
		if len(v6) > 0 {
			w("    ip6 saddr %s %s dport %s accept", prefixSet(v6), a.Protocol, a.Ports)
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
		return hostfirewall.DefaultInside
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

// splitPrefixes are the valid prefixes of l by family, masked, once each.
func splitPrefixes(l []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range l {
		if !p.IsValid() {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4() {
			if !slices.Contains(v4, p) {
				v4 = append(v4, p)
			}
		} else if !slices.Contains(v6, p) {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

// prefixSet is an nftables set of prefixes (a one-host prefix written as its address).
func prefixSet(l []netip.Prefix) string {
	s := make([]string, len(l))
	for i, p := range l {
		if p.IsSingleIP() {
			s[i] = p.Addr().String()
		} else {
			s[i] = p.String()
		}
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
