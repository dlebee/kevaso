package tart

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strings"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

// The local endpoint on a Mac (ADR 0012): a macOS guest reaches its host's endpoint and egress
// proxy at 169.254.42.1, as every silo does. The address is an alias on the bridge the guests are
// on (vmnet's bridge100, which macOS makes with the first running guest and removes with the last,
// alias and all), and softnet is told to allow it (it drops anything local otherwise). The agent
// knows each guest by its address there (LocalAddress), which softnet keeps a guest from forging;
// the address is on the Mac's own NAT, never the cluster's, and is never reported.

// EndpointAddress is the local endpoint's address (v1.EndpointAddress).
const EndpointAddress = v1.EndpointAddress

var _ kri.LocalAddress = (*Runtime)(nil)

// LocalAddress implements kri.LocalAddress: the guest's address on the Mac's NAT (tart ip), with
// the endpoint's alias put on the bridge that address is on, if it isn't there.
func (r *Runtime) LocalAddress(ctx context.Context, id kri.ID) (string, error) {
	s, ok := r.load(id)
	if !ok {
		return "", kri.ErrNotFound
	}
	out, err := r.tart(ctx, "ip", s.VM)
	if err != nil {
		return "", err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(out))
	if err != nil {
		return "", fmt.Errorf("tart ip %s: %q", s.VM, strings.TrimSpace(out))
	}
	if err := r.ensureAlias(ctx, ip); err != nil {
		return "", err
	}
	return ip.String(), nil
}

// ensureAlias puts EndpointAddress on the bridge whose network holds guest, unless it's there.
func (r *Runtime) ensureAlias(ctx context.Context, guest netip.Addr) error {
	var out bytes.Buffer
	if code, err := r.Host.Run(ctx, Cmd{Name: "ifconfig", Stdout: &out, Stderr: &out}); err != nil || code != 0 {
		return fmt.Errorf("ifconfig: %v %s", err, strings.TrimSpace(out.String()))
	}
	iface, _, has := bridgeOf(out.String(), guest)
	if iface == "" {
		return fmt.Errorf("no bridge holds the guest's address %s", guest)
	}
	if has {
		return nil
	}
	var o bytes.Buffer
	code, err := r.Host.Run(ctx, Cmd{Name: "ifconfig", Args: []string{iface, "alias", EndpointAddress + "/32"}, Stdout: &o, Stderr: &o})
	if err == nil && code != 0 {
		err = fmt.Errorf("exit %d", code)
	}
	if err != nil {
		return fmt.Errorf("ifconfig %s alias %s: %v %s", iface, EndpointAddress, err, strings.TrimSpace(o.String()))
	}
	return nil
}

// bridgeOf reads ifconfig's output: the bridge interface with an IPv4 network holding guest, its
// own address on that network (the guest's gateway and resolver), and whether it has
// EndpointAddress already. Pure.
func bridgeOf(ifconfig string, guest netip.Addr) (iface string, own netip.Addr, hasAlias bool) {
	var cur string
	found := map[string]netip.Addr{}
	alias := map[string]bool{}
	for _, line := range strings.Split(ifconfig, "\n") {
		if line != "" && line[0] != '\t' && line[0] != ' ' {
			cur, _, _ = strings.Cut(line, ":")
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "inet" || f[2] != "netmask" || !strings.HasPrefix(cur, "bridge") {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		if a.String() == EndpointAddress {
			alias[cur] = true
			continue
		}
		bits := maskBits(f[3])
		if bits < 0 {
			continue
		}
		if p, err := a.Prefix(bits); err == nil && p.Contains(guest) {
			found[cur] = a
		}
	}
	for i, a := range found {
		return i, a, alias[i]
	}
	return "", netip.Addr{}, false
}

// Bridge is where a running guest at ip is: its bridge and that bridge's own address there.
func (r *Runtime) Bridge(ctx context.Context, ip netip.Addr) (string, netip.Addr, error) {
	var out bytes.Buffer
	if code, err := r.Host.Run(ctx, Cmd{Name: "ifconfig", Stdout: &out, Stderr: &out}); err != nil || code != 0 {
		return "", netip.Addr{}, fmt.Errorf("ifconfig: %v %s", err, strings.TrimSpace(out.String()))
	}
	iface, own, _ := bridgeOf(out.String(), ip)
	if iface == "" {
		return "", netip.Addr{}, fmt.Errorf("no bridge holds %s", ip)
	}
	return iface, own, nil
}

// maskBits is a hex netmask's prefix length (0xfffffff8: 29), -1 when it isn't one.
func maskBits(hex string) int {
	var m uint32
	if _, err := fmt.Sscanf(hex, "0x%x", &m); err != nil {
		return -1
	}
	n := 0
	for m&0x80000000 != 0 {
		n++
		m <<= 1
	}
	if m != 0 {
		return -1
	}
	return n
}
