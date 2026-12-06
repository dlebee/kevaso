package nftables

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/hostfirewall"
)

func addrs(l ...string) []netip.Addr {
	out := make([]netip.Addr, len(l))
	for i, s := range l {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

// A worker: SSH always, the mesh port from its peers only (both families), nothing of a system
// node's, a default drop; forward lets in only what a DNAT made or a reply.
func TestWorkerRules(t *testing.T) {
	got, err := Rules(hostfirewall.Spec{SSHPorts: []int{22, 2222, 22}, MeshPorts: []int{hostfirewall.MeshPort},
		MeshPeers: addrs("203.0.113.10", "2001:db8::10", "::ffff:198.51.100.7", "203.0.113.10")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table inet kevaso-hostfirewall {",
		"type filter hook input priority filter - 1; policy drop;",
		"ct state established,related accept",
		`iifname { "lo", "kvbr0", "kevaso0", "kevaso1", "kvo-sandbox", "docker0", "br-*", "podman*", "cni-*" } accept`,
		"tcp dport { 22, 2222 } accept",
		"ip saddr { 198.51.100.7, 203.0.113.10 } udp dport { 51820 } accept",
		"ip6 saddr { 2001:db8::10 } udp dport { 51820 } accept",
		"icmpv6 type {",
		"nd-neighbor-solicit",
		"ct status dnat accept",
		"ct state new drop",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, not := range []string{"6443", "2380", "\n    udp dport { 51820 } accept"} {
		if strings.Contains(got, not) {
			t.Errorf("a worker's rules have %q:\n%s", not, got)
		}
	}
	// The input chain ends in its policy: nothing after the allowances accepts all.
	if strings.Contains(got, "\n    accept\n") {
		t.Errorf("an unconditional accept:\n%s", got)
	}
}

// A system node opens the API to all, etcd's peer port to the other system nodes only; with a
// host behind NAT in the cluster, the mesh port is open from anywhere.
func TestSystemNodeAndNATRules(t *testing.T) {
	got, err := Rules(hostfirewall.Spec{SSHPorts: []int{22}, MeshPorts: []int{51820}, AnyMeshPeer: true, MeshPeers: addrs("203.0.113.10"),
		SystemNode: true, EtcdPeers: addrs("203.0.113.11", "2001:db8::11")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"tcp dport 6443 accept",
		"ip saddr { 203.0.113.11 } tcp dport 2380 accept",
		"ip6 saddr { 2001:db8::11 } tcp dport 2380 accept",
		"\n    udp dport { 51820 } accept",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "ip saddr { 203.0.113.10 } udp dport") {
		t.Errorf("the mesh port limited to peers with a NAT'd host in the cluster:\n%s", got)
	}
}

// No SSH port: refused, never written. Odd input is dropped, not written.
func TestRulesRefusals(t *testing.T) {
	if _, err := Rules(hostfirewall.Spec{SSHPorts: []int{0, 70000}}); err == nil {
		t.Fatal("a firewall with no SSH port")
	}
	got, err := Rules(hostfirewall.Spec{SSHPorts: []int{22}, Inside: []string{"kvbr0", `x"; accept #`, "waytoolonginterfacename0", "br-*"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `iifname { "kvbr0", "br-*" } accept`) || strings.Contains(got, "accept #") {
		t.Fatalf("interfaces:\n%s", got)
	}
}

// UFW or firewalld active: refused, saying which and how out. UFW's unit running with UFW
// disabled, or either installed and stopped, is fine.
func TestConflicts(t *testing.T) {
	ctx := context.Background()
	host := func(units map[string]string, ufwStatus string) Run {
		return func(_ context.Context, name string, args ...string) (string, int, error) {
			switch name {
			case "systemctl":
				st := units[args[len(args)-1]]
				if st == "" {
					st = "inactive"
				}
				code := 3
				if st == "active" {
					code = 0
				}
				return st + "\n", code, nil
			case "ufw":
				return ufwStatus, 0, nil
			}
			return "", 127, nil
		}
	}
	for name, tc := range map[string]struct {
		units map[string]string
		ufw   string
		want  string
	}{
		"nothing":            {nil, "", ""},
		"ufw unit, disabled": {map[string]string{"ufw": "active"}, "Status: inactive\n", ""},
		"ufw on":             {map[string]string{"ufw": "active"}, "Status: active\n", "ufw is active"},
		"firewalld":          {map[string]string{"firewalld": "active"}, "", "firewalld is active"},
		"both":               {map[string]string{"ufw": "active", "firewalld": "active"}, "Status: active", "ufw and firewalld are active"},
	} {
		got, err := Conflicts(ctx, host(tc.units, tc.ufw))
		if err != nil {
			t.Fatal(err)
		}
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// The rules as nft itself reads them (Linux, CAP_NET_ADMIN): KNI_REAL_NFT=1, as kni's.
func TestRealNFTTakesTheFirewall(t *testing.T) {
	if os.Getenv("KNI_REAL_NFT") != "1" {
		t.Skip("KNI_REAL_NFT=1 runs nft -c on the generated rules (Linux, CAP_NET_ADMIN)")
	}
	dir := t.TempDir()
	for name, s := range map[string]hostfirewall.Spec{
		"worker":  {SSHPorts: []int{22}, MeshPorts: []int{51820}, MeshPeers: addrs("203.0.113.10", "2001:db8::10")},
		"system":  {SSHPorts: []int{22, 2222}, MeshPorts: []int{51820}, AnyMeshPeer: true, SystemNode: true, EtcdPeers: addrs("203.0.113.11", "2001:db8::11")},
		"bare":    {SSHPorts: []int{22}},
		"onepeer": {SSHPorts: []int{22}, MeshPorts: []int{51820}, SystemNode: true},
		"open":    {SSHPorts: []int{22}, Open: true},
		"allow":   {SSHPorts: []int{22}, Allow: []hostfirewall.Allow{{Ports: v1.PortRange{From: 9100, To: 9100}, Protocol: "tcp", From: prefixes("10.0.0.0/8", "2001:db8::/32")}, {Ports: v1.PortRange{From: 8000, To: 8100}, Protocol: "udp", From: prefixes("0.0.0.0/0")}}, Inside: append(slices.Clone(hostfirewall.DefaultInside), "eth1", "wg*")},
		"dns":     {SSHPorts: []int{22}, DNSAddrs: addrs("203.0.113.12", "10.0.0.12", "2001:db8::12")},
	} {
		text, err := Rules(s)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name+".nft")
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("nft", "-c", "-f", p).CombinedOutput(); err != nil {
			t.Errorf("%s: nft -c refused it: %v\n%s\n%s", name, err, out, text)
		}
	}
}

// The driver is the package's own pieces: its name names the kept file, Render is Rules, and
// Conflicts asks the host it was given.
func TestDriver(t *testing.T) {
	d := Driver{Run: func(_ context.Context, name string, args ...string) (string, int, error) {
		if name == "systemctl" && args[len(args)-1] == "firewalld" {
			return "active\n", 0, nil
		}
		return "inactive\n", 3, nil
	}}
	if hostfirewall.KeptFile(d) != "hostfirewall.nftables" {
		t.Fatal(hostfirewall.KeptFile(d))
	}
	s := hostfirewall.Spec{SSHPorts: []int{22}}
	got, err := d.Render(s)
	want, _ := Rules(s)
	if err != nil || got != want {
		t.Fatalf("render: %v", err)
	}
	if why, err := d.Conflicts(context.Background()); err != nil || !strings.Contains(why, "firewalld is active") {
		t.Fatalf("conflicts: %q %v", why, err)
	}
}

// Open (hostfirewall.Track, at start): the table drops nothing, and its ct rule is what makes the
// kernel track every connection from its first packet; the real rules replace it in one step.
func TestOpenRules(t *testing.T) {
	text, err := Rules(hostfirewall.Spec{Open: true, SSHPorts: []int{22}, SystemNode: true, EtcdPeers: addrs("203.0.113.11")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"delete table inet " + Table, "policy accept;", "ct state established,related accept"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	for _, not := range []string{"policy drop", "drop", "forward", "2380"} {
		if strings.Contains(text, not) {
			t.Errorf("%q in the open table:\n%s", not, text)
		}
	}
	if _, err := Rules(hostfirewall.Spec{Open: true}); err == nil {
		t.Error("an open spec with no SSH port was rendered")
	}
}

// A host whose spec.network.dns turns on a DNS listener: 53, UDP and TCP, to those addresses only;
// none asked for, no 53 at all.
func TestDNSRules(t *testing.T) {
	text, err := Rules(hostfirewall.Spec{SSHPorts: []int{22}, DNSAddrs: addrs("203.0.113.12", "2001:db8::12")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip daddr { 203.0.113.12 } meta l4proto { tcp, udp } th dport 53 accept", "ip6 daddr { 2001:db8::12 } meta l4proto { tcp, udp } th dport 53 accept"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	if text, _ := Rules(hostfirewall.Spec{SSHPorts: []int{22}}); strings.Contains(text, "53") {
		t.Errorf("53 opened with no DNS listener asked for:\n%s", text)
	}
}

// The operator's openings: a port (or range) over its protocol from its sources only, an IPv4
// rule for IPv4 sources and an IPv6 one for IPv6 ones; trusted interfaces are inside.
func TestAllowAndTrustRules(t *testing.T) {
	text, err := Rules(hostfirewall.Spec{SSHPorts: []int{22},
		Allow: []hostfirewall.Allow{
			{Ports: v1.PortRange{From: 9100, To: 9100}, Protocol: "tcp", From: prefixes("10.0.0.0/8", "192.0.2.7/32")},
			{Ports: v1.PortRange{From: 8000, To: 8100}, Protocol: "udp", From: prefixes("::/0")},
		},
		Inside: append(slices.Clone(hostfirewall.DefaultInside), "eth1", "wg*")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ip saddr { 10.0.0.0/8, 192.0.2.7 } tcp dport 9100 accept",
		"ip6 saddr { ::/0 } udp dport 8000-8100 accept",
		`"eth1", "wg*" } accept`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
	for _, not := range []string{"ip6 saddr { 10.", "ip saddr { ::", "udp dport 9100", "tcp dport 8000"} {
		if strings.Contains(text, not) {
			t.Errorf("%q in:\n%s", not, text)
		}
	}
	if text, _ := Rules(hostfirewall.Spec{SSHPorts: []int{22}, Allow: []hostfirewall.Allow{{Ports: v1.PortRange{From: 9100, To: 9100}, Protocol: "tcp"}}}); strings.Contains(text, "9100") {
		t.Errorf("an opening with no source opened something:\n%s", text)
	}
}

func prefixes(l ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range l {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}
