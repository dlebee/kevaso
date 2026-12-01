package tart

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

func pfSilos() []PFSilo {
	g := netip.MustParseAddr
	return []PFSilo{
		{Key: "dev/open", Iface: "bridge100", IP: g("192.168.97.146"), Resolver: g("192.168.97.145"),
			GatePorts: []v1.PortRange{{From: 443, To: 443}}},
		{Key: "dev/agent", Iface: "bridge100", IP: g("192.168.97.154"), Resolver: g("192.168.97.153"), Restricted: true,
			GatePorts: []v1.PortRange{{From: 443, To: 443}, {From: 8443, To: 8443}},
			Egress: []v1.ParsedEgress{
				{Prefix: netip.MustParsePrefix("203.0.113.7/32"), Ports: []v1.PortRange{{From: 5432, To: 5432}}, Protocols: []string{"tcp"}},
				{Prefix: netip.MustParsePrefix("198.51.100.0/24")},
				{Host: "api.github.com", Ports: []v1.PortRange{{From: 443, To: 443}}},
			}},
	}
}

// Every guest: the endpoint, nothing else link-local, its gated ports to the gate. A selected one:
// its resolver and CIDR rules, closed ranges never, then nothing.
func TestPFRules(t *testing.T) {
	got := PFRules(pfSilos(), 15001)
	for _, want := range []string{
		"rdr pass on bridge100 inet proto tcp from 192.168.97.146 to ! 169.254.0.0/16 port { 443 } -> 127.0.0.1 port 15001",
		"rdr pass on bridge100 inet proto tcp from 192.168.97.154 to ! 169.254.0.0/16 port { 443, 8443 } -> 127.0.0.1 port 15001",
		"pass in quick on bridge100 inet proto tcp from 192.168.97.146 to 169.254.42.1 port { 80, 3128 }",
		"block drop in quick on bridge100 inet from 192.168.97.146 to 169.254.0.0/16",
		"pass in quick on bridge100 inet proto { tcp, udp } from 192.168.97.154 to 192.168.97.153 port 53",
		"pass in quick on bridge100 inet proto tcp from 192.168.97.154 to 203.0.113.7/32 port { 5432 }",
		"pass in quick on bridge100 inet proto udp from 192.168.97.154 to 198.51.100.0/24",
		"block drop in quick on bridge100 inet from 192.168.97.154 # dev/agent: selected, nothing else",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "from 192.168.97.146 # dev/open: selected") || strings.Contains(got, "api.github.com") {
		t.Errorf("an open silo restricted, or a name in pf:\n%s", got)
	}
	// rdr before filter, as pf's grammar wants; the closed ranges before a selected silo's rules.
	if strings.Index(got, "rdr ") > strings.Index(got, "pass in") {
		t.Errorf("translation after filtering:\n%s", got)
	}
	if a, b := strings.Index(got, "from 192.168.97.154 to { 10.62.0.0/16"), strings.Index(got, "to 198.51.100.0/24"); a < 0 || a > b {
		t.Errorf("closed ranges not first for a selected silo:\n%s", got)
	}
	if PFRules([]PFSilo{{Key: "x", Iface: "bridge100; pass", IP: netip.MustParseAddr("192.168.97.2")}}, 15001) != "" {
		t.Error("an odd interface name written")
	}
}

// pfctl itself reads them (parse only, no root, nothing loaded): on a Mac.
func TestPFRulesParse(t *testing.T) {
	if _, err := exec.LookPath("pfctl"); err != nil {
		t.Skip("no pfctl here")
	}
	p := filepath.Join(t.TempDir(), "kevaso.pf")
	if err := os.WriteFile(p, []byte(PFRules(pfSilos(), 15001)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("pfctl", "-n", "-f", p).CombinedOutput(); err != nil {
		t.Fatalf("pfctl -n: %v\n%s", err, out)
	}
}
