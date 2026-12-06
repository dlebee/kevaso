package v1

import (
	"encoding/json"
	"strings"
	"testing"
)

// spec.firewall's admission: the owner's shape passes; an opening with no source (it would open
// nothing), no protocol or a bad one, a bad port or source, a bad interface name, and off with
// allow or trust (they'd do nothing) are refused.
func TestHostFirewallProblems(t *testing.T) {
	ok := []*HostFirewall{
		nil,
		{},
		{Mode: FirewallOn},
		{Mode: FirewallOff},
		{Allow: []FirewallAllow{{Port: "9100", Protocol: "tcp", From: []string{"10.0.0.0/8"}}}, Trust: []string{"eth1"}},
		{Allow: []FirewallAllow{{Port: "8000-8100", Protocol: "UDP", From: []string{"0.0.0.0/0", "::/0", "192.0.2.7", "2001:db8::1"}}}},
		{Trust: []string{"vxlan100", "wg*", "enp1s0f0np0"}},
	}
	for _, f := range ok {
		if p := f.Problems(); len(p) != 0 {
			t.Errorf("%+v refused: %v", f, p)
		}
	}
	for want, f := range map[string]*HostFirewall{
		"from is required":                {Allow: []FirewallAllow{{Port: "9100", Protocol: "tcp"}}},
		"protocol is required":            {Allow: []FirewallAllow{{Port: "9100", From: []string{"10.0.0.0/8"}}}},
		`protocol "icmp": tcp or udp`:     {Allow: []FirewallAllow{{Port: "9100", Protocol: "icmp", From: []string{"10.0.0.0/8"}}}},
		`port "0"`:                        {Allow: []FirewallAllow{{Port: "0", Protocol: "tcp", From: []string{"10.0.0.0/8"}}}},
		`port "9000-8000"`:                {Allow: []FirewallAllow{{Port: "9000-8000", Protocol: "tcp", From: []string{"10.0.0.0/8"}}}},
		`from "10.0.0.0/33"`:              {Allow: []FirewallAllow{{Port: "9100", Protocol: "tcp", From: []string{"10.0.0.0/33"}}}},
		"IPv4-mapped":                     {Allow: []FirewallAllow{{Port: "9100", Protocol: "tcp", From: []string{"::ffff:10.0.0.1"}}}},
		`trust[0]: "a-name-far-too-long"`: {Trust: []string{"a-name-far-too-long"}},
		`trust[0]: "eth 1"`:               {Trust: []string{"eth 1"}},
		`trust[0]: "*"`:                   {Trust: []string{"*"}},
		"mode off with allow or trust":    {Mode: FirewallOff, Trust: []string{"eth1"}},
		`spec.firewall.mode: "maybe"`:     {Mode: "maybe"},
	} {
		if p := strings.Join(f.Problems(), "; "); !strings.Contains(p, want) {
			t.Errorf("%+v: %q, want %q", f, p, want)
		}
	}
}

// port is written as a number (9100) or a range ("8000-8100"), and read back as written.
func TestFirewallPortJSON(t *testing.T) {
	var a FirewallAllow
	if err := json.Unmarshal([]byte(`{"port": 9100, "protocol": "tcp", "from": ["10.0.0.0/8"]}`), &a); err != nil || a.Port != "9100" {
		t.Fatalf("a number: %q %v", a.Port, err)
	}
	if b, _ := json.Marshal(a); !strings.Contains(string(b), `"port":9100`) {
		t.Errorf("a number written back: %s", b)
	}
	if err := json.Unmarshal([]byte(`{"port": "8000-8100"}`), &a); err != nil || a.Port != "8000-8100" {
		t.Fatalf("a range: %q %v", a.Port, err)
	}
	if b, _ := json.Marshal(a); !strings.Contains(string(b), `"port":"8000-8100"`) {
		t.Errorf("a range written back: %s", b)
	}
	if err := json.Unmarshal([]byte(`{"port": true}`), &a); err == nil {
		t.Error("a bool taken as a port")
	}
}
