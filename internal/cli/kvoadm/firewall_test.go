package kvoadm

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// --firewall=off and --firewall off both say it; anything but on or off is refused; unsaid, it
// is "" (a new host's is on, an existing host's stays).
func TestParseFirewall(t *testing.T) {
	base := []string{"root@203.0.113.10", "--kevasod", "/k", "--ssh-key", "/key"}
	for args, want := range map[string]string{"": "", "--firewall=off": "off", "--firewall off": "off", "--firewall=on": "on"} {
		o, err := parseInit(append(base, strings.Fields(args)...))
		if err != nil || o.Firewall != want {
			t.Errorf("%q: %q %v", args, o.Firewall, err)
		}
	}
	if _, err := parseInit(append(base, "--firewall=maybe")); err == nil || !strings.Contains(err.Error(), "--firewall=off") {
		t.Fatalf("a bad value: %v", err)
	}
	o, err := parseWorkerInstall([]string{"--host", "w1=203.0.113.21", "--kevasod", "/k", "--runtime", "docker", "--firewall=off"})
	if err != nil || o.Firewall != "off" || !strings.Contains(WorkerCommand(o), " --firewall=off") {
		t.Fatalf("worker install: %q %v %s", o.Firewall, err, WorkerCommand(o))
	}
	hosts, err := parseSystem([]string{"--host", "a=203.0.113.1", "--host", "b=203.0.113.2", "--kevasod", "/k", "--firewall=off"}, true)
	if err != nil || len(hosts) != 2 || hosts[0].Firewall != "off" || hosts[1].Firewall != "off" {
		t.Fatalf("system install: %v %+v", err, hosts)
	}
}

// UFW or firewalld active: refused, unless this run turns Kevaso's firewall off (then it is the
// host's firewall, and the check says what it must let in).
func TestAssessFirewallOff(t *testing.T) {
	level := func(facts map[string]string) (string, string) {
		for _, r := range Assess(facts) {
			if r.What == "ufw" {
				return r.Level, r.Note
			}
		}
		return "", ""
	}
	if l, n := level(map[string]string{"arch": "x86_64", "ufw": "active"}); l != "fail" || !strings.Contains(n, "--firewall=off") {
		t.Fatalf("on: %s %q", l, n)
	}
	if l, n := level(map[string]string{"arch": "x86_64", "ufw": "active", factFirewallOff: "yes"}); l != "warn" || !strings.Contains(n, "51820") {
		t.Fatalf("off: %s %q", l, n)
	}
}

// --firewall=on|off sets spec.firewall.mode and keeps the Host's allow and trust: on is the mode
// left out, and a firewall with nothing else said is no spec.firewall at all.
func TestWithFirewallMode(t *testing.T) {
	if f := withFirewallMode(nil, v1.FirewallOn); f != nil {
		t.Errorf("on, nothing else: %+v", f)
	}
	if f := withFirewallMode(nil, ""); f != nil {
		t.Errorf("unsaid: %+v", f)
	}
	if f := withFirewallMode(nil, v1.FirewallOff); f == nil || f.Mode != v1.FirewallOff || firewallMode(f) != v1.FirewallOff {
		t.Errorf("off: %+v", f)
	}
	kept := &v1.HostFirewall{Mode: v1.FirewallOff, Allow: []v1.FirewallAllow{{Port: "9100", Protocol: "tcp", From: []string{"10.0.0.0/8"}}}, Trust: []string{"eth1"}}
	f := withFirewallMode(kept, v1.FirewallOn)
	if f == nil || f.Mode != "" || len(f.Allow) != 1 || len(f.Trust) != 1 || firewallMode(f) != v1.FirewallOn {
		t.Errorf("on, with allow and trust: %+v", f)
	}
	if kept.Mode != v1.FirewallOff {
		t.Error("the Host's own spec changed in place")
	}
}
