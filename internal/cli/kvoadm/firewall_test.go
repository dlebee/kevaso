package kvoadm

import (
	"strings"
	"testing"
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
