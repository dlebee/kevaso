package kvoadm

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// --ssh-wait is one of the login flags every command that logs in shares: a duration or seconds,
// 0 for one attempt, never negative; not given, sshboot's default. Multi-host commands give it to
// every host.
func TestSSHWaitIsALoginFlagEveryHostGets(t *testing.T) {
	for v, want := range map[string]time.Duration{"90s": 90 * time.Second, "2m": 2 * time.Minute, "45": 45 * time.Second, "0": 0} {
		o, err := parseTarget([]string{"--ssh-wait", v, "203.0.113.1"})
		if err != nil || o.SSHWait == nil || *o.SSHWait != want {
			t.Fatalf("--ssh-wait %s: %v %v, want %v", v, o.SSHWait, err, want)
		}
	}
	for _, v := range []string{"-5s", "soon"} {
		if _, err := parseTarget([]string{"--ssh-wait", v, "203.0.113.1"}); err == nil || !strings.Contains(err.Error(), "--ssh-wait") {
			t.Fatalf("--ssh-wait %s: %v, want it refused", v, err)
		}
	}
	if o, err := parseTarget([]string{"203.0.113.1"}); err != nil || o.SSHWait != nil {
		t.Fatalf("not given: %v %v, want nil (sshboot's default)", o.SSHWait, err)
	}
	if o, _, err := parseBackup([]string{"203.0.113.1", "--output", t.TempDir() + "/b.kvb", "--ssh-wait", "30s"}); err != nil || o.SSHWait == nil || *o.SSHWait != 30*time.Second {
		t.Fatalf("backup: %v %v", o.SSHWait, err)
	}
	hosts, err := parseSystem([]string{"--kevasod", "/k", "--ssh-wait", "2m", "--host", "203.0.113.1", "--host", "203.0.113.2", "--host", "203.0.113.3"}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if h.SSHWait == nil || *h.SSHWait != 2*time.Minute {
			t.Fatalf("system install: %s has %v, want 2m", h.Name, h.SSHWait)
		}
	}
	w, err := parseWorkerInstall([]string{"--host", "w1=203.0.113.20", "--kevasod", "/k", "--ssh-wait", "0"})
	if err != nil || w.SSHWait == nil || *w.SSHWait != 0 {
		t.Fatalf("worker install: %v %v", w.SSHWait, err)
	}
}

// The target dialHost connects to: the wait (default, one attempt for 0, or as given) and what it
// says while it waits.
func TestTheSSHTargetWaitsAndSaysSo(t *testing.T) {
	zero, two := time.Duration(0), 2*time.Minute
	for _, c := range []struct {
		wait *time.Duration
		want time.Duration
	}{{nil, 0}, {&zero, -1}, {&two, two}} {
		if got := (InitOptions{SSHWait: c.wait}).sshTarget("203.0.113.2:22", &bytes.Buffer{}).Wait; got != c.want {
			t.Fatalf("SSHWait %v: Target.Wait %v, want %v", c.wait, got, c.want)
		}
	}
	var out bytes.Buffer
	(InitOptions{Name: "cp2", Address: "203.0.113.2"}).sshTarget("203.0.113.2:22", &out).Waiting("connection reset")
	if got := out.String(); got != "→ waiting for SSH on cp2 (203.0.113.2:22): connection reset\n" {
		t.Fatalf("said %q", got)
	}
}
