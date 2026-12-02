//go:build metal

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/internal/fence"
	"kevaso.com/core/internal/worker"
	"kevaso.com/core/sdk/kri"
)

// startTimes is each silo's start on its host: a container's StartedAt, a microVM unit's
// ActiveEnterTimestamp (read over SSH, so it works while the API is down).
func (p *pair) startTimes(ns string, silos ...string) map[string]string {
	p.t.Helper()
	out := map[string]string{}
	for _, n := range silos {
		s := p.c1.silo(ns, n)
		host := map[string]*mt{metalHost: p.c1, metalHost2: p.c2}[s.Status.Host]
		if host == nil {
			p.t.Fatalf("%s isn't placed", n)
		}
		if s.Spec.Runtime == "cloud-hypervisor" {
			unit := cloudhypervisor.NamesFor(kri.ID{Namespace: s.Namespace, Name: s.Name, UID: s.UID}).Unit
			out[n] = s.Status.Host + " " + strings.TrimSpace(host.mustSh("systemctl show -p ActiveEnterTimestamp,ActiveState "+unit))
			continue
		}
		out[n] = s.Status.Host + " " + strings.TrimSpace(host.mustSh("docker ps -q --filter label=kevaso.com/uid="+s.UID+" | xargs -r docker inspect -f '{{.Name}} {{.State.StartedAt}}' | sort"))
	}
	return out
}

func sameStarts(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	ok := true
	for k, v := range before {
		if after[k] != v || strings.Contains(v, "inactive") {
			t.Errorf("%s: %s %q → %q", what, k, v, after[k])
			ok = false
		}
	}
	if ok {
		t.Logf("%s: no silo restarted", what)
	}
}

// TestMetal2ShortCut is the API unreachable from the worker for less than the shortest after a
// silo may ask for (§0.7): a 15-second cut changes nothing. The silo that asked to stop without
// the control plane (onControlPlaneLoss: Stop, after 30s, onHostLoss: Recreate) is neither
// stopped nor started elsewhere, no silo restarts, and the host is Ready again.
//
// Listens on nothing outside.
func TestMetal2ShortCut(t *testing.T) {
	p := metal2(t)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "shortcut2"
	c.namespace(ns)
	t.Cleanup(p.uncut)
	c.apply(boxEcho(ns, "stay", 8080) + on(metalHost2) + "---\n" + boxEcho(ns, "moves", 8080) + on(metalHost2) + "  availability: { onHostLoss: Recreate }\n---\n" +
		boxEcho(ns, "stops", 8080) + on(metalHost2) + "  availability: { onControlPlaneLoss: Stop, after: 30s, onHostLoss: Recreate }\n---\n" +
		vmEcho(ns, "vm", 8080) + on(metalHost2))
	c.waitRunning(ns, 20*time.Minute, "stay", "moves", "stops", "vm")
	names := []string{"stay", "moves", "stops", "vm"}
	before := p.startTimes(ns, names...)
	const cut = 15 * time.Second
	if v1.MinStopAfter <= cut+worker.DefaultHeartbeat {
		t.Fatalf("the shortest after (%s) isn't longer than the cut plus a heartbeat", v1.MinStopAfter)
	}
	p.cut()
	time.Sleep(cut)
	p.uncut()
	t.Logf("machine 2 cut off for %s, then back", cut)
	c.eventually(metalHost2+" is Ready", 2*time.Minute, func() (bool, string) { return c.hostReady(metalHost2) })
	time.Sleep(45 * time.Second) // past the Stop silo's after + margin, counted from the cut
	sameStarts(t, "a 15s cut", before, p.startTimes(ns, names...))
	if h := c.silo(ns, "stops").Status.Host; h != metalHost2 {
		t.Errorf("the Stop silo was started elsewhere (%s) after a cut shorter than its after", h)
	}
}

// TestMetal2RebootMidMove is the worker rebooted while a silo moves off it: the move completes
// on the other host and the rebooted one keeps no copy.
//
// Listens on nothing outside.
func TestMetal2RebootMidMove(t *testing.T) {
	p := metal2(t)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "midmove2"
	c.namespace(ns)
	c.apply(boxEcho(ns, "web", 8080) + "  availability: { onHostLoss: Recreate }\n") // a container moves only as a fresh copy
	c.waitRunning(ns, 10*time.Minute, "web")
	if c.silo(ns, "web").Status.Host != metalHost2 {
		c.must("", "move", "silo", "web", "-n", ns, "--to", metalHost2, "--recreate")
		c.eventually("web on "+metalHost2, 5*time.Minute, func() (bool, string) {
			s := c.silo(ns, "web")
			return s.Status.Host == metalHost2 && s.Status.Phase == "Running" && s.Status.MovingFrom == "", s.Status.Host
		})
	}
	uid := c.silo(ns, "web").UID
	boot := strings.TrimSpace(p.c2.mustSh("cat /proc/sys/kernel/random/boot_id"))
	c.must("", "move", "silo", "web", "-n", ns, "--to", metalHost, "--recreate")
	_, _ = p.c2.sh("nohup sh -c 'sleep 1; systemctl reboot' >/dev/null 2>&1 &")
	_ = p.m2.d.Close()
	t.Log("moving web off machine 2, which reboots")
	p.waitBack(boot)
	c.eventually("the move completes on "+metalHost, 15*time.Minute, func() (bool, string) {
		s := c.silo(ns, "web")
		return s.Status.Host == metalHost && s.Status.Phase == "Running" && s.Status.MovingFrom == "", fmt.Sprint(s.Status.Host, s.Status.Phase, s.Status.MovingFrom)
	})
	c.eventually("machine 2 keeps no copy", 5*time.Minute, func() (bool, string) {
		out, _ := p.c2.sh("docker ps -aq --filter label=kevaso.com/uid=" + uid)
		return strings.TrimSpace(out) == "", out
	})
}

// waitBack waits for machine 2 to come back from a reboot (a new boot, the pinned host key) and
// be Ready.
func (p *pair) waitBack(boot string) {
	p.t.Helper()
	p.c1.eventually("machine 2 is back (a new boot, the pinned host key)", 15*time.Minute, func() (bool, string) {
		out, err := p.c2.sh("cat /proc/sys/kernel/random/boot_id")
		if err != nil {
			_ = p.m2.d.Close()
			return false, err.Error()
		}
		return strings.TrimSpace(out) != boot, out
	})
	p.c1.eventually(metalHost2+" Ready", 10*time.Minute, func() (bool, string) {
		h := p.c1.hostNamed(metalHost2)
		return hostIs(*h, "Ready"), fmt.Sprint(h.Status.Conditions)
	})
}

// TestMetal2Upgrade is kvoadm upgrade in place across both machines: kevasod rebuilt from the
// tree with another version string, every host reports it afterwards, and no silo restarted.
//
// Listens on nothing outside.
func TestMetal2Upgrade(t *testing.T) {
	p := metal2(t)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "upgrade2"
	c.namespace(ns)
	c.apply(boxEcho(ns, "a", 8080) + on(metalHost) + "---\n" + boxEcho(ns, "b", 8080) + on(metalHost2) + "---\n" + vmEcho(ns, "vm", 8080) + on(metalHost2))
	c.waitRunning(ns, 20*time.Minute, "a", "b", "vm")
	before := p.startTimes(ns, "a", "b", "vm")
	// A patch above the tree's own v0.0.0-dev, higher on every run (a kept cluster upgrades again).
	version := "v0.0." + strconv.FormatInt(time.Now().Unix()/60, 10) + "-e2e"
	bin := filepath.Join(t.TempDir(), "kevasod")
	build := exec.CommandContext(c.ctx, "go", "build", "-o", bin, "-ldflags", "-X kevaso.com/core/internal/version.Version="+version, "kevaso.com/core/cmd/kevasod")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+p.m1.arch, "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	var o bytes.Buffer
	if code := kvoadm.Run(c.ctx, []string{"upgrade", "--kevasod", bin, "--ssh-key", p.m1.cfg.KeyFile, "--version", version}, strings.NewReader(""), &o, &o); code != 0 {
		t.Fatalf("kvoadm upgrade: exit %d\n%s", code, o.String())
	}
	t.Logf("kvoadm upgrade:\n%s", o.String())
	for _, name := range []string{metalHost, metalHost2} {
		c.eventually(name+" runs "+version, 5*time.Minute, func() (bool, string) {
			h := c.hostNamed(name)
			return h.Status.Version == version && hostIs(*h, "Ready"), h.Status.Version
		})
	}
	c.waitRunning(ns, 5*time.Minute, "a", "b", "vm")
	sameStarts(t, "an upgrade", before, p.startTimes(ns, "a", "b", "vm"))
}

// TestMetal2MoveUnlikeStorage is a move between hosts whose storage differs (machine 1's
// loop file, machine 2's real disk when one is named): a container silo goes there and back and
// runs on each, from a fresh root each time (a moved container's root is made afresh; only a
// movable storage class carries data, and these hosts have none). A microVM's disk can't move
// with its data (it's pinned): what it says.
//
// Listens on nothing outside.
func TestMetal2MoveUnlikeStorage(t *testing.T) {
	p := metal2(t)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "unlike2"
	c.namespace(ns)
	c.apply(boxEcho(ns, "web", 8080) + "  availability: { onHostLoss: Recreate }\n---\n" + vmEcho(ns, "vm", 8080) + on(metalHost2)) // on machine 2: machine 1 may be small (a 2-vCPU system node), and web moves there
	c.waitRunning(ns, 20*time.Minute, "web", "vm")
	if out, code := c.in(ns, "web", "head -c 16M /dev/urandom > /root/blob && sync"); code != 0 {
		t.Fatalf("write: %d %s", code, out)
	}
	for i := 0; i < 2; i++ {
		from := c.silo(ns, "web").Status.Host
		to := map[string]string{metalHost: metalHost2, metalHost2: metalHost}[from]
		c.must("", "move", "silo", "web", "-n", ns, "--to", to, "--recreate")
		c.eventually("web on "+to, 10*time.Minute, func() (bool, string) {
			s := c.silo(ns, "web")
			return s.Status.Host == to && s.Status.Phase == "Running" && s.Status.MovingFrom == "", s.Status.Host + " " + s.Status.Phase
		})
		got, _ := c.in(ns, "web", "test -e /root/blob && echo kept || echo fresh")
		c.expect(fmt.Sprintf("%s → %s: it runs there, from a fresh root", from, to), got, "fresh")
		if _, code := c.in(ns, "web", "head -c 1M /dev/urandom > /root/blob && sync"); code != 0 {
			t.Errorf("it can't write on %s's storage", to)
		}
	}
	if out, code := c.kvo("", "move", "silo", "vm", "-n", ns, "--to", metalHost); code == 0 {
		t.Errorf("a microVM moved: %s", out)
	} else if strings.Contains(out, "not enough") { // refused for room, not for its disk: proves nothing
		t.Errorf("the microVM's move was refused for room on %s, not for its disk: %s", metalHost, strings.TrimSpace(out))
	} else {
		t.Logf("a microVM between unlike storage: %s", strings.TrimSpace(out))
	}
}

// hostLeaks is what a host holds of silos: compared before and after the soak.
func (p *pair) hostLeaks(c *mt) map[string]string {
	p.t.Helper()
	got := map[string]string{}
	for k, script := range map[string]string{
		"taps and veths":       `ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -c '^kv[tp]' || true`,
		"bridge ports":         `bridge link show 2>/dev/null | grep -c 'master kvbr0' || true`,
		"nft rules":            `nft -a list ruleset 2>/dev/null | grep -c 'handle' || true`,
		"secret tmpfs mounts":  `grep -c ' /run/kevaso-secrets' /proc/mounts || true`,
		"logical volumes":      `lvs --noheadings -o lv_name kevaso 2>/dev/null | grep -c 'kv-' || true`,
		"VMMs":                 `pgrep -c -x "$(printf %.15s cloud-hypervisor)" || true`,
		"containers":           `docker ps -aq | wc -l`,
		"container volumes":    `docker volume ls -q | wc -l`,
		"silo state dirs":      `ls /var/lib/kevaso-silos /var/lib/kevaso-containers 2>/dev/null | grep -vc ':$' || true`,
		"kevaso-silo-* units":  `systemctl list-units --all --plain --no-legend 'kevaso-silo-*' | wc -l`,
		"fence record entries": `grep -o '"uid"' ` + fence.Dir + `/` + fence.RecordFile + ` 2>/dev/null | wc -l`,
	} {
		got[k] = strings.TrimSpace(c.mustSh(script))
	}
	return got
}

// TestMetal2Soak is 30 silos (mixed runtimes, both hosts) made, checked by name from a silo,
// and deleted, three times over; afterwards neither host holds more than before: taps, bridge
// ports, nft rules, secret mounts, logical volumes, VMMs, containers, state, units, names. It
// tests churn, not capacity: each soak silo requests 100m CPU (a microVM is still made 1 vCPU),
// so the 30 fit on any pair of test machines with a few CPUs free each.
//
// Listens on nothing outside.
func TestMetal2Soak(t *testing.T) {
	p := metal2(t)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "soak2"
	c.namespace(ns)
	c.apply(vmEcho(ns, "probe", 8080) + on(metalHost))
	c.waitRunning(ns, 15*time.Minute, "probe")
	before := map[string]map[string]string{metalHost: p.hostLeaks(p.c1), metalHost2: p.hostLeaks(p.c2)}
	const n = 30
	for round := 1; round <= 3; round++ {
		var b strings.Builder
		var names []string
		for i := 0; i < n; i++ {
			name := fmt.Sprintf("s%02d", i)
			names = append(names, name)
			// Machine 1 (the probe on it) takes one in three, machine 2 the rest. Each asks for
			// 100m CPU, which is what the scheduler counts: 20 silos are 2 CPUs on machine 2.
			host := metalHost2
			if i%3 == 0 {
				host = metalHost
			}
			doc := boxEcho(ns, name, 8080)
			if i%5 == 0 {
				doc = vmEcho(ns, name, 8080)
				doc = strings.Replace(doc, "memory: 768Mi", "memory: 512Mi", 1)
			}
			doc = strings.Replace(doc, "requests: { cpu: 1,", "requests: { cpu: 100m,", 1)
			b.WriteString(doc + on(host) + "  ports: [{ name: http, port: 8080 }]\n  services:\n    - ports: [{ port: http, allowFrom: [probe] }]\n---\n")
		}
		c.apply(b.String())
		c.waitRunning(ns, 30*time.Minute, names...)
		for _, name := range names {
			c.eventually(fmt.Sprintf("round %d: %s answers by name", round, name), 2*time.Minute, func() (bool, string) {
				out, _ := c.in(ns, "probe", "curl -sS --max-time 5 http://"+name+":8080/")
				return strings.Contains(out, name+" 8080"), out
			})
		}
		for _, name := range names {
			c.must("", "delete", "silo", name, "-n", ns)
		}
		c.eventually(fmt.Sprintf("round %d: all deleted", round), 10*time.Minute, func() (bool, string) {
			out, _ := c.kvo("", "get", "silos", "-n", ns, "-o", "json")
			return len(metalSilos(out)) == 1, fmt.Sprint(len(metalSilos(out)), " left")
		})
		gone, _ := c.in(ns, "probe", "getent ahostsv4 s00 || echo none")
		if !strings.Contains(gone, "none") {
			t.Errorf("round %d: a deleted silo's name still resolves: %s", round, gone)
		}
		t.Logf("round %d done", round)
	}
	time.Sleep(30 * time.Second)
	for host, c2 := range map[string]*mt{metalHost: p.c1, metalHost2: p.c2} {
		after := p.hostLeaks(c2)
		for k, v := range before[host] {
			if after[k] != v {
				t.Errorf("%s: %s %s before, %s after three rounds", host, k, v, after[k])
			}
		}
		b, _ := json.Marshal(after)
		t.Logf("%s after the soak: %s", host, b)
	}
}
