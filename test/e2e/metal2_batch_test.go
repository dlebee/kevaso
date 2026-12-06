//go:build metal

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/sdk/kri"
)

// Tests that run on a kept cluster (the long soak's: KEVASO_METAL_REUSE), each in a namespace of
// its own, cleaning up after itself, never touching the soak's namespace and never resetting or
// rebooting a machine.

// anyOf counts the containers of a silo on a machine, every one of them (main, init, pause).
func anyOf(c *mt, uid string) int {
	out, _ := c.sh("docker ps -q --filter label=kevaso.com/uid=" + uid)
	return len(strings.Fields(out))
}

// confirmMove is Rule 1 since FenceStopped: during a cut, the control plane doesn't restart an
// opted-in silo elsewhere by itself (60s watched); a person who knows the copy stopped confirms
// the fence and moves it as a fresh copy.
func confirmMove(t *testing.T, c *mt, ns, name, to string) {
	t.Helper()
	from := c.silo(ns, name).Status.Host
	c.holds("cut off: the control plane doesn't restart "+name+" elsewhere by itself", time.Minute, func() (bool, string) {
		s := c.silo(ns, name)
		return s.Status.Host == from, s.Status.Host
	})
	c.must("", "move", "silo", name, "-n", ns, "--to", to, "--confirm-fenced", "--recreate")
}

// neverBoth asks both machines every half second, from themselves, whether something of the
// silo runs on each; it returns a stop func that says when both did, if ever, and how often it
// asked.
func (p *pair) neverBoth(count func(*mt) int) (stop func() (both string, checks int64)) {
	done := make(chan struct{})
	var bothAt atomic.Value
	var checks atomic.Int64
	go func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			r1, r2 := make(chan int, 1), make(chan int, 1)
			go func() { r1 <- count(p.c1) }()
			go func() { r2 <- count(p.c2) }()
			if a, b := <-r1, <-r2; a > 0 && b > 0 && bothAt.Load() == nil {
				bothAt.Store(fmt.Sprintf("%s (machine 1: %d, machine 2: %d)", time.Now().Format(time.TimeOnly), a, b))
			}
			checks.Add(1)
			time.Sleep(500 * time.Millisecond)
		}
	}()
	return func() (string, int64) {
		close(done)
		s, _ := bothAt.Load().(string)
		return s, checks.Load()
	}
}

// TestMetal2InitStepUnderACut is K-088 on the machines: an opted-in docker silo (onControlPlaneLoss:
// Stop, after 30s, onHostLoss: Recreate) on machine 2 whose init step runs (sleep 300) when the
// cut comes. Within after plus the fence's reaction nothing of it runs on machine 2 (its init
// container included); the control plane restarts it on machine 1 after that; and at no moment
// does anything of it run on both. Contact back: on one host, no InitFailed.
//
// Listens on nothing outside.
func TestMetal2InitStepUnderACut(t *testing.T) {
	p := metal2(t)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "initcut2"
	c.namespace(ns)
	t.Cleanup(p.uncut)
	c.apply(boxEcho(ns, "slow", 8080) + "  availability: { onControlPlaneLoss: Stop, after: 30s, onHostLoss: Recreate }\n" +
		"  init: { when: everyBoot, steps: [{ name: slow, run: \"sleep 300\" }] }\n")
	c.eventually("placed", 5*time.Minute, func() (bool, string) { s := c.silo(ns, "slow"); return s.Status.Host != "", s.Status.Host })
	if c.silo(ns, "slow").Status.Host != metalHost2 {
		c.must("", "move", "silo", "slow", "-n", ns, "--to", metalHost2, "--recreate")
	}
	uid := c.silo(ns, "slow").UID
	short := cloudhypervisor.NamesFor(kri.ID{Namespace: ns, Name: "slow", UID: uid}).Short
	c.eventually("its init step runs on machine 2", 10*time.Minute, func() (bool, string) {
		out, _ := p.c2.sh("docker ps --format '{{.Names}}' | grep -c '^kv-" + short + "-init$' || true")
		return strings.TrimSpace(out) == "1", out
	})
	stop := p.neverBoth(func(h *mt) int { return anyOf(h, uid) })
	p.cut()
	cutAt := time.Now()
	t.Log("machine 2 cut off while the init step runs")
	c.eventually("nothing of it runs on machine 2 (init and pause included)", 30*time.Second+6*time.Second+30*time.Second, func() (bool, string) {
		n := anyOf(p.c2, uid)
		return n == 0, strconv.Itoa(n) + " containers"
	})
	if d := time.Since(cutAt); d > 30*time.Second+6*time.Second+10*time.Second { // a heartbeat's slack
		t.Errorf("machine 2 stopped it %s into the cut, past after + 6s", d.Round(time.Second))
	}
	confirmMove(t, c, ns, "slow", metalHost)
	c.eventually("--confirm-fenced: it starts on machine 1", 5*time.Minute, func() (bool, string) {
		s := c.silo(ns, "slow")
		return s.Status.Host == metalHost, s.Status.Host + " " + s.Status.Phase
	})
	p.uncut()
	c.eventually(metalHost2+" is Ready again", 5*time.Minute, func() (bool, string) { return c.hostReady(metalHost2) })
	time.Sleep(time.Minute)
	if at, n := stop(); at != "" {
		t.Errorf("something of the silo ran on both machines at %s (%d checks)", at, n)
	} else {
		t.Logf("never on both machines: %d checks", n)
	}
	if anyOf(p.c2, uid) != 0 {
		t.Error("machine 2 runs something of it after the cut, though it's machine 1's")
	}
	desc := c.must("", "describe", "silo", "slow", "-n", ns)
	if strings.Contains(desc, "InitFailed") {
		t.Errorf("InitFailed after the cut:\n%s", desc)
	}
}

// TestMetal2RootDiskGoesAfterAConfirmedMove is K-004 as the admin cleanup wave settled it: a
// microVM (no opt-in) moved off machine 2 while that one is cut off (kvo move --confirm-fenced),
// machine 2 back in contact: machine 2 deletes its copy, root disk and all, as a kubelet does (a
// silo's root disk is ephemeral; only declared local Volumes stay, and a local claim pins its
// silo to its host, so such a silo is never moved this way: TestMetalVolumes and
// TestMetal2VolumeDroppedFromSpec cover a local Volume outliving its copy). Nothing is listed as
// kept, and a move back starts afresh from the image (a file written before is gone).
//
// Listens on nothing outside.
func TestMetal2RootDiskGoesAfterAConfirmedMove(t *testing.T) {
	p := metal2(t)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "rootgoes2"
	c.namespace(ns)
	t.Cleanup(p.uncut)
	// The VM must start on machine 2: machine 1 is cordoned while it is placed. No hostSelector,
	// so the confirmed move to machine 1 is still allowed.
	p.kvoadm("host", "drain", metalHost)
	t.Cleanup(func() { p.kvoadm("host", "uncordon", metalHost) })
	c.apply(vmEcho(ns, "vm", 8080) + "  availability: { onHostLoss: Recreate }\n") // --recreate needs it
	c.waitRunning(ns, 20*time.Minute, "vm")
	p.kvoadm("host", "uncordon", metalHost)
	if h := c.silo(ns, "vm").Status.Host; h != metalHost2 {
		t.Fatalf("placed on %s with %s cordoned", h, metalHost)
	}
	if out, code := c.in(ns, "vm", "echo before > /root/marker && sync"); code != 0 {
		t.Fatalf("write: %d %s", code, out)
	}
	s := c.silo(ns, "vm")
	n := cloudhypervisor.NamesFor(kri.ID{Namespace: ns, Name: "vm", UID: s.UID})
	rootLV := func() string {
		return strings.TrimSpace(p.c2.mustSh("lvs --noheadings -o lv_name kevaso | tr -d ' ' | grep -x '" + n.LV + "' || true"))
	}
	if rootLV() == "" {
		t.Fatalf("no root disk %s on machine 2 before the cut", n.LV)
	}
	p.cut()
	c.eventually(metalHost2+" lost", 3*time.Minute, func() (bool, string) {
		h := c.hostNamed(metalHost2)
		return !hostIs(*h, "Ready"), fmt.Sprint(h.Status.Conditions)
	})
	// Confirming the fence is the operator's word: make it true first, on the host.
	p.c2.mustSh("systemctl stop " + n.Unit)
	c.must("", "move", "silo", "vm", "-n", ns, "--to", metalHost, "--confirm-fenced", "--recreate")
	// The cut lifted at once: kept short (the long soak's opted-in silo stops after 2m of one).
	p.uncut()
	c.eventually("it runs on machine 1", 15*time.Minute, func() (bool, string) {
		s := c.silo(ns, "vm")
		return s.Status.Host == metalHost && s.Status.Phase == "Running", s.Status.Host + " " + s.Status.Phase
	})
	c.eventually(metalHost2+" is Ready again", 5*time.Minute, func() (bool, string) { return c.hostReady(metalHost2) })
	c.eventually("machine 2 deletes its copy: the root disk goes", 5*time.Minute, func() (bool, string) {
		l := rootLV()
		return l == "", l
	})
	if a := strings.TrimSpace(p.c2.mustSh("systemctl is-active " + n.Unit + " || true")); a == "active" {
		t.Error("machine 2 runs its old copy")
	}
	if why := p.c2.mustSh("journalctl -u kevasod --no-pager --since '-20min' | grep 'removing " + ns + "/vm from cloud-hypervisor' | tail -1 || true"); !strings.Contains(why, "placed on") {
		t.Errorf("machine 2 doesn't say it removed its copy for the move: %q", why)
	} else {
		t.Logf("machine 2: %s", strings.TrimSpace(why))
	}
	for _, cd := range c.hostNamed(metalHost2).Status.Conditions {
		if strings.Contains(cd.Message, ns+"/vm") {
			t.Errorf("machine 2 still lists the silo: %s %s", cd.Type, cd.Message)
		}
	}
	// A move back to machine 2 starts afresh from the image: nothing of the old copy is left.
	c.must("", "move", "silo", "vm", "-n", ns, "--to", metalHost2, "--recreate")
	c.eventually("it runs on machine 2 again", 15*time.Minute, func() (bool, string) {
		s := c.silo(ns, "vm")
		return s.Status.Host == metalHost2 && s.Status.Phase == "Running", s.Status.Host + " " + s.Status.Phase
	})
	got, _ := c.in(ns, "vm", "test -e /root/marker && echo still || echo fresh")
	c.expect("a fresh disk: the file written before is gone", got, "fresh")
}

// TestMetal2ResetTakenBack is only a new reset request wiping a silo (K-004, the owner's call): a
// container silo with a marker file; kvo reset makes it fresh; spec.reset put back to "" (a
// manifest without it applied again) wipes nothing; a second kvo reset makes it fresh again; and
// spec.reset put back to the first reset's stamp (an older manifest applied again, a value the silo
// already had applied) wipes nothing either. A take-back that lands while a reset is still pulling
// its image is the agent's unit tests' (TestAResetTakenBackDuringItsPullWipesNothing): on a real
// engine the pull of an image a running container holds takes no time, so it can't be timed here.
//
// Listens on nothing outside.
func TestMetal2ResetTakenBack(t *testing.T) {
	p := metal2(t)
	c := p.c1
	ns := "resetback2"
	c.namespace(ns)
	c.apply(boxEcho(ns, "box", 8080))
	c.waitRunning(ns, 10*time.Minute, "box")
	mark := func() {
		t.Helper()
		if out, code := c.in(ns, "box", "echo kept > /root/marker && sync"); code != 0 {
			t.Fatalf("write: %d %s", code, out)
		}
	}
	marker := func() string {
		got, _ := c.in(ns, "box", "cat /root/marker 2>&1 || echo fresh")
		return strings.TrimSpace(got)
	}
	applied := func() string {
		var s v1.Silo
		_ = json.Unmarshal([]byte(c.must("", "get", "silo", "box", "-n", ns, "-o", "json")), &s)
		if s.Status.Image == nil {
			return ""
		}
		return s.Status.Image.Reset
	}
	specReset := func() string { return c.silo(ns, "box").Spec.Reset }
	// kvoReset is kvo reset silo, waited for: the new stamp applied, the silo running on a fresh copy.
	kvoReset := func(step string) string {
		t.Helper()
		before := applied()
		c.must("", "reset", "silo", "box", "-n", ns)
		stamp := specReset()
		c.eventually(step+": the reset applied", 10*time.Minute, func() (bool, string) {
			a := applied()
			return a == stamp && a != before && c.silo(ns, "box").Status.Phase == "Running", a
		})
		c.expect(step+": a fresh copy", marker(), "fresh")
		return stamp
	}
	// putBack sets spec.reset to v as kvo apply of the stored silo would (a manifest applied again),
	// and checks the silo keeps its files for a while: nothing is wiped.
	putBack := func(step, v string) {
		t.Helper()
		for try := 0; ; try++ {
			var cur v1.Silo
			if err := json.Unmarshal([]byte(c.must("", "get", "silo", "box", "-n", ns, "-o", "json")), &cur); err != nil {
				t.Fatal(err)
			}
			cur.Spec.Reset = v
			b, _ := json.Marshal(cur)
			out, code := c.kvo(string(b), "apply", "-f", "-")
			if code == 0 {
				break
			}
			if try >= 5 {
				t.Fatalf("%s: apply: %s", step, out)
			}
		}
		for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Second) {
			if got := marker(); got != "kept" {
				t.Fatalf("%s: the silo was wiped (%q)", step, got)
			}
		}
		t.Logf("%s: nothing wiped", step)
	}

	mark()
	first := kvoReset("kvo reset")
	mark()
	putBack(`spec.reset put back to ""`, "")
	mark()
	kvoReset("a second kvo reset")
	mark()
	putBack("spec.reset put back to the first reset's stamp", first)
}

// TestMetal2DrainDuringAMove is K-070 on the machines: a container moving (as a fresh copy: the
// only way a container moves since control-6) from machine 2 to machine 1, machine 2 cut off just
// after kvo move (so it still holds it), then kvoadm host drain metal-1. Drain either leaves the
// move (status.movingFrom stays metal-2) or re-places the silo (onHostLoss: Recreate), and at no
// moment does it run on both machines.
//
// Listens on nothing outside.
func TestMetal2DrainDuringAMove(t *testing.T) {
	p := metal2(t)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "drainmove2"
	c.namespace(ns)
	t.Cleanup(p.uncut)
	t.Cleanup(func() {
		var o bytes.Buffer
		_ = kvoadm.Run(c.ctx, []string{"host", "uncordon", metalHost, "--cluster", "metal2"}, strings.NewReader(""), &o, &o)
	})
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
	stop := p.neverBoth(func(h *mt) int { return anyOf(h, uid) })
	c.must("", "move", "silo", "web", "-n", ns, "--to", metalHost, "--recreate")
	p.cut() // machine 2 holds it: it can't hand it off now
	t.Log("moving web from machine 2 to machine 1, machine 2 cut off")
	var o bytes.Buffer
	code := kvoadm.Run(c.ctx, []string{"host", "drain", metalHost, "--cluster", "metal2"}, strings.NewReader(""), &o, &o)
	t.Logf("kvoadm host drain %s: exit %d\n%s", metalHost, code, o.String())
	left := strings.Contains(o.String(), "a move from "+metalHost2+" is under way")
	time.Sleep(30 * time.Second) // what the drain set going plays out, machine 2 still cut off
	s := c.silo(ns, "web")
	t.Logf("after the drain: host %q, movingFrom %q, phase %s; on machine 1 %d, on machine 2 %d", s.Status.Host, s.Status.MovingFrom, s.Status.Phase, anyOf(p.c1, uid), anyOf(p.c2, uid))
	switch {
	case left && s.Status.MovingFrom != metalHost2:
		t.Errorf("drain said it leaves the move, but movingFrom is %q", s.Status.MovingFrom)
	case !left && !strings.Contains(o.String(), ns+"/web: recreated elsewhere"):
		t.Errorf("drain neither left the move nor re-placed it")
	}
	if both, checks := stop(); both != "" {
		t.Errorf("it ran on both machines at %s (%d checks)", both, checks)
	} else {
		t.Logf("never on both machines (%d checks)", checks)
	}
}

// TestMetal2IngressRecordDeleted is ingress-3's IB-1 on a real nginx class (K-089, K-090): a
// class of the test's own (ib), its controller on machine 1, Ingresses a, b and new served, one
// held at its last good version (broken). A request loop on machine 1, in the controller's
// network namespace, asks every served host five times a second throughout. The applied record
// deleted from the controller and kevasod restarted: nginx's config is unchanged, no answer
// changed, the class says it's held and why.
// Then the broken Ingress fixed: the class applies, the record is back (0600), still all 200.
//
// Listens on nothing outside (the class's ports are internal).
func TestMetal2IngressRecordDeleted(t *testing.T) {
	p := metal2(t)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "ib2"
	c.namespace(ns, "ingress/a", "ingress/b", "ingress/new", "ingress/broken")
	t.Cleanup(func() {
		for _, a := range [][]string{{"delete", "ingressclass", "ib"}, {"delete", "silo", "ingress-ib", "-n", "kevaso-system"}} {
			_, _ = c.kvo("", a...)
		}
		_, _ = p.c1.sh("systemctl stop kvt-ib-loop 2>/dev/null; true")
	})
	ing := func(name, host, extra string) string {
		return `---
apiVersion: kevaso/v1
kind: Ingress
metadata: { name: ` + name + `, namespace: ` + ns + extra + ` }
spec:
  ingressClass: ib
  hosts: [` + host + `]
  tls: { none: true }
  rules: [{ path: /, service: { name: app, port: http } }]
`
	}
	c.apply(`apiVersion: kevaso/v1
kind: Namespace
metadata: { name: kevaso-system }
---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: ingress-ib, namespace: kevaso-system }
spec:
  runtime: docker
  container: { image: docker.io/library/nginx:1.27 }
` + on(metalHost) + `  ports: [{ name: http, port: 80 }]
  services:
    - ports: [{ port: http }]
---
apiVersion: kevaso/v1
kind: IngressClass
metadata: { name: ib }
spec:
  controller: { driver: nginx, silo: ingress-ib, namespace: kevaso-system }
  hosts:
    - host: "*.ib.test"
      namespaces: [` + ns + `]
---
` + boxEcho(ns, "app", 8080) + `  ports: [{ name: http, port: 8080 }]
  services:
    - ports: [{ port: http }]
` + ing("a", "a.ib.test", "") + ing("b", "b.ib.test", "") + ing("broken", "broken.ib.test", ""))
	c.waitRunning("kevaso-system", 10*time.Minute, "ingress-ib")
	c.waitRunning(ns, 10*time.Minute, "app")
	c.apply(ing("new", "new.ib.test", ""))
	// The requests are made in the controller's own network namespace (nsenter), to nginx on
	// 127.0.0.1: a process on the host doesn't reach a silo's address (kni's hostout drops a new
	// connection onto the bridge unless it is the agent's), and what IB-1 watches is what nginx
	// serves, not the bridge.
	ctl := "docker ps -q --filter label=kevaso.com/name=ingress-ib | head -1"
	inCtl := "nsenter -t $(docker inspect -f '{{.State.Pid}}' $(" + ctl + ")) -n "
	hosts := []string{"a.ib.test", "b.ib.test", "broken.ib.test", "new.ib.test"}
	c.eventually("every served host answers 200", 3*time.Minute, func() (bool, string) {
		for _, h := range hosts {
			if out, _ := p.c1.sh(inCtl + "curl -s -o /dev/null -w '%{http_code}' -H 'Host: " + h + "' http://127.0.0.1/"); out != "200" {
				return false, h + " " + out
			}
		}
		return true, ""
	})
	// broken is served at a good version first, then edited broken: held at that last good one.
	c.apply(ing("broken", "broken.ib.test", ", annotations: { nginx/proxy-body-size: \"lots; return 500\" }"))
	c.eventually("the class holds broken at its last good version", 2*time.Minute, func() (bool, string) {
		out, _ := c.kvo("", "get", "ingressclass", "ib", "-o", "yaml")
		return strings.Contains(out, "ib2/broken"), out
	})
	// The loop: every answer that isn't 200, with its time.
	loop := `mkdir -p /var/lib/kvt-ib; : > /var/lib/kvt-ib/answers.log
systemd-run --unit=kvt-ib-loop sh -c 'while :; do pid=$(docker inspect -f "{{.State.Pid}}" $(` + ctl + `)); for h in ` + strings.Join(hosts, " ") + `; do c=$(nsenter -t "$pid" -n curl -s -m 2 -o /dev/null -w "%{http_code}" -H "Host: $h" http://127.0.0.1/); [ "$c" = 200 ] || echo "$(date +%T.%N) $h $c" >> /var/lib/kvt-ib/answers.log; done; sleep 0.2; done' >/dev/null`
	p.c1.mustSh(loop)
	changed := func() string { return strings.TrimSpace(p.c1.mustSh("cat /var/lib/kvt-ib/answers.log")) }

	// IB-1: the record deleted with routes served, kevasod restarted.
	p.c1.mustSh("docker exec $(" + ctl + ") rm -f /etc/nginx/nginx.conf.kevaso /etc/nginx/nginx.conf.kevaso.next")
	before := p.c1.mustSh("docker exec $(" + ctl + ") nginx -T 2>/dev/null | md5sum")
	p.c1.mustSh("systemctl restart kevasod")
	c.eventually("the API back", 3*time.Minute, func() (bool, string) { out, code := c.kvo("", "get", "hosts"); return code == 0, out })
	time.Sleep(30 * time.Second)
	if after := p.c1.mustSh("docker exec $(" + ctl + ") nginx -T 2>/dev/null | md5sum"); after != before {
		t.Error("IB-1: nginx's config changed with the record gone")
	}
	if ch := changed(); ch != "" {
		t.Errorf("IB-1: answers changed:\n%s", ch)
	} else {
		t.Log("IB-1: no answer changed")
	}
	held, _ := c.kvo("", "get", "ingressclass", "ib", "-o", "json") // JSON: YAML writes the apostrophe twice
	if !strings.Contains(held, "can't tell") {
		t.Errorf("IB-1: the class doesn't say it can't tell what the proxy serves:\n%s", held)
	}
	// The broken Ingress fixed: the class applies, the record is back.
	c.apply(ing("broken", "broken.ib.test", ""))
	c.eventually("the record is back, 0600", 2*time.Minute, func() (bool, string) {
		out, _ := p.c1.sh("docker exec $(" + ctl + ") stat -c %a /etc/nginx/nginx.conf.kevaso")
		return strings.TrimSpace(out) == "600", out
	})
	time.Sleep(10 * time.Second)
	if ch := changed(); ch != "" {
		t.Errorf("answers changed by the end:\n%s", ch)
	}
}
