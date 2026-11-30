//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/container"
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/cli/kvoadm"
	siloctl "kevaso.com/core/internal/controllers/silo"
	"kevaso.com/core/internal/fence"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/testbed"
)

// TestMoves is design §0.3 on two real workers: a docker silo with no local volume moves with
// kvo move silo NAME --to OTHER (the old host stops it first, then the new one starts it, and
// status.movingFrom clears); a cloud-hypervisor silo, on its host's local disk, is refused as
// pinned; and when a worker loses the control plane, a silo that opted in (onControlPlaneLoss:
// Stop, onHostLoss: Recreate) is stopped there and started nowhere else by itself: it starts there
// again when the worker is back, unless a person moved it meanwhile with --confirm-fenced, and
// then the returning worker deletes its copy (§0.7, the owner's "restart if the silo hasn't
// moved"; a worker that comes back is a bonus). Two copies never run.
//
//	w1  control plane + worker with KVM (cloud-hypervisor) and docker
//	w2  worker with docker
func TestMoves(t *testing.T) {
	r := newRig(t, 50*time.Minute, map[string]testbed.Spec{
		"w1": {Role: "w1", CPUs: 4, Memory: "4GiB", Disk: "30GiB", KVM: true, Shared: true},
		"w2": {Role: "w2", CPUs: 3, Memory: "2GiB", Disk: "20GiB", Shared: true},
	})
	w1IP, w2IP := r.ip("w1"), r.ip("w2")
	t.Logf("w1 %s, w2 %s", w1IP, w2IP)
	r.must(kvoadm.Run, "", systemInstall(append(r.sshArgs("w1"),
		"--name", "w1", "--cluster", "e2e", "--api-server", "https://127.0.0.1:6443", "--internal-ip", w1IP, "--worker",
		"--runtime", "cloud-hypervisor", "--runtime", "docker", "--loop-storage", "20G")...)...)
	useAdminKvo(t, "e2e") // kvo's own context is a plain user; these steps are an admin's
	r.must(kvoadm.Run, "", append(append([]string{"worker", "install", "--host"}, r.sshArgs("w2")...),
		"--name", "w2", "--internal-ip", w2IP, "--server", "https://"+w1IP+":6443", "--runtime", "docker")...)
	t.Logf("kvoadm host list:\n%s", r.must(kvoadm.Run, "", "host", "list"))

	r.must(kvo.Run, `apiVersion: kevaso/v1
kind: Namespace
metadata: { name: mv }
---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: mover, namespace: mv }
spec:
  runtime: docker
  container: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 256Mi } }
  availability: { onHostLoss: Recreate } # a container moves only as a fresh copy
---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: stateless, namespace: mv }
spec:
  runtime: docker
  container: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 256Mi } }
  availability: { onHostLoss: Recreate, onControlPlaneLoss: Stop, after: 30s }
---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: pinned, namespace: mv }
spec:
  runtime: cloud-hypervisor
  vm: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 768Mi } }
  disk: { size: 5Gi }
`, "apply", "-f", "-")
	r.waitRunning("mv", 30*time.Minute, "w1", "mover", "stateless", "pinned")
	wide, _ := r.kvo("", "get", "silos", "-n", "mv", "-o", "wide")
	t.Logf("kvo get silos -o wide:\n%s", wide)

	machineOf := map[string]string{"w1": "w1", "w2": "w2"}
	other := map[string]string{"w1": "w2", "w2": "w1"}
	mainOf := func(s *v1.Silo) string {
		return container.NamesFor(kri.ID{Namespace: s.Namespace, Name: s.Name, UID: s.UID}).Main
	}
	// running says whether the silo's container runs on a host ("running", "stopped" or "absent").
	state := func(host, name string) string {
		out, err := r.sh(machineOf[host], "docker inspect --format '{{.State.Running}}' "+name+" 2>/dev/null || echo absent")
		switch strings.TrimSpace(out) {
		case "true":
			return "running"
		case "false":
			return "stopped"
		}
		if err != nil {
			return "unreachable"
		}
		return "absent"
	}
	// watchHandoff follows a silo's container on both hosts until it runs on to, and fails if it
	// ever runs on both at once.
	watchHandoff := func(what, name, from, to string, within time.Duration) {
		t.Helper()
		deadline := time.Now().Add(within)
		stoppedAt, startedAt := time.Time{}, time.Time{}
		for time.Now().Before(deadline) {
			f, g := state(from, name), state(to, name)
			if f == "running" && g == "running" {
				t.Errorf("%s: two copies run (on %s and %s)", what, from, to)
				return
			}
			if f != "running" && stoppedAt.IsZero() {
				stoppedAt = time.Now()
				t.Logf("%s: stopped on %s (%s)", what, from, f)
			}
			if g == "running" {
				startedAt = time.Now()
				gap := startedAt.Sub(stoppedAt)
				t.Logf("%s: running on %s, %s after it stopped on %s", what, to, gap.Round(time.Second), from)
				if gap > 30*time.Second { // slow: what both agents said meanwhile
					since := stoppedAt.Add(-10 * time.Second).UTC().Format("2006-01-02 15:04:05")
					for _, h := range []string{from, to} {
						j, _ := r.sh(machineOf[h], "journalctl -u kevasod --utc --since '"+since+"' --no-pager | grep -v 'retry in' | tail -25")
						t.Logf("kevasod on %s meanwhile:\n%s", h, j)
					}
				}
				return
			}
			time.Sleep(time.Second)
		}
		t.Errorf("%s: never ran on %s (on %s: %s)\n%s", what, to, from, state(from, name), r.journal(to, 40))
	}

	// 1. A docker silo without local volumes moves, the old host stopping it first.
	mover := r.silo("mv", "mover")
	from, to := mover.Status.Host, other[mover.Status.Host]
	if mover.Status.Movable != "yes: any worker" {
		t.Errorf("mover's movable: %q, want yes: any worker", mover.Status.Movable)
	}
	out := r.must(kvo.Run, "", "move", "silo", "mover", "-n", "mv", "--to", to, "--recreate")
	expect(t, "kvo move silo", out, "moving to "+to+" as a fresh copy from its image; "+from+" stops it first")
	if s := r.silo("mv", "mover"); s.Status.MovingFrom != from && s.Status.Phase != "Running" {
		t.Errorf("right after the move: movingFrom %q, host %s", s.Status.MovingFrom, s.Status.Host)
	}
	watchHandoff("mover", mainOf(mover), from, to, 3*time.Minute)
	r.eventually("the move is done: movingFrom clears", 2*time.Minute, func() (bool, string) {
		s := r.silo("mv", "mover")
		return s.Status.Host == to && s.Status.MovingFrom == "" && s.Status.Phase == "Running", fmt.Sprintf("host %s movingFrom %q phase %s", s.Status.Host, s.Status.MovingFrom, s.Status.Phase)
	})
	r.eventually("the old host let go of it", time.Minute, func() (bool, string) {
		st := state(from, mainOf(mover))
		return st == "absent", st
	})
	if out, code := r.in("mv", "mover", "hostname"); code != 0 {
		t.Errorf("exec after the move: %d %s", code, out)
	}

	// 2. A cloud-hypervisor silo keeps its disk on its host: refused as pinned.
	pinned := r.silo("mv", "pinned")
	if !strings.HasPrefix(pinned.Status.Movable, "no: pinned to") {
		t.Errorf("pinned's movable: %q", pinned.Status.Movable)
	}
	out, code := r.kvo("", "move", "silo", "pinned", "-n", "mv", "--to", other[pinned.Status.Host])
	if code == 0 || !strings.Contains(out, "not movable") {
		t.Errorf("moving a cloud-hypervisor silo: exit %d %q", code, out)
	} else {
		t.Logf("moving a cloud-hypervisor silo: refused: %s", firstLine(out))
	}
	if s := r.silo("mv", "pinned"); s.Status.Host != pinned.Status.Host || s.Status.Phase != "Running" {
		t.Errorf("the refused move changed it: %s %s", s.Status.Host, s.Status.Phase)
	}

	// 3. A Recreate silo on w2 (moved there first if it isn't), and w2 is lost.
	st := r.silo("mv", "stateless")
	if st.Status.Host != "w2" {
		r.must(kvo.Run, "", "move", "silo", "stateless", "-n", "mv", "--to", "w2", "--recreate")
		watchHandoff("stateless to w2", mainOf(st), "w1", "w2", 3*time.Minute)
		r.eventually("stateless is on w2", 2*time.Minute, func() (bool, string) {
			s := r.silo("mv", "stateless")
			return s.Status.Host == "w2" && s.Status.MovingFrom == "" && s.Status.Phase == "Running", s.Status.Host + " " + s.Status.Phase
		})
	}
	name := mainOf(st)

	// Step 3 is §0.7 with the owner's "restart if the silo hasn't moved": w2 stops its copy once
	// it has been without the control plane for the silo's after; the control plane starts nothing
	// elsewhere by itself (Rule 1), however long w2 is gone; when w2 is back it starts the silo
	// there again, unless a person moved it meanwhile (kvo move --confirm-fenced), and then it
	// removes its copy.
	cutoff := fmt.Sprintf(`nft -f - <<'NFT'
table inet cutoff {
  chain out { type filter hook output priority filter; policy accept; ip daddr %[1]s drop; }
  chain in { type filter hook input priority filter; policy accept; ip saddr %[1]s drop; }
}
NFT`, w1IP)
	reconnect := "nft delete table inet cutoff"
	conditionSays := func(want string) (bool, string) {
		s := r.silo("mv", "stateless")
		for _, c := range s.Status.Conditions {
			if c.Type == "HostUnreachable" {
				return strings.Contains(c.Message, want), s.Status.Host + " " + s.Status.Phase + ": " + c.Message
			}
		}
		return false, s.Status.Host + " " + s.Status.Phase + ": no HostUnreachable"
	}
	// stopsThere: w2's copy stops (within its after and the fence's check, when bounded: counted
	// from the last heartbeat, which can be one period old), nothing runs on w1 meanwhile nor for
	// after plus the margin and more once it stopped, and the silo stays w2's, waiting.
	stopsThere := func(what string, at time.Time, bounded bool) {
		t.Helper()
		var stopped time.Time
		hold := stopAfter + siloctl.StopMargin(stopAfter) + 30*time.Second
		for end := at.Add(4 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
			if state("w1", name) == "running" {
				t.Fatalf("%s: a copy runs on w1: the control plane started it elsewhere by itself", what)
			}
			st := state("w2", name)
			if st == "running" {
				if !stopped.IsZero() {
					t.Fatalf("%s: w2's copy runs again while w2 is still without the control plane", what)
				}
				continue
			}
			if stopped.IsZero() {
				stopped = time.Now()
				t.Logf("%s: stopped on w2 (%s) %s after", what, st, stopped.Sub(at).Round(time.Second))
				if most := fence.WorstStopped(stopAfter); bounded && stopped.Sub(at) > most {
					t.Errorf("%s: the copy stopped %s after, past its after and the fence's check (%s)", what, stopped.Sub(at).Round(time.Second), most)
				}
			}
			if time.Since(stopped) > hold {
				break
			}
		}
		if stopped.IsZero() {
			t.Fatalf("%s: w2's copy never stopped (%s)\n%s", what, state("w2", name), r.journal("w2", 40))
		}
		t.Logf("%s: nothing ran on w1 for %s after it stopped on w2", what, hold)
		r.eventually(what+": the silo waits for w2", time.Minute, func() (bool, string) {
			return conditionSays("when w2 is back it starts there again, unless it was moved meanwhile")
		})
	}
	// backOnW2: w2, back, starts the silo there again; never a copy on w1.
	backOnW2 := func(what string) {
		t.Helper()
		r.eventually(what+": w2, back, runs it again", 4*time.Minute, func() (bool, string) {
			if state("w1", name) == "running" {
				t.Fatalf("%s: a copy runs on w1", what)
			}
			s := r.silo("mv", "stateless")
			st := state("w2", name)
			return st == "running" && s.Status.Host == "w2" && s.Status.Phase == "Running", st + " " + s.Status.Host + " " + s.Status.Phase
		})
	}
	w2Ready := func(what string) {
		t.Helper()
		r.eventually(what+": w2 and its docker runtime Ready", 4*time.Minute, func() (bool, string) {
			out, _ := r.kvo("", "get", "hosts")
			for _, l := range strings.Split(out, "\n") {
				if f := strings.Fields(l); len(f) > 1 && f[0] == "w2" {
					return strings.Contains(l, "docker:Ready") && !strings.Contains(l, "NotReady") && !strings.Contains(l, "Lost"), l
				}
			}
			return false, out
		})
	}
	toW2 := func(what string) {
		t.Helper()
		w2Ready(what)
		if s := r.silo("mv", "stateless"); s.Status.Host == "w2" && s.Status.Phase == "Running" {
			return
		}
		r.must(kvo.Run, "", "move", "silo", "stateless", "-n", "mv", "--to", "w2", "--recreate")
		watchHandoff(what, name, "w1", "w2", 3*time.Minute)
		r.eventually(what+": on w2", 2*time.Minute, func() (bool, string) {
			s := r.silo("mv", "stateless")
			return s.Status.Host == "w2" && s.Status.MovingFrom == "" && s.Status.Phase == "Running", s.Status.Host + " " + s.Status.Phase
		})
	}
	sh2 := func(cmd string) {
		t.Helper()
		if out, err := r.sh("w2", cmd); err != nil {
			t.Fatalf("on w2: %s: %v %s", cmd, err, out)
		}
	}

	// 3a. w2's agent is alive but cut off from the control plane: it stops the copy itself, and
	// starts it again once it is back.
	sh2(cutoff)
	stopsThere("w2 cut off", time.Now(), false)
	j, _ := r.sh("w2", "journalctl -u kevasod --no-pager | grep 'no contact with the control plane' | tail -3")
	expect(t, "w2's agent says it stopped it", j, "stopping mv/stateless (onControlPlaneLoss: Stop, after 30s)")
	sh2(reconnect)
	backOnW2("w2 reconnected")

	// 3b. Cut off again, and a person, knowing w2's copy is off, moves the silo to w1
	// (--confirm-fenced, a fresh copy for onHostLoss: Recreate). Back, w2 finds the silo placed on
	// w1 and deletes its copy, its own disk with it, as a kubelet would (the owner: what a worker
	// ran is assumed lost once the store has it elsewhere). Never two copies.
	toW2("moved by a person: stateless back to w2")
	sh2(cutoff)
	stopsThere("w2 cut off again", time.Now(), false)
	out = r.must(kvo.Run, "", "move", "silo", "stateless", "-n", "mv", "--to", "w1", "--confirm-fenced", "--recreate")
	t.Logf("kvo move --confirm-fenced: %s", firstLine(out))
	r.eventually("moved by a person: stateless runs on w1", 3*time.Minute, func() (bool, string) {
		s := r.silo("mv", "stateless")
		return s.Status.Host == "w1" && s.Status.Phase == "Running" && state("w1", name) == "running", s.Status.Host + " " + s.Status.Phase + " " + state("w1", name)
	})
	sh2(reconnect)
	r.eventually("w2, back, deletes its copy (the silo is w1's now)", 3*time.Minute, func() (bool, string) {
		st := state("w2", name)
		if st == "running" {
			t.Fatalf("w2, back, started its copy of a silo moved to w1: two copies")
		}
		return st == "absent", st
	})
	j, _ = r.sh("w2", "journalctl -u kevasod --no-pager --since '-5min' | grep 'removing mv/stateless' | tail -2")
	expect(t, "w2 says why it deleted its copy", j, `placed on "w1" now`)
	if s := r.silo("mv", "stateless"); s.Status.Host != "w1" || state("w1", name) != "running" {
		t.Errorf("after w2 came back: on %s (%s), w1's copy %s", s.Status.Host, s.Status.Phase, state("w1", name))
	}
	w2Ready("w2 back after the move")

	// 3c–3d: w2's kevasod is gone, not just cut off. Its fence (kevaso-fence.service, a unit of
	// its own) stops the opted-in silo after its after; nothing starts on w1; when kevasod is back
	// it starts the silo on w2 again.
	if out, _ := r.sh("w2", "systemctl is-active kevaso-fence.service"); strings.TrimSpace(out) != "active" {
		t.Fatalf("w2's fence isn't running: %q", out)
	}
	gone := func(what, how, back string) {
		t.Helper()
		toW2(what + ": stateless back to w2")
		sh2(how)
		stopsThere(what, time.Now(), true)
		fenced, _ := r.sh("w2", "journalctl -u kevaso-fence --no-pager --since '-5min' | grep 'fence: stopped' | tail -2")
		expect(t, what+": w2's fence stopped it", fenced, "fence: stopped mv/stateless (onControlPlaneLoss: Stop, after 30s)")
		sh2(back)
		backOnW2(what + ": kevasod back")
	}
	// 3c. systemctl stop.
	gone("kevasod stopped", "systemctl stop kevasod", "systemctl start kevasod")
	// 3d. kill -9, and it stays dead (a crash systemd can't restart: Restart=no for this test).
	gone("kevasod killed", "mkdir -p /run/systemd/system/kevasod.service.d && printf '[Service]\\nRestart=no\\n' > /run/systemd/system/kevasod.service.d/e2e-norestart.conf && "+
		"systemctl daemon-reload && kill -9 $(systemctl show -p MainPID --value kevasod) && sleep 2 && ! systemctl is-active --quiet kevasod",
		"rm /run/systemd/system/kevasod.service.d/e2e-norestart.conf && systemctl daemon-reload && systemctl start kevasod")
	// 3e. A quick restart stops nothing: the silo keeps running on w2 throughout.
	toW2("restart")
	if out, err := r.sh("w2", "systemctl restart kevasod"); err != nil {
		t.Fatalf("restart: %v %s", err, out)
	}
	for end := time.Now().Add(stopAfter + 30*time.Second); time.Now().Before(end); time.Sleep(2 * time.Second) {
		if st := state("w2", name); st != "running" {
			t.Fatalf("a quick restart of kevasod: the silo is %s on w2", st)
		}
		if st := state("w1", name); st == "running" {
			t.Fatal("a quick restart of kevasod: a copy runs on w1")
		}
	}
	if s := r.silo("mv", "stateless"); s.Status.Host != "w2" {
		t.Errorf("after a quick restart: on %s", s.Status.Host)
	} else {
		t.Logf("a quick restart of w2's kevasod: the silo kept running on w2 for %s", stopAfter+30*time.Second)
	}
}

// stopAfter is the stateless silo's after (onControlPlaneLoss: Stop).
const stopAfter = 30 * time.Second
