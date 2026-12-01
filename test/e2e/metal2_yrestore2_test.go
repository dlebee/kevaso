//go:build metal

package e2e

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/sdk/kri"
)

// The reset gate's restores: machine 1's control plane reset and restored from a backup while
// machine 2 runs on. They need the cluster this run made (its recovery key).

// restorer backs up the cluster and restores machine 1's control plane from a backup.
type restorer struct {
	p    *pair
	t    *testing.T
	ssh  []string
	file string
}

func newRestorer(t *testing.T, p *pair) *restorer {
	if p.recoveryKey == "" {
		t.Skip("needs the cluster this run made (its recovery key): not with KEVASO_METAL_REUSE")
	}
	cfg := p.m1.cfg
	return &restorer{p: p, t: t, file: filepath.Join(t.TempDir(), "gate.kvb"),
		ssh: []string{cfg.SSHTarget(), "--ssh-port", strconv.Itoa(cfg.Port), "--ssh-key", cfg.KeyFile, "--host-key", cfg.HostKey}}
}

func (r *restorer) kvoadm(stdin string, args ...string) string {
	r.t.Helper()
	var o bytes.Buffer
	if code := kvoadm.Run(r.p.c1.ctx, args, strings.NewReader(stdin), &o, &o); code != 0 {
		r.t.Fatalf("kvoadm %s: exit %d\n%s", args[0], code, metalRedact(o.String()))
	}
	return metalRedact(o.String())
}

func (r *restorer) backup() {
	r.t.Helper()
	r.t.Log(r.kvoadm("", append(append([]string{"backup"}, r.ssh...), "--output", r.file)...))
}

// restore resets machine 1 and restores it from the backup as the system node only; machine 2
// Ready again after.
func (r *restorer) restore() { r.restoreAs(false) }

// restoreAs is restore; worker: machine 1 comes back a worker too (cloud-hypervisor and docker on
// a fresh storage file): the restored state may place silos there again.
func (r *restorer) restoreAs(worker bool) {
	r.t.Helper()
	cfg := r.p.m1.cfg
	_ = r.p.m1.d.Close()
	r.t.Log(r.kvoadm("", append(append([]string{"reset"}, r.ssh...), "--force", "--yes", "--wipe-storage")...))
	args := append(r.ssh, "--kevasod", r.p.bin, "--no-extra-hardening", "--restore", r.file, "--no-hosts-added",
		"--api-server", metalAPIServerFor(cfg.ExternalIP, cfg.Address, r.p.apiPort), "--external-ip", cfg.ExternalIP)
	if worker {
		args = append(args, "--worker", "--runtime", "cloud-hypervisor", "--runtime", "docker", "--loop-storage", metalLoop)
	}
	out := r.kvoadm(r.p.recoveryKey+"\n", systemInstall(args...)...)
	r.t.Logf("kvoadm system install --restore:\n%s", out)
	r.p.mu.Lock()
	r.p.m1Worker = worker
	r.p.mu.Unlock()
	c := r.p.c1
	c.eventually(metalHost2+" is Ready with the restored control plane", 10*time.Minute, func() (bool, string) { return c.hostReady(metalHost2) })
	if worker {
		if err := waitRuntimes(c.ctx, metalHost, "cloud-hypervisor", "docker"); err != nil {
			r.t.Fatal(err)
		}
	}
}

// TestMetal2RestoreDeletesACopyPlacedElsewhere is a restore under the owner's rule (as
// Kubernetes: the restored state is the desired state): a microVM on machine 1 at the backup, then
// moved to machine 2 (onHostLoss: Recreate, kvo move --recreate), a file written there. Machine 1
// is restored from the backup as a worker again, its storage wiped. The restored state places the
// silo on machine 1, so machine 1 runs it, from its image (the file isn't there), and machine 2
// deletes its copy, root disk included, and lists nothing kept. Nothing waits for a person.
// (A local volume can't move, so it has none; TestMetal2RestoreDeletesWhatItDoesntKnow shows a
// deleted copy's local volume staying.)
//
// Listens on nothing outside.
func TestMetal2RestoreDeletesACopyPlacedElsewhere(t *testing.T) {
	p := metal2(t)
	r := newRestorer(t, p)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "restoreplace2"
	c.namespace(ns)
	vm := vmEcho(ns, "vm", 8080) + "  availability: { onHostLoss: Recreate }\n" // kvo move --recreate needs it
	c.apply(vm + on(metalHost))
	c.waitRunning(ns, 20*time.Minute, "vm")
	r.backup()

	// After the backup: moved to machine 2 (a fresh copy there), a file on its disk.
	c.apply(vm) // no host selector: machine 2 may hold it
	c.must("", "move", "silo", "vm", "-n", ns, "--to", metalHost2, "--recreate")
	c.eventually("it runs on machine 2", 15*time.Minute, func() (bool, string) {
		s := c.silo(ns, "vm")
		return s.Status.Host == metalHost2 && s.Status.Phase == "Running", s.Status.Host + " " + s.Status.Phase
	})
	if out, code := c.in(ns, "vm", "echo moved > /root/marker && sync"); code != 0 {
		t.Fatalf("write: %d %s", code, out)
	}
	uid := c.silo(ns, "vm").UID
	n := cloudhypervisor.NamesFor(kri.ID{Namespace: ns, Name: "vm", UID: uid})
	if lv := strings.TrimSpace(p.c2.mustSh("lvs --noheadings -o lv_name kevaso/" + n.LV + " 2>/dev/null || true")); lv == "" {
		t.Fatalf("machine 2 has no root disk %s for it", n.LV)
	}

	r.restoreAs(true)
	c.eventually("the restored state runs it on machine 1", 15*time.Minute, func() (bool, string) {
		s := c.silo(ns, "vm")
		return s.UID == uid && s.Status.Host == metalHost && s.Status.Phase == "Running", s.Status.Host + " " + s.Status.Phase
	})
	c.eventually("machine 2 deletes its copy, root disk included", 5*time.Minute, func() (bool, string) {
		active := strings.TrimSpace(p.c2.mustSh("systemctl is-active " + n.Unit + " 2>/dev/null || true"))
		file := strings.TrimSpace(p.c2.mustSh("ls /etc/systemd/system/" + n.Unit + " 2>/dev/null || true"))
		lv := strings.TrimSpace(p.c2.mustSh("lvs --noheadings -o lv_name kevaso/" + n.LV + " 2>/dev/null || true"))
		return active != "active" && file == "" && lv == "", "unit " + active + " " + file + "; root disk " + lv
	})
	got, _ := c.in(ns, "vm", "cat /root/marker 2>&1 || true")
	if strings.Contains(got, "moved") {
		t.Errorf("machine 1's copy has machine 2's file: %q (it starts from its image)", got)
	}
	if k := meta.FindCondition(c.hostNamed(metalHost2).Status.Conditions, agent.ConditionKeptSilos); k != nil && strings.Contains(k.Message, ns+"/vm") {
		t.Errorf("machine 2 lists it as kept: %s", k.Message)
	}
	st := r.kvoadm("", "restore", "status")
	t.Logf("restore status:\n%s", st)
	if !strings.Contains(st, "history") {
		t.Errorf("restore status names no history:\n%s", st)
	}
	c.must("", "delete", "silo", "vm", "-n", ns)
}

// TestMetal2ResetBackupRestoreWipesOnce is K-110 (b0b95a4): a microVM on machine 2 with a file
// in it. A reset taken back at once wipes nothing. A reset, a backup taken while it is pending,
// the reset applied (the disk made afresh: once), a new file; then machine 1 restored from that
// backup, whose silo still asks for that reset: machine 2 says it was applied here already, the
// disk is the same logical volume and the new file is there (not wiped twice).
//
// Listens on nothing outside.
func TestMetal2ResetBackupRestoreWipesOnce(t *testing.T) {
	p := metal2(t)
	r := newRestorer(t, p)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "resetonce2"
	c.namespace(ns)
	c.apply(vmEcho(ns, "vm", 8080) + on(metalHost2))
	c.waitRunning(ns, 20*time.Minute, "vm")
	n := cloudhypervisor.NamesFor(kri.ID{Namespace: ns, Name: "vm", UID: c.silo(ns, "vm").UID})
	lvTime := func() string { // "" while a reset has it removed and not yet made again
		return strings.TrimSpace(p.c2.mustSh("lvs --noheadings -o lv_time kevaso/" + n.LV + " 2>/dev/null || true"))
	}
	mark := func(v string) {
		if out, code := c.in(ns, "vm", "echo "+v+" > /root/marker && sync"); code != 0 {
			t.Fatalf("write %s: %d %s", v, code, out)
		}
	}
	mark("one")
	t0 := lvTime()
	since := strings.TrimSpace(p.c2.mustSh("date -u '+%Y-%m-%d %H:%M:%S'"))

	// 1. A reset taken back at once.
	old := c.silo(ns, "vm").Spec.Reset
	c.must("", "reset", "silo", "vm", "-n", ns)
	for i := 0; ; i++ {
		var cur v1.Silo
		if err := json.Unmarshal([]byte(c.must("", "get", "silo", "vm", "-n", ns, "-o", "json")), &cur); err != nil {
			t.Fatal(err)
		}
		cur.Spec.Reset = old
		b, _ := json.Marshal(cur)
		if _, code := c.kvo(string(b), "apply", "-f", "-"); code == 0 {
			break
		}
		if i > 20 {
			t.Fatal("couldn't take the reset back")
		}
	}
	c.waitRunning(ns, 10*time.Minute, "vm")
	if now := lvTime(); now != t0 {
		t.Errorf("a reset taken back wiped the disk: %s → %s", t0, now)
	}
	got, _ := c.in(ns, "vm", "cat /root/marker 2>&1")
	c.expect("taken back: its file is there", got, "one")

	// 2. A reset, a backup while it is pending, the reset applied.
	c.must("", "reset", "silo", "vm", "-n", ns)
	pending := c.silo(ns, "vm")
	r.backup()
	t.Logf("backed up with spec.reset %q, Ready %v", pending.Spec.Reset, meta.FindCondition(c.silo(ns, "vm").Status.Conditions, "Ready"))
	c.eventually("the reset applied: a new root disk", 10*time.Minute, func() (bool, string) { now := lvTime(); return now != t0 && now != "", now })
	c.waitRunning(ns, 10*time.Minute, "vm")
	t1 := lvTime()
	got, _ = c.in(ns, "vm", "cat /root/marker 2>&1")
	if strings.TrimSpace(got) == "one" {
		t.Errorf("the reset kept the old file: the disk wasn't made afresh")
	}
	mark("two")

	// 3. Restored from the backup that still asks for the reset.
	r.restore()
	c.eventually("the restored silo runs", 10*time.Minute, func() (bool, string) {
		s := c.silo(ns, "vm")
		return s.Status.Phase == "Running", s.Status.Phase
	})
	time.Sleep(30 * time.Second) // a resync or two on machine 2
	if now := lvTime(); now != t1 {
		t.Errorf("the restore wiped the disk a second time: %s → %s", t1, now)
	}
	got, _ = c.in(ns, "vm", "cat /root/marker 2>&1")
	c.expect("after the restore: the new file is there", got, "two")
	j := p.c2.mustSh("journalctl -u kevasod --no-pager --since '" + since + "' | grep '" + ns + "/vm' | grep -E 'reset|applied|afresh|kept' | tail -10")
	t.Logf("machine 2's journal:\n%s", j)
	if !strings.Contains(j, "was applied here already") {
		t.Errorf("machine 2 didn't say the reset was applied here already")
	}
	if u := meta.FindCondition(c.silo(ns, "vm").Status.Conditions, "Updated"); u == nil || u.Reason != "AlreadyApplied" {
		t.Logf("Updated: %v", u)
	}
}
