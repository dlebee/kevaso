//go:build metal

package e2e

import (
	"bytes"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/sdk/kri"
)

// TestMetal2RestoreDeletesWhatItDoesntKnow is §0.7's worker side of a restore, on the machines,
// under the owner's rule (a copy the store has elsewhere or not at all is assumed lost): a backup
// of the cluster, then a microVM with a volume made on machine 2, then machine 1's control plane
// reset and restored from that backup (kvoadm system install --restore: a new history). Machine 2
// accepts the restored control plane (it isn't held). The silo the restored state doesn't know is
// deleted there, its own root disk with it; its local volume stays, with its data, and the Host
// lists nothing kept. It re-makes machine 1's control plane, so it runs late (before the disk
// reset).
//
// Listens on nothing outside.
func TestMetal2RestoreDeletesWhatItDoesntKnow(t *testing.T) {
	p := metal2(t)
	if p.recoveryKey == "" {
		t.Skip("needs the cluster this run made (its recovery key): not with KEVASO_METAL_REUSE")
	}
	p.ensureTwoWorkers()
	c := p.c1
	ns := "restore2"
	c.namespace(ns)
	cfg1 := p.m1.cfg
	sshArgs := []string{cfg1.SSHTarget(), "--ssh-port", strconv.Itoa(cfg1.Port), "--ssh-key", cfg1.KeyFile, "--host-key", cfg1.HostKey}
	kvoadmRun := func(stdin string, args ...string) string {
		t.Helper()
		var o bytes.Buffer
		if code := kvoadm.Run(c.ctx, args, strings.NewReader(stdin), &o, &o); code != 0 {
			t.Fatalf("kvoadm %s: exit %d\n%s", args[0], code, metalRedact(o.String()))
		}
		return metalRedact(o.String())
	}
	file := filepath.Join(t.TempDir(), "metal2.kvb")
	t.Log(kvoadmRun("", append(append([]string{"backup"}, sshArgs...), "--output", file)...))

	// After the backup: a microVM with a volume on machine 2.
	c.apply(localClaim(ns, "late-data", "1Gi") + vmEcho(ns, "late", 8080) + on(metalHost2) + "  volumes: [{ name: data, claim: late-data, mountPath: /data }]\n")
	c.waitRunning(ns, 20*time.Minute, "late")
	if out, code := c.in(ns, "late", "echo kept > /data/marker && sync"); code != 0 {
		t.Fatalf("write: %d %s", code, out)
	}
	s := c.silo(ns, "late")
	n := cloudhypervisor.NamesFor(kri.ID{Namespace: ns, Name: "late", UID: s.UID})
	lvs := func(pattern string) string {
		return strings.TrimSpace(p.c2.mustSh("lvs --noheadings -o lv_name kevaso | tr -d ' ' | grep -x '" + pattern + "' | sort | tr '\\n' ' ' || true"))
	}
	volLV := c.localVolumeLV(ns, "late-data") // the claim's Volume's (kvl-VOLUME), not the silo's
	root, vols := lvs(n.LV), lvs(volLV)
	if root == "" || vols == "" {
		t.Fatalf("before the restore: root disk %q, volumes %q", root, vols)
	}
	t.Cleanup(func() { // the volume stays on purpose: removed by hand here
		_, _ = p.c2.sh("for lv in $(lvs --noheadings -o lv_name kevaso | tr -d ' ' | grep -E '^(" + n.LV + "|" + volLV + ")$'); do lvremove -q -y kevaso/$lv; done; true")
	})

	// Machine 1's control plane, reset and restored from the backup.
	_ = p.m1.d.Close()
	t.Log(kvoadmRun("", append(append([]string{"reset"}, sshArgs...), "--force", "--yes", "--wipe-storage")...))
	out := kvoadmRun(p.recoveryKey+"\n", systemInstall(append(sshArgs, "--kevasod", p.bin, "--no-extra-hardening", "--restore", file, "--no-hosts-added",
		"--api-server", metalAPIServerFor(cfg1.ExternalIP, cfg1.Address, p.apiPort), "--external-ip", cfg1.ExternalIP)...)...)
	t.Logf("kvoadm system install --restore:\n%s", out)
	p.mu.Lock()
	p.m1Worker = false // restored as the system node only
	p.mu.Unlock()

	c.eventually(metalHost2+" is Ready with the restored control plane", 10*time.Minute, func() (bool, string) { return c.hostReady(metalHost2) })
	h := c.hostNamed(metalHost2)
	if b := meta.FindCondition(h.Status.Conditions, agent.ConditionControlPlaneBehind); b != nil && b.Status == meta.ConditionTrue {
		t.Errorf("machine 2 holds after a deliberate restore: %s", b.Message)
	}
	if o, code := c.kvo("", "get", "silo", "late", "-n", ns); code == 0 {
		t.Fatalf("the restored state knows the silo made after the backup: %s", o)
	}
	c.eventually("machine 2 deletes its copy, root disk included", 5*time.Minute, func() (bool, string) {
		active := strings.TrimSpace(p.c2.mustSh("systemctl is-active " + n.Unit + " 2>/dev/null || true"))
		file := strings.TrimSpace(p.c2.mustSh("ls /etc/systemd/system/" + n.Unit + " 2>/dev/null || true"))
		r := lvs(n.LV)
		return active != "active" && file == "" && r == "", "unit " + active + " " + file + "; root disk " + r
	})
	if now := lvs(volLV); now != vols {
		t.Errorf("its local volume: %q before, %q after (local volumes stay)", vols, now)
	}
	got := p.c2.mustSh("d=$(mktemp -d); mount -o ro /dev/kevaso/" + volLV + " $d && cat $d/marker; umount $d 2>/dev/null; rmdir $d")
	c.expect("the kept volume has its data", got, "kept")
	if k := meta.FindCondition(c.hostNamed(metalHost2).Status.Conditions, agent.ConditionKeptSilos); k != nil && strings.Contains(k.Message, ns+"/late") {
		t.Errorf("machine 2 still lists it as kept: %s", k.Message)
	}
}
