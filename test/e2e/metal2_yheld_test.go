//go:build metal

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/internal/sshboot"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/testbed/remote"
)

// TestMetal2HeldServesLastState is network-3's N3-4 (K-097, K-122): machine 1's store copied
// aside (kevasod stopped a moment), an EgressPolicy G deleted (another, with no rules, still
// selects the silo), machine 2's last state saved without it;
// then the older store put back (the same history, older): machine 2 holds. A held worker has no
// agent connection (no kvo exec), so the guest logs, every 5s, its egress to G's name and its own
// name's DNS answer. While held: egress to G's name stays refused, the DNS answers as before, and
// kevasod restarted held loads the same rules within seconds. kvoadm host trust-control-plane
// ends the hold (putting a store copy back can't: the control plane wrote past any copy).
//
// Listens on nothing outside. It stops machine 1's control plane three times, a few seconds each.
func TestMetal2HeldServesLastState(t *testing.T) {
	p := metal2(t)
	p.ensureTwoWorkers()
	c := p.c1
	ns := "held2"
	c.namespace(ns, "egresspolicy/g", "egresspolicy/closed")
	// closed selects the vm and opens nothing; G opens example.com. Without G, the vm reaches nothing outside.
	c.apply(egressPolicy(ns, "closed", "egress=held") + egressPolicy(ns, "g", "egress=held", "{ to: example.com }") +
		withLabels(vmEcho(ns, "vm", 8080), "egress: held") + on(metalHost2) + "  ports: [{ name: http, port: 8080 }]\n  services:\n    - ports: [{ port: http }]\n")
	c.waitRunning(ns, 20*time.Minute, "vm")
	// The time on a line is when the try finished. date runs after curl, which waits up to 4s.
	logger := `systemd-run -q --unit kvtlog sh -c 'while true; do code=$(curl -sk -o /dev/null -w %{http_code} -m 4 --resolve example.com:443:203.0.113.9 https://example.com/ 2>/dev/null); dns=$(getent hosts vm.` + ns + `.kevaso | cut -d" " -f1); echo "$(date +%s) $code $dns" >> /root/egress.log; sleep 5; done'`
	if out, code := c.in(ns, "vm", logger); code != 0 {
		t.Fatalf("the guest's logger: %d %s", code, out)
	}
	readLog := func() [][]string {
		out, _ := c.in(ns, "vm", "cat /root/egress.log")
		var rows [][]string
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			if f := strings.Fields(l); len(f) >= 2 {
				rows = append(rows, f)
			}
		}
		return rows
	}
	now := func() int64 {
		var n int64
		fmt.Sscan(strings.TrimSpace(p.c2.mustSh("date +%s")), &n)
		return n
	}
	c.eventually("with G: the guest's egress to example.com answers", 2*time.Minute, func() (bool, string) {
		r := readLog()
		return len(r) > 0 && r[len(r)-1][1] != "000", fmt.Sprint(r[max(0, len(r)-2):])
	})
	rows := readLog()
	dnsBefore := ""
	if last := rows[len(rows)-1]; len(last) > 2 {
		dnsBefore = last[2]
	}
	t.Logf("with G: egress answers; vm.%s.kevaso is %q", ns, dnsBefore)
	if dnsBefore == "" {
		t.Errorf("the silo's own name doesn't resolve in it")
	}

	const store = "/var/lib/kevaso/store.db"
	t.Cleanup(func() { _, _ = p.c1.sh("rm -rf /var/lib/kevaso-kvt-old") })
	p.c1.mustSh("systemctl stop kevasod && mkdir -p /var/lib/kevaso-kvt-old && cp -a " + store + " " + store + "-wal " + store + "-shm /var/lib/kevaso-kvt-old/ 2>/dev/null; systemctl start kevasod")
	c.eventually("the API back", 3*time.Minute, func() (bool, string) { o, code := c.kvo("", "get", "hosts"); return code == 0, o })
	saved := strings.TrimSpace(p.c2.mustSh("stat -c %Y /var/lib/kevaso/last-state.json"))
	c.must("", "delete", "egresspolicy", "g", "-n", ns)
	c.eventually("machine 2 saves its last state without G", 3*time.Minute, func() (bool, string) {
		now := strings.TrimSpace(p.c2.mustSh("stat -c %Y /var/lib/kevaso/last-state.json"))
		return now != saved && strings.TrimSpace(p.c2.mustSh("grep -c '\"name\": *\"g\"' /var/lib/kevaso/last-state.json || true")) == "0", now
	})
	c.eventually("without G: the guest's egress refused", 2*time.Minute, func() (bool, string) {
		r := readLog()
		return r[len(r)-1][1] == "000", fmt.Sprint(r[len(r)-1])
	})

	// trust ends the hold on machine 2, and on machine 1 too when it is a worker: the older
	// store put back holds machine 1's own worker as well (its watermark saw past it), and a
	// worker left held runs nothing new for every test after this one. Machine 2 first: it holds
	// the silo (kvoadm: trust the host the silo is placed on before another).
	trustOne := func(name string, cfg remote.Config) {
		var o bytes.Buffer
		code := kvoadm.Run(c.ctx, []string{"host", "trust-control-plane", cfg.SSHTarget(), "--ssh-port", strconv.Itoa(cfg.Port), "--ssh-key", cfg.KeyFile, "--host-key", cfg.HostKey, "--yes"}, strings.NewReader(""), &o, &o)
		t.Logf("kvoadm host trust-control-plane %s: exit %d\n%s", name, code, metalRedact(o.String()))
	}
	m1Held := func() bool {
		_, err := p.c1.sh(`grep -q '"held":true' /var/lib/kevaso/control-plane-watermark.json`)
		return err == nil
	}
	trust := func() {
		trustOne(metalHost2, p.m2.cfg)
		if m1Held() {
			trustOne(metalHost, p.m1.cfg)
		}
	}
	held := false
	t.Cleanup(func() { // never leave the cluster held
		if held {
			trust()
		}
	})
	p.c1.mustSh("systemctl stop kevasod && rm -f " + store + "-wal " + store + "-shm && cp -a /var/lib/kevaso-kvt-old/store.db* /var/lib/kevaso/ && systemctl start kevasod")
	held = true
	c.eventually("the API back", 3*time.Minute, func() (bool, string) { o, code := c.kvo("", "get", "hosts"); return code == 0, o })
	c.eventually("machine 2 holds (the older store of its history)", 3*time.Minute, func() (bool, string) {
		b := meta.FindCondition(c.hostNamed(metalHost2).Status.Conditions, agent.ConditionControlPlaneBehind)
		return b != nil && b.Status == meta.ConditionTrue, fmt.Sprint(b)
	})
	heldFrom := now()
	t.Logf("held: %s", p.c2.mustSh("journalctl -u kevasod --no-pager --since '-3min' | grep HOLD | tail -1 | cut -c1-300"))
	time.Sleep(30 * time.Second)
	rules := func() string { return strings.TrimSpace(p.c2.mustSh("nft -s list table inet kevaso | md5sum")) }
	before := rules()
	p.c2.mustSh("systemctl restart kevasod")
	restarted := time.Now()
	c.eventually("restarted held: the same rules", time.Minute, func() (bool, string) { r := rules(); return r == before, r })
	t.Logf("the rules back %s after the restart", time.Since(restarted).Round(time.Second))
	time.Sleep(30 * time.Second)
	// trust-control-plane serves the older store, which still has G, so a try in flight then
	// would finish in the hold's window and answer 200. A held worker has no agent, so kvo exec
	// is HostNotConnected: stop the logger over SSH from machine 2, by the unit the guest runs
	// it as. A line already written finished while the worker was still held.
	vm := c.silo(ns, "vm")
	var guest struct {
		IP      string `json:"ip"`
		HostKey string `json:"hostKey"`
	}
	raw := p.c2.mustSh("cat " + cloudhypervisor.NamesFor(kri.ID{Namespace: vm.Namespace, Name: vm.Name, UID: vm.UID}).Dir + "/silo.json")
	if err := json.Unmarshal([]byte(raw), &guest); err != nil || guest.IP == "" || guest.HostKey == "" {
		t.Fatalf("the silo on machine 2: %v\n%s", err, raw)
	}
	// kni's hostout lets only kevasod's cgroup open a new connection onto kvbr0 (a host process
	// doesn't reach a silo), so the ssh runs there, with the agent's own key: the agent's path,
	// taken by hand while the agent is held. One shot, under timeout: nothing stays in that
	// cgroup. Its path is read from systemd, in case the slice differs.
	p.c2.mustSh(fmt.Sprintf(`kh=$(mktemp)
trap 'rm -f "$kh"' EXIT
printf '%%s %%s\n' %s %s > "$kh"
cg=$(systemctl show -p ControlGroup --value kevasod)
[ -n "$cg" ] || { echo "kevasod has no cgroup" >&2; exit 1; }
KH="$kh" CG="$cg" IP=%s sh -c 'echo $$ > "/sys/fs/cgroup$CG/cgroup.procs" && exec timeout 20 ssh -i /var/lib/kevaso/ssh/silo-exec_ed25519 -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KH" -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=15 "root@$IP" systemctl stop kvtlog'
`, sshboot.Quote(guest.IP), sshboot.Quote(guest.HostKey), sshboot.Quote(guest.IP)))
	heldTo := now()

	trust()
	// Trusting machine 1 restarts its kevasod, and machine 1 is the control plane: the API is
	// away for a moment, which is "not yet" here, not a failure.
	c.eventually("trust-control-plane ends the hold", 5*time.Minute, func() (bool, string) {
		for _, h := range []string{metalHost2, metalHost} {
			out, code := c.kvo("", "get", "host", h, "-o", "json")
			var host v1.Host
			if code != 0 || json.Unmarshal([]byte(out), &host) != nil {
				return false, h + ": " + strings.TrimSpace(out)
			}
			if b := meta.FindCondition(host.Status.Conditions, agent.ConditionControlPlaneBehind); b != nil && b.Status == meta.ConditionTrue {
				return false, h + ": " + fmt.Sprint(b)
			}
		}
		if m1Held() {
			return false, metalHost + ": its watermark still holds"
		}
		return true, ""
	})
	held = false
	n := 0
	for _, r := range readLog() {
		var ts int64
		fmt.Sscan(r[0], &ts)
		// r[0] is when the try finished. heldTo is after the logger stopped and before the hold
		// ends, so a later line is a try that did not finish while the worker was held.
		if ts < heldFrom || ts > heldTo {
			continue
		}
		n++
		if r[1] != "000" {
			t.Errorf("held, at %s: egress to G's name answered %s (G was deleted before the hold)", r[0], r[1])
		}
		if dns := map[bool]string{true: r[2], false: ""}[len(r) > 2]; dns != dnsBefore {
			t.Errorf("held, at %s: vm.%s.kevaso is %q, was %q", r[0], ns, dns, dnsBefore)
		}
	}
	t.Logf("held for %ds: %d of the guest's tries, each refused, its name as before", heldTo-heldFrom, n)
	if n < 5 { // a try every ~9s (a 4s curl, then 5s)
		t.Errorf("only %d of the guest's tries fell in the hold", n)
	}
}
