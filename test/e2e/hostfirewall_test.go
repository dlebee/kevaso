//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/hostfirewall"
	"kevaso.com/core/builtin/hostfirewall/nftables"
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/testbed"
)

// TestHostFirewall is the host firewall on real machines (builtin/hostfirewall): on by default, on
// every host kvoadm installs, with nothing to do for it.
//
//   - each host's input drops what it doesn't let in: a listener of the host's own is refused from
//     outside, and SSH is never locked out (a fresh connection from outside, on every host, at
//     every step);
//
//   - the mesh's port is open to the cluster's hosts, kept current: a host that joins is in the
//     others' rules, and gone from them once it leaves;
//
//   - the API (6443) is open on the system node only;
//
//   - a HostPort Service opens its port on the worker running the silo, to its sources only, and
//     the opening follows the silo when it moves;
//
//   - a reboot comes back with the firewall on, and so does an upgrade;
//
//   - an opening of the operator's (spec.firewall.allow) lets a port in from its sources only;
//
//   - a host turned off (--firewall=off) keeps no table, even through a restart, and kvo describe
//     host says so; turned on again, it is back;
//
//   - system nodes joining (and one taken out, reset and added again, as after a wipe): each one's
//     store answers from the moment it's a voter, with no peer stream of its etcd lost when its
//     firewall goes on (hostfirewall.Track: connections are tracked from kevasod's start, so the
//     rules never meet one mid-stream and drop its replies).
//
//     cp-1    system node + worker (docker)
//     w-2     worker (docker)
//     cp-3    at the end, a system node
//     db-4    at the end, a db-only system node
//     client  "the internet": dials the hosts
func TestHostFirewall(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
	defer cancel()
	d, arch := driver(t)
	sshd, ok := d.(testbed.SSHAccess)
	if !ok {
		t.Skip("needs a driver with SSH access (Lima)")
	}
	if os.Getenv("LIMA_HOME") == "" {
		real, _ := os.UserHomeDir()
		t.Setenv("LIMA_HOME", filepath.Join(real, ".lima"))
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("KVO_CONFIG", filepath.Join(home, ".kevaso", "config.yaml"))
	t.Setenv("KVO_TOKEN_STORE", "file")
	t.Setenv("KVO_SERVER", "")

	run := testbed.NewRunID()
	specs := map[string]testbed.Spec{
		"cp":     {Role: "cp", CPUs: 4, Memory: "4GiB", Disk: "30GiB", Shared: true},
		"w2":     {Role: "w2", CPUs: 2, Memory: "3GiB", Disk: "30GiB", Shared: true},
		"client": {Role: "client", CPUs: 1, Memory: "1GiB", Disk: "10GiB", Shared: true},
		"cp3":    {Role: "cp3", CPUs: 2, Memory: "3GiB", Disk: "20GiB", Shared: true},
		"db4":    {Role: "db4", CPUs: 1, Memory: "2GiB", Disk: "20GiB", Shared: true},
	}
	machines := map[string]testbed.Machine{}
	var mu sync.Mutex
	t.Cleanup(func() {
		if os.Getenv("KEVASO_E2E_KEEP") != "" {
			t.Logf("KEEPING the run's machines (limactl list | grep %s)", run)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		for _, s := range specs {
			m := testbed.Machine{Name: testbed.MachineName(run, s.Role), Run: run, Role: s.Role}
			if err := d.Delete(ctx, m); err != nil {
				t.Errorf("teardown %s: %v", m.Name, err)
			}
		}
	})
	var wg sync.WaitGroup
	errs := make(chan error, len(specs))
	for name, s := range specs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, err := d.Create(ctx, run, s)
			if err != nil {
				errs <- fmt.Errorf("create %s: %w", name, err)
				return
			}
			mu.Lock()
			machines[name] = m
			mu.Unlock()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	sh := func(name, cmd string) (string, error) {
		return d.Exec(ctx, machines[name], "sudo", "sh", "-c", cmd)
	}
	addrOf := func(name string) string {
		out, err := sh(name, `ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1`)
		if err != nil || strings.TrimSpace(out) == "" {
			t.Fatalf("%s's address: %q %v", name, out, err)
		}
		return strings.TrimSpace(out)
	}
	cpIP, w2IP, clientIP, cp3IP, db4IP := addrOf("cp"), addrOf("w2"), addrOf("client"), addrOf("cp3"), addrOf("db4")
	t.Logf("cp-1 %s, w-2 %s, client %s", cpIP, w2IP, clientIP)
	// reaches says whether a TCP connection from machine from to addr:port opens (a fresh one).
	reaches := func(from, addr string, port int) bool {
		out, _ := sh(from, fmt.Sprintf(`timeout 5 bash -c 'exec 3<>/dev/tcp/%s/%d' 2>/dev/null && echo open || echo closed`, addr, port))
		return strings.TrimSpace(out) == "open"
	}
	sshOpen := func(step string) {
		t.Helper()
		for name, ip := range map[string]string{"cp-1": cpIP, "w-2": w2IP} {
			if !reaches("client", ip, 22) {
				t.Fatalf("%s: SSH to %s from outside is closed: locked out", step, name)
			}
		}
		t.Logf("%s: SSH open on both hosts, from outside", step)
	}

	bin := filepath.Join(t.TempDir(), "kevasod")
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, "kevaso.com/core/cmd/kevasod")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	type cmd func(context.Context, []string, io.Reader, io.Writer, io.Writer) int
	must := func(f cmd, stdin string, args ...string) string {
		t.Helper()
		var o, e bytes.Buffer
		if code := f(ctx, args, strings.NewReader(stdin), &o, &e); code != 0 {
			t.Fatalf("%v: exit %d\n%s%s", args, code, o.String(), e.String())
		}
		return o.String()
	}
	var keyFile string
	sshArgs := func(name string) []string {
		info, err := sshd.SSH(ctx, machines[name])
		if err != nil {
			t.Fatal(err)
		}
		keyFile = info.KeyFile
		out, err := d.Exec(ctx, machines[name], "ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub")
		if err != nil {
			t.Fatal(err)
		}
		return []string{info.User + "@" + info.Host, "--ssh-port", strconv.Itoa(info.Port), "--ssh-key", info.KeyFile,
			"--host-key", strings.Fields(out)[1], "--kevasod", bin}
	}
	t.Logf("%s", must(kvoadm.Run, "", systemInstall(append(sshArgs("cp"),
		"--name", "cp-1", "--cluster", "e2e", "--api-server", "https://127.0.0.1:6443", "--internal-ip", cpIP,
		"--worker", "--runtime", "docker")...)...))
	useAdminKvo(t, "e2e")
	t.Logf("%s", must(kvoadm.Run, "", append(append([]string{"worker", "install", "--host"}, sshArgs("w2")...),
		"--name", "w-2", "--internal-ip", w2IP, "--server", "https://"+cpIP+":6443", "--runtime", "docker")...))

	table := func(name string) string {
		out, _ := sh(name, "nft list table inet "+nftables.Table+" 2>&1")
		return out
	}
	eventually := func(what string, within time.Duration, f func() (bool, string)) {
		t.Helper()
		deadline := time.Now().Add(within)
		for {
			ok, got := f()
			if ok {
				t.Logf("%s", what)
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: never (last: %s)", what, got)
			}
			time.Sleep(5 * time.Second)
		}
	}
	applied := func(host string) func() (bool, string) {
		return func() (bool, string) {
			var o, e bytes.Buffer
			kvo.Run(ctx, []string{"get", "hosts", "-o", "json"}, nil, &o, &e)
			h := parseHosts(t, o.Bytes())[host]
			if h == nil {
				return false, "no host " + host
			}
			for _, c := range h.Status.Conditions {
				if c.Type == hostfirewall.Condition {
					return c.Status == "True" && c.Reason == "Applied", c.Reason + ": " + c.Message
				}
			}
			return false, "no condition"
		}
	}

	// 1. On, on both hosts, with nothing asked for it.
	eventually("cp-1: HostFirewall Applied", 3*time.Minute, applied("cp-1"))
	eventually("w-2: HostFirewall Applied", 3*time.Minute, applied("w-2"))
	sshOpen("installed")
	cpRules, w2Rules := table("cp"), table("w2")
	for _, c := range []struct{ host, rules, want string }{
		{"cp-1", cpRules, "policy drop"}, {"cp-1", cpRules, w2IP}, {"cp-1", cpRules, "tcp dport 6443 accept"},
		{"w-2", w2Rules, "policy drop"}, {"w-2", w2Rules, cpIP},
	} {
		if !strings.Contains(c.rules, c.want) {
			t.Errorf("%s's rules miss %q:\n%s", c.host, c.want, c.rules)
		}
	}
	if strings.Contains(w2Rules, "6443") {
		t.Errorf("w-2 (a worker) opens the API:\n%s", w2Rules)
	}
	// 2. A listener of the host's own: refused from outside, answered from the host itself; the API
	// on the system node only.
	if _, err := sh("cp", "systemd-run --unit=kvt-fw-listen python3 -m http.server 8099"); err != nil {
		t.Fatal(err)
	}
	eventually("cp-1's own listener answers on the host", time.Minute, func() (bool, string) {
		return reaches("cp", "127.0.0.1", 8099), "closed"
	})
	if reaches("client", cpIP, 8099) {
		t.Error("a listener of cp-1's own answered from outside")
	} else {
		t.Log("a listener of cp-1's own: dropped from outside")
	}
	if !reaches("client", cpIP, 6443) {
		t.Error("the API on cp-1 is closed from outside")
	}

	// 3. A HostPort Service, to the client's address only, follows its silo.
	must(kvo.Run, "apiVersion: kevaso/v1\nkind: Namespace\nmetadata: { name: fw }\n", "apply", "-f", "-")
	must(kvo.Run, `apiVersion: kevaso/v1
kind: Silo
metadata: { name: web, namespace: fw }
spec:
  runtime: docker
  container: { image: docker.io/library/python:3.12-slim, command: [python3, -m, http.server, "8080"] }
  resources: { requests: { cpu: 1, memory: 256Mi } }
  availability: { onHostLoss: Recreate }
  ports: [{ name: http, port: 8080 }]
  services:
    - type: HostPort
      hostPort: { worker: internal }
      ports: [{ port: http, sources: ["`+clientIP+`/32"] }]
`, "apply", "-f", "-")
	hostOf := func() string {
		out, _ := kvoRun(ctx, "", "get", "silo", "web", "-n", "fw", "-o", "json")
		var s v1.Silo
		if err := json.Unmarshal([]byte(out), &s); err != nil {
			return ""
		}
		return s.Status.Host
	}
	ipOf := map[string]string{"cp-1": cpIP, "w-2": w2IP}
	machineOf := map[string]string{"cp-1": "cp", "w-2": "w2"}
	other := map[string]string{"cp-1": "w-2", "w-2": "cp-1"}
	var on string
	eventually("web runs", 15*time.Minute, func() (bool, string) {
		out, _ := kvoRun(ctx, "", "get", "silo", "web", "-n", "fw")
		on = hostOf()
		return strings.Contains(out, "Running") && on != "", out
	})
	hostPortOn := func(step, at string) {
		t.Helper()
		eventually(step+": the HostPort answers the client on "+at, 3*time.Minute, func() (bool, string) {
			return reaches("client", ipOf[at], 8080), "closed"
		})
		if reaches(machineOf[other[at]], ipOf[at], 8080) {
			t.Errorf("%s: the HostPort on %s answered %s, which its sources don't list", step, at, other[at])
		}
		if reaches("client", ipOf[other[at]], 8080) {
			t.Errorf("%s: port 8080 open on %s, where the silo isn't", step, other[at])
		}
	}
	hostPortOn("placed", on)
	must(kvo.Run, "", "move", "silo", "web", "-n", "fw", "--to", other[on], "--recreate")
	eventually("web moved to "+other[on], 10*time.Minute, func() (bool, string) {
		out, _ := kvoRun(ctx, "", "get", "silo", "web", "-n", "fw")
		return hostOf() == other[on] && strings.Contains(out, "Running"), out
	})
	hostPortOn("moved", other[on])
	sshOpen("after the move")

	// 4. A reboot: the firewall comes back on with the host.
	_, _ = sh("cp", "systemd-run --on-active=2 systemctl reboot")
	time.Sleep(20 * time.Second)
	eventually("cp-1 is back after its reboot", 5*time.Minute, func() (bool, string) {
		out, err := sh("cp", "cat /proc/uptime")
		return err == nil && out != "", fmt.Sprint(err)
	})
	eventually("cp-1's firewall is on again after its reboot", 3*time.Minute, func() (bool, string) {
		r := table("cp")
		return strings.Contains(r, "policy drop"), firstLine(r)
	})
	sshOpen("after a reboot")
	_, _ = sh("cp", "systemd-run --unit=kvt-fw-listen2 python3 -m http.server 8099")
	if reaches("client", cpIP, 8099) {
		t.Error("after the reboot, a listener of cp-1's own answered from outside")
	}

	// 5. An upgrade: the firewall stays on.
	version := "v0.0." + strconv.FormatInt(time.Now().Unix()/60, 10) + "-e2e"
	ubin := filepath.Join(t.TempDir(), "kevasod")
	ub := exec.CommandContext(ctx, "go", "build", "-o", ubin, "-ldflags", "-X kevaso.com/core/internal/version.Version="+version, "kevaso.com/core/cmd/kevasod")
	ub.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if b, err := ub.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	t.Logf("%s", must(kvoadm.Run, "", "upgrade", "--kevasod", ubin, "--ssh-key", keyFile, "--version", version))
	for _, n := range []string{"cp-1", "w-2"} {
		eventually(n+" runs "+version, 5*time.Minute, func() (bool, string) {
			var o, e bytes.Buffer
			kvo.Run(ctx, []string{"get", "hosts", "-o", "json"}, nil, &o, &e)
			h := parseHosts(t, o.Bytes())[n]
			return h != nil && h.Status.Version == version, fmt.Sprint(h != nil)
		})
		eventually(n+": HostFirewall Applied after the upgrade", 2*time.Minute, applied(n))
	}
	if !strings.Contains(table("w2"), "policy drop") {
		t.Error("w-2's firewall is off after the upgrade")
	}
	sshOpen("after an upgrade")

	// 5b. Off for one host (kvoadm worker install … --firewall=off: the Host's spec.firewall.mode: off;
	// possible, never recommended):
	// it keeps no table, through a restart of its kevasod too, kvo describe host says so, and the
	// other host keeps its own; --firewall=on brings it back.
	w2Install := func(fw string) {
		args := sshArgs("w2")
		args[len(args)-1] = ubin // its --kevasod: the upgraded one
		t.Logf("%s", must(kvoadm.Run, "", append(append([]string{"worker", "install", "--host"}, args...),
			"--name", "w-2", "--internal-ip", w2IP, "--server", "https://"+cpIP+":6443", "--runtime", "docker", "--firewall="+fw)...))
	}
	reason := func(host, want string) func() (bool, string) {
		return func() (bool, string) {
			var o, e bytes.Buffer
			kvo.Run(ctx, []string{"get", "hosts", "-o", "json"}, nil, &o, &e)
			h := parseHosts(t, o.Bytes())[host]
			if h == nil {
				return false, "no host " + host
			}
			for _, c := range h.Status.Conditions {
				if c.Type == hostfirewall.Condition {
					return c.Reason == want, c.Reason + ": " + c.Message
				}
			}
			return false, "no condition"
		}
	}
	noTable := func(step string) {
		t.Helper()
		if r := table("w2"); !strings.Contains(r, "No such file") {
			t.Fatalf("%s: w-2 keeps a table %s:\n%s", step, nftables.Table, r)
		}
	}
	w2Install("off")
	eventually("w-2: HostFirewall Off", 3*time.Minute, reason("w-2", "Off"))
	noTable("turned off")
	var desc, descErr bytes.Buffer
	kvo.Run(ctx, []string{"describe", "host", "w-2"}, nil, &desc, &descErr)
	if !strings.Contains(desc.String(), "off (spec.firewall.mode: off)") {
		t.Errorf("kvo describe host w-2 doesn't say the firewall is off:\n%s%s", desc.String(), descErr.String())
	}
	if _, err := sh("w2", "systemctl restart kevasod"); err != nil {
		t.Fatal(err)
	}
	eventually("w-2: kevasod running again", 3*time.Minute, func() (bool, string) {
		out, err := sh("w2", "systemctl is-active kevasod")
		return strings.TrimSpace(out) == "active", fmt.Sprint(err)
	})
	time.Sleep(20 * time.Second) // a start loads its kept rules first: there must be none
	noTable("after a restart")
	if !strings.Contains(table("cp"), "policy drop") {
		t.Error("cp-1's firewall went off with w-2's")
	}
	sshOpen("w-2 off")
	w2Install("on")
	eventually("w-2: HostFirewall Applied again", 3*time.Minute, applied("w-2"))
	if !strings.Contains(table("w2"), "policy drop") {
		t.Error("w-2's firewall isn't back on")
	}

	// 5c. An opening of the operator's (spec.firewall.allow): a listener of w-2's own on 9100 is
	// let in from the client's address only (not from cp-1), and closed again once the entry goes.
	if _, err := sh("w2", `systemd-run --unit=kvt-allow python3 -c 'import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 9100)); s.listen()
while True:
  c, _ = s.accept(); c.close()'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = sh("w2", "systemctl stop kvt-allow 2>/dev/null; true") })
	setAllow := func(allow []v1.FirewallAllow) {
		t.Helper()
		for try := 0; ; try++ {
			var o, e bytes.Buffer
			kvo.Run(ctx, []string{"get", "host", "w-2", "-o", "json"}, nil, &o, &e)
			var h v1.Host
			if err := json.Unmarshal(o.Bytes(), &h); err != nil {
				t.Fatalf("host w-2: %v %s", err, e.String())
			}
			h.Spec.Firewall = nil
			if len(allow) > 0 {
				h.Spec.Firewall = &v1.HostFirewall{Allow: allow}
			}
			b, _ := json.Marshal(h)
			var ao, ae bytes.Buffer
			if kvo.Run(ctx, []string{"apply", "-f", "-"}, bytes.NewReader(b), &ao, &ae) == 0 {
				return
			}
			if try >= 9 {
				t.Fatalf("apply w-2's firewall: %s%s", ao.String(), ae.String())
			}
			time.Sleep(time.Second)
		}
	}
	if reaches("client", w2IP, 9100) {
		t.Fatal("w-2's own listener on 9100 answered before any allow")
	}
	setAllow([]v1.FirewallAllow{{Port: "9100", Protocol: "tcp", From: []string{clientIP + "/32"}}})
	eventually("allow 9100/tcp from the client: it answers the client", 2*time.Minute, func() (bool, string) {
		return reaches("client", w2IP, 9100), table("w2")
	})
	if reaches("cp", w2IP, 9100) {
		t.Error("allow from the client let cp-1 in too")
	} else {
		t.Log("allow from the client: cp-1 still dropped")
	}
	setAllow(nil)
	eventually("the allow removed: 9100 closed again", 2*time.Minute, func() (bool, string) {
		return !reaches("client", w2IP, 9100), table("w2")
	})

	// 6. A host that leaves: gone from the others' rules. (Off first, then removed from the cluster.)
	if _, err := sh("w2", "systemctl stop kevasod kevaso-fence"); err != nil {
		t.Fatal(err)
	}
	must(kvoadm.Run, "", "host", "remove", "w-2", "--confirm-off")
	eventually("w-2 is gone from cp-1's rules", 3*time.Minute, func() (bool, string) {
		r := table("cp")
		return !strings.Contains(r, w2IP) && strings.Contains(r, "policy drop"), r
	})
	if !reaches("client", cpIP, 22) {
		t.Fatal("SSH to cp-1 closed after a host left")
	}

	// 7. System nodes joining: cp-3 (full) and db-4 (db-only) together, then cp-3 taken out,
	// reset and added again (as after a wipe). A joining member's etcd dials its peers before its
	// firewall knows the Hosts; the rules that go on a few seconds later must not cut those
	// connections (hostfirewall.Track), so its store answers every read from then on.
	hostKey := func(name string) string {
		out, err := d.Exec(ctx, machines[name], "ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Fields(out)[1]
	}
	hostSpec := func(name, machine, ip, kind string) string {
		info, err := sshd.SSH(ctx, machines[machine])
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%s=%s@%s:%d,%s,internal-ip=%s,host-key=%s", name, info.User, info.Host, info.Port, kind, ip, hostKey(machine))
	}
	reset := func(machine string) {
		info, err := sshd.SSH(ctx, machines[machine])
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s", must(kvoadm.Run, "", "reset", info.User+"@"+info.Host, "--ssh-port", strconv.Itoa(info.Port), "--ssh-key", info.KeyFile,
			"--host-key", hostKey(machine), "--yes", "--force"))
	}
	// storeAnswers: reads through the node's own admin socket (its own store), every 2s for 40s,
	// right after it joined; and nothing in its etcd's journal about a peer stream lost.
	now := func(machine string) string {
		out, err := sh(machine, "date +%s")
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	storeAnswers := func(step, machine, since string, reads bool) {
		t.Helper()
		var failed []string
		for i := 0; reads && i < 20; i++ { // a db-only node serves no API: its etcd and firewall only
			if out, err := sh(machine, "timeout 10 /usr/local/bin/kevasod admin hosts >/dev/null && echo ok"); strings.TrimSpace(out) != "ok" {
				failed = append(failed, fmt.Sprintf("%ds: %s %v", 2*i, firstLine(out), err))
			}
			time.Sleep(2 * time.Second)
		}
		if len(failed) > 0 {
			t.Errorf("%s: %s's store didn't answer %d of 20 reads: %s", step, machine, len(failed), strings.Join(failed, "; "))
		}
		lost, _ := sh(machine, "journalctl -u kevasod --since @"+since+" --no-pager | grep -iE 'lost TCP streaming|became inactive' | tail -5")
		if strings.TrimSpace(lost) != "" {
			t.Errorf("%s: %s's etcd lost peer streams:\n%s", step, machine, lost)
		}
		if r := table(machine); !strings.Contains(r, "policy drop") || !strings.Contains(r, "2380") {
			t.Errorf("%s: %s's firewall isn't on with etcd's peers:\n%s", step, machine, r)
		}
		t.Logf("%s: %s: every read answered (%v), no peer stream lost, its firewall on", step, machine, reads)
	}
	since := now("cp3")
	t.Logf("%s", must(kvoadm.Run, "", "system", "add", "--host", hostSpec("cp-3", "cp3", cp3IP, "full"),
		"--host", hostSpec("db-4", "db4", db4IP, "db-only"), "--ssh-key", keyFile, "--kevasod", ubin))
	storeAnswers("joined", "cp3", since, true)
	storeAnswers("joined", "db4", since, false)
	eventually("cp-3: HostFirewall Applied", 3*time.Minute, applied("cp-3"))
	if r := table("cp"); !strings.Contains(r, cp3IP) || !strings.Contains(r, db4IP) {
		t.Errorf("cp-1's rules don't have the new system nodes:\n%s", r)
	}

	if _, err := sh("cp3", "systemctl stop kevasod"); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s", must(kvoadm.Run, "", "host", "remove", "cp-3", "--confirm-off"))
	reset("cp3")
	since = now("cp3")
	t.Logf("%s", must(kvoadm.Run, "", "system", "add", "--host", hostSpec("cp-3", "cp3", cp3IP, "full"), "--ssh-key", keyFile, "--kevasod", ubin))
	storeAnswers("added again", "cp3", since, true)
	sshOpen("system nodes joined")
}
