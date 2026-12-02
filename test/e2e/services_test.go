//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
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

	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/testbed"
)

// echo.py answers on the ports it's given with "NAME sees ADDRESS": the caller's address as the
// silo saw it (so the test can tell the client IP was kept).
const echoPy = `import socket, sys, threading, os
name = os.uname().nodename
def tcp(p):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", p)); s.listen()
    while True:
        c, a = s.accept(); c.sendall(f"{name} sees {a[0]}\n".encode()); c.close()
def udp(p):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", p))
    while True:
        d, a = s.recvfrom(100); s.sendto(f"{name} sees {a[0]}\n".encode(), a)
for spec in sys.argv[1:]:
    proto, port = spec.split("/")
    threading.Thread(target=tcp if proto == "tcp" else udp, args=(int(port),), daemon=True).start()
threading.Event().wait()
`

func echoInit(ports ...string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(echoPy))
	return fmt.Sprintf(`
  init:
    steps:
      - name: echo
        run: echo %s | base64 -d > /usr/local/bin/echo.py && systemd-run --unit=echo python3 /usr/local/bin/echo.py %s`, b64, strings.Join(ports, " "))
}

// TestServicesAndExposure is M6's "done when": example 03 (HostPort: raw TCP+UDP on the host's
// address, the client's IP kept, a private port that stays private, a source-restricted port,
// outbound from the worker's IP), plus default-deny between silos opened by allowFrom, private
// names, and egress allowed by default until an EgressPolicy selects a silo.
// TODO(net-v2 wave 2): example 06 (metal-1's extra addresses as Host IPs, one per silo on the
// same port, in and out) was here: back once a HostPort service on an IP opens on that address.
//
//	metal-1  control plane + KVM worker (one host), shared network
//	client   "the internet": another machine on the same network
func TestServicesAndExposure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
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
	t.Setenv("KVO_SERVER", "")

	run := testbed.NewRunID()
	specs := map[string]testbed.Spec{
		"metal":  {Role: "metal", CPUs: 8, Memory: "8GiB", Disk: "60GiB", KVM: true, Shared: true},
		"client": {Role: "client", CPUs: 1, Memory: "1GiB", Disk: "10GiB", Shared: true},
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
			_ = d.Delete(ctx, testbed.Machine{Name: testbed.MachineName(run, s.Role), Run: run, Role: s.Role})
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
	sh := func(name, cmd string) (string, error) { return d.Exec(ctx, machines[name], "sudo", "sh", "-c", cmd) }
	addrOf := func(name string) string {
		out, err := sh(name, `ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1`)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	metalIP, clientIP := addrOf("metal"), addrOf("client")
	t.Logf("metal-1 %s, client %s", metalIP, clientIP)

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
	info, err := sshd.SSH(ctx, machines["metal"])
	if err != nil {
		t.Fatal(err)
	}
	hk, _ := d.Exec(ctx, machines["metal"], "ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub")
	must(kvoadm.Run, "", systemInstall(info.User+"@"+info.Host, "--ssh-port", strconv.Itoa(info.Port), "--ssh-key", info.KeyFile,
		"--host-key", strings.Fields(hk)[1], "--kevasod", bin, "--name", "metal-1", "--cluster", "e2e",
		"--api-server", "https://127.0.0.1:6443", "--internal-ip", metalIP, "--worker", "--loop-storage", "40G")...)
	useAdminKvo(t, "e2e") // kvo's own context is a plain user; these steps are an admin's

	silo := func(ns, name, spec string) string {
		return fmt.Sprintf(`---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: %s, namespace: %s }
spec:
  runtime: cloud-hypervisor
  vm: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 768Mi } }
  disk: { size: 5Gi }
%s
`, name, ns, spec)
	}
	manifest := `apiVersion: kevaso/v1
kind: Namespace
metadata: { name: web3 }
---
apiVersion: kevaso/v1
kind: Namespace
metadata: { name: ops }

` +
		// Example 03's P2P node: TCP+UDP 30303 public, rpc private, outbound from the worker's
		// IP; and rpc open to one other silo.
		silo("web3", "eth-node", `  ports:
    - { name: p2p,  port: 30303, protocol: TCP }
    - { name: disc, port: 30303, protocol: UDP }
    - { name: rpc,  port: 8545,  protocol: TCP }
  services:
    - ports: [{ port: rpc, allowFrom: [ops/metrics] }]
    - name: eth-node-p2p
      type: HostPort
      hostPort: { worker: internal }
      ports: [{ port: p2p }, { port: disc }]`+echoInit("tcp/30303", "udp/30303", "tcp/8545")) +
		// Example 03's dashboard, open to the client's address only…
		// (labelled for the EgressPolicy below)…
		strings.Replace(silo("ops", "metrics", `  ports: [{ name: web, port: 3000 }]
  services:
    - type: HostPort
      hostPort: { worker: internal }
      ports: [{ port: web, sources: ["`+clientIP+`/32"] }]`+echoInit("tcp/3000")),
			"metadata: { name: metrics, namespace: ops }", "metadata: { name: metrics, namespace: ops, labels: { egress: closed } }", 1) +
		// …and one open only to a range the client isn't in.
		silo("ops", "locked", `  ports: [{ name: web, port: 3001 }]
  services:
    - type: HostPort
      hostPort: { worker: internal }
      ports: [{ port: web, sources: ["203.0.113.0/24"] }]`+echoInit("tcp/3001"))
	must(kvo.Run, manifest, "apply", "-f", "-")

	// Wait for all three.
	deadline := time.Now().Add(30 * time.Minute)
	for {
		out := must(kvo.Run, "", "get", "silos", "-A")
		if strings.Count(out, "Running") == 3 {
			t.Logf("silos:\n%s", out)
			break
		}
		if time.Now().After(deadline) || strings.Contains(out, "Failed") {
			j, _ := sh("metal", "journalctl -u kevasod -n 50 --no-pager")
			t.Fatalf("silos:\n%s\nkevasod:\n%s", out, j)
		}
		time.Sleep(10 * time.Second)
	}

	probe := func(target string) string { // from the client, "the internet"
		var out string
		for attempt := 0; attempt < 6; attempt++ {
			out, _ = sh("client", target)
			if strings.Contains(out, "sees") {
				break
			}
			time.Sleep(2 * time.Second)
		}
		return strings.TrimSpace(out)
	}
	tcp := func(addr string, port int) string { return probe(fmt.Sprintf("nc -w3 %s %d </dev/null", addr, port)) }
	udp := func(addr string, port int) string { return probe(fmt.Sprintf("echo x | nc -u -w3 %s %d", addr, port)) }
	expect := func(what, got, want string) {
		t.Helper()
		if !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want %q", what, got, want)
		} else {
			t.Logf("%s: %s", what, got)
		}
	}
	refused := func(what, got string) {
		t.Helper()
		if strings.Contains(got, "sees") {
			t.Errorf("%s should be closed, but answered %q", what, got)
		} else {
			t.Logf("%s: closed", what)
		}
	}

	// 03: TCP and UDP 30303 on metal-1's address, the client's own IP seen inside.
	expect("hostPort TCP", tcp(metalIP, 30303), "eth-node sees "+clientIP)
	expect("hostPort UDP", udp(metalIP, 30303), "eth-node sees "+clientIP)
	refused("rpc (private)", tcp(metalIP, 8545))
	expect("dashboard from the allowed address", tcp(metalIP, 3000), "metrics sees "+clientIP)
	refused("dashboard limited to 203.0.113.0/24", tcp(metalIP, 3001))

	// Outbound: where does each silo's traffic come from? The client listens and reports.
	egressSeen := func(ns, silo string) string {
		_, _ = sh("client", `systemctl stop egress-listen 2>/dev/null; rm -f /tmp/egress; systemd-run --unit=egress-listen -p RuntimeMaxSec=30 python3 -c 'import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 9100)); s.listen(); c, a = s.accept(); open("/tmp/egress", "w").write("from " + a[0] + "\n")'; sleep 1`)
		var e bytes.Buffer
		kvo.Run(ctx, []string{"exec", "silo", silo, "-n", ns, "--", "sh", "-c", "echo hi | nc -w2 " + clientIP + " 9100"}, nil, io.Discard, &e)
		time.Sleep(time.Second)
		out, _ := sh("client", "cat /tmp/egress")
		return out
	}
	expect("eth-node's outbound (the worker's IP)", egressSeen("web3", "eth-node"), metalIP)

	// Between silos: denied by default, opened by allowFrom; private names resolve.
	inside := func(ns, silo, script string) string {
		var o bytes.Buffer
		kvo.Run(ctx, []string{"exec", "silo", silo, "-n", ns, "--", "sh", "-c", script}, nil, &o, io.Discard)
		return strings.TrimSpace(o.String())
	}
	expect("private name", inside("ops", "metrics", "getent hosts eth-node.web3.kevaso"), "eth-node.web3.kevaso")
	expect("metrics → eth-node rpc (allowFrom)", inside("ops", "metrics", "nc -w3 eth-node.web3.kevaso 8545 </dev/null"), "eth-node sees")
	refused("locked → eth-node rpc (not allowed)", inside("ops", "locked", "nc -w3 eth-node.web3.kevaso 8545 </dev/null"))
	refused("metrics → eth-node p2p (only rpc was allowed)", inside("ops", "metrics", "nc -w3 eth-node.web3.kevaso 30303 </dev/null"))
	refused("silo → its host's kevasod API", inside("ops", "metrics", "nc -w3 "+metalIP+" 6443 </dev/null && echo sees"))
	// Egress is allowed by default (no EgressPolicy selects metrics yet) and names outside the
	// cluster's zone are forwarded; an EgressPolicy with no rules selecting it closes both (ADR
	// 0010 §5: a silo that reaches nothing outside gets no forward, so DNS isn't a way out;
	// private names still resolve).
	expect("metrics → the client, no policy (default allow)", egressSeen("ops", "metrics"), "from "+metalIP)
	expect("a public name from a silo no policy selects (forwarded)", inside("ops", "metrics", "getent hosts ubuntu.com && echo sees"), "sees")
	must(kvo.Run, egressPolicy("ops", "closed", "egress=closed"), "apply", "-f", "-")
	time.Sleep(10 * time.Second) // the worker's firewall and DNS follow the policy
	if out := egressSeen("ops", "metrics"); strings.Contains(out, "from") {
		t.Errorf("a silo an empty EgressPolicy selects reached the client: %q", out)
	} else {
		t.Log("silo an empty EgressPolicy selects → the client: refused")
	}
	// The guest's own resolver cached ubuntu.com from the forwarded lookup above: flush it, so the
	// answer comes from the worker's DNS.
	refused("a public name from a silo that reaches nothing outside (not forwarded)", inside("ops", "metrics", "resolvectl flush-caches 2>/dev/null; getent hosts ubuntu.com && echo sees"))
	expect("…a private name still resolves", inside("ops", "metrics", "getent hosts eth-node.web3.kevaso"), "eth-node.web3.kevaso")
	expect("…and allowFrom between silos still works", inside("ops", "metrics", "nc -w3 eth-node.web3.kevaso 8545 </dev/null"), "eth-node sees")
	expect("a public name from a silo no policy selects (still forwarded)", inside("web3", "eth-node", "getent hosts ubuntu.com && echo sees"), "sees")
	expect("eth-node's outbound, no policy (still allowed)", egressSeen("web3", "eth-node"), metalIP)
}
