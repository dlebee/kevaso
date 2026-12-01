//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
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
	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/internal/gate"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/testbed"
)

// inetSetup makes the stand-in internet on the client machine: a CA of its own and one HTTPS
// server for three names, which answers with the Host it got and only a SHA-256 prefix of the
// Authorization header (like E025's echo server: the value itself is never shown).
const inetSetup = `set -e
mkdir -p /etc/inet && cd /etc/inet
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=internet-ca 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj /CN=api.allowed.test 2>/dev/null
printf 'subjectAltName=DNS:api.allowed.test,DNS:pass.test,DNS:other.blocked.test\n' > ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out leaf.pem 2>/dev/null
cat > server.py <<'PY'
import ssl, hashlib, json, http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        a = self.headers.get("Authorization")
        body = json.dumps({"host": self.headers.get("Host"), "auth": hashlib.sha256(a.encode()).hexdigest()[:16] if a else "none"}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("/etc/inet/leaf.pem", "/etc/inet/leaf.key")
s = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H); s.socket = ctx.wrap_socket(s.socket, server_side=True); s.serve_forever()
PY
systemd-run --unit=inet python3 /etc/inet/server.py
cat ca.pem
`

func randomToken(t *testing.T) string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "sk-e2e-" + base64.RawURLEncoding.EncodeToString(b)
}

// onMetal is why a check is left to the metal suite: under an EgressPolicy, a name never leads
// to a private address (K-057, the owner's call: no exception for tests), and Lima's stand-in
// internet is one. TestMetalPublicHost runs these checks against a fake API on a public address
// outside the cluster.
const onMetal = "runs on metal (TestMetalPublicHost): under a policy a name never leads to Lima's private stand-in internet (K-057)"

// TestSecretsInASilo is M7's "done when", on real machines: a key works in a silo but never appears
// inside it. The egress gate intercepts the silo's own HTTPS to one host and adds the key (the silo
// trusts its own intercept CA, name-constrained to that host; another host passes through
// unchanged, and a client with its own CA list is refused with the pinning hint in the log); the
// egress proxy adds it to plain HTTP for that host (forward proxy and base URL). The host writes
// file secrets into the silo's tmpfs and its local endpoint answers what the silo's spec names
// (ADR 0009), signs with a key that stays outside, rotations reach the silo, and the silo's memory
// and disk, searched from the host, never hold the key. Egress: allowed by default; an EgressPolicy
// selecting the silo limits it to the names it lists and its own intercept and proxy hosts (the
// egress gate on SNI: no name, another name, plain HTTP refused).
//
//	metal-1  control plane + KVM worker
//	client   "the internet": HTTPS for api.allowed.test, pass.test, other.blocked.test
func TestSecretsInASilo(t *testing.T) {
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
		"metal":  {Role: "metal", CPUs: 6, Memory: "6GiB", Disk: "40GiB", KVM: true, Shared: true},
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

	// The stand-in internet, and metal-1 told where its names are and to trust its CA upstream.
	caOut, err := sh("client", inetSetup)
	if err != nil {
		t.Fatalf("internet: %v\n%s", err, caOut)
	}
	inetCA := caOut[strings.Index(caOut, "-----BEGIN CERTIFICATE-----"):]
	if _, err := sh("metal", fmt.Sprintf("mkdir -p /etc/kevaso && printf '%%s' '%s' > /etc/kevaso/test-internet-ca.pem && printf '%s api.allowed.test pass.test other.blocked.test\\n' >> /etc/hosts",
		strings.TrimSpace(inetCA), clientIP)); err != nil {
		t.Fatal(err)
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
	info, err := sshd.SSH(ctx, machines["metal"])
	if err != nil {
		t.Fatal(err)
	}
	hk, _ := d.Exec(ctx, machines["metal"], "ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub")
	initOut := must(kvoadm.Run, "", systemInstall(info.User+"@"+info.Host, "--ssh-port", strconv.Itoa(info.Port), "--ssh-key", info.KeyFile,
		"--host-key", strings.Fields(hk)[1], "--kevasod", bin, "--name", "metal-1", "--cluster", "e2e",
		"--api-server", "https://127.0.0.1:6443", "--internal-ip", metalIP, "--worker", "--loop-storage", "30G",
		"--egress-extra-ca", "/etc/kevaso/test-internet-ca.pem")...)
	useAdminKvo(t, "e2e") // kvo's own context is a plain user; these steps are an admin's
	if !strings.Contains(initOut, "Recovery key for secrets") || !strings.Contains(initOut, "KVR1-") {
		t.Fatal("kvoadm system install didn't print the recovery key")
	}
	t.Log("kvoadm system install printed the recovery key once")

	// Secrets, from stdin: never on a command line. api-key is write-only, and allows proxy and
	// intercept only: the silo gets it from neither its endpoint nor a file.
	apiKey, dbPassword, tlsValue := randomToken(t), randomToken(t), "-----TLS "+randomToken(t)+"-----"
	must(kvo.Run, "apiVersion: kevaso/v1\nkind: Namespace\nmetadata: { name: dev }\n", "apply", "-f", "-")
	must(kvo.Run, apiKey, "create", "secret", "api-key", "-n", "dev", "--from-file", "token=-", "--allow", "proxy,intercept", "--write-only")
	must(kvo.Run, dbPassword, "create", "secret", "db-password", "-n", "dev", "--from-file", "password=-")
	must(kvo.Run, tlsValue, "create", "secret", "tls-key", "-n", "dev", "--from-file", "tls.pem=-")
	must(kvo.Run, "", "create", "secret", "validator-key", "-n", "dev", "--type", "ed25519", "--generate", "private-key")
	if _, code := kvoRun(ctx, "", "create", "secret", "x", "-n", "dev", "--from-literal", "oops"); code == 0 {
		t.Fatal("--from-literal without --i-know was accepted")
	}

	manifest := `apiVersion: kevaso/v1
kind: Silo
metadata: { name: agent, namespace: dev, labels: { egress: agent } }
spec:
  runtime: cloud-hypervisor
  vm: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 768Mi } }
  disk: { size: 5Gi }
  secrets:
    - { name: db-password, key: password }
    - { name: tls-key, key: tls.pem, deliver: file, path: /run/secrets/tls.pem }
    - { name: validator-key, deliver: sign }
    - { name: api-key, key: token, deliver: intercept, to: { host: api.allowed.test } }
    - { name: api-key, key: token, deliver: proxy, to: { host: api.allowed.test } }
  init:
    steps:
      - name: marker
        run: echo kevaso-e2e-disk-marker > /root/marker && sync
      - name: secrets-before-init
        run: test -s /run/secrets/tls.pem
---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: plain, namespace: dev }
spec:
  runtime: cloud-hypervisor
  vm: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 768Mi } }
  disk: { size: 5Gi }
`
	must(kvo.Run, manifest, "apply", "-f", "-")
	deadline := time.Now().Add(30 * time.Minute)
	waited := 0
	for {
		out, code := kvoRun(ctx, "", "get", "silos", "-n", "dev")
		if code != 0 { // the API restarting, or Lima's port forward dropping: try again
			t.Logf("get silos: %s", strings.TrimSpace(out))
			if time.Now().After(deadline) {
				j, _ := sh("metal", "journalctl -u kevasod -n 120 --no-pager | grep -v 'retry in' | tail -60; systemctl status kevasod --no-pager | head -5")
				t.Fatalf("the API stopped answering:\n%s", j)
			}
			time.Sleep(10 * time.Second)
			continue
		}
		if strings.Count(out, "Running") == 2 {
			t.Logf("silos:\n%s", out)
			break
		}
		if waited++; waited%12 == 0 {
			t.Logf("still waiting:\n%s", out)
		}
		if time.Now().After(deadline) || strings.Contains(out, "Failed") {
			j, _ := sh("metal", "journalctl -u kevasod -n 80 --no-pager")
			desc, _ := kvoRun(ctx, "", "describe", "silo", "agent", "-n", "dev")
			t.Fatalf("silos:\n%s\n%s\nkevasod:\n%s", out, desc, j)
		}
		time.Sleep(10 * time.Second)
	}

	in := func(silo, script string) string {
		var o bytes.Buffer
		kvo.Run(ctx, []string{"exec", "silo", silo, "-n", "dev", "--", "sh", "-c", script}, nil, &o, &o)
		return strings.TrimSpace(o.String())
	}
	curl := func(silo, name, resolveTo, extra string) string {
		return in(silo, fmt.Sprintf("curl -sS --max-time 8 %s --resolve %s:443:%s https://%s/v1/models 2>&1", extra, name, resolveTo, name))
	}
	expect := func(what, got, want string) {
		t.Helper()
		if !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want %q", what, got, want)
		} else {
			t.Logf("%s: ok", what)
		}
	}
	fails := func(what, got string) {
		t.Helper()
		if strings.Contains(got, `"host"`) {
			t.Errorf("%s should fail, got %q", what, got)
		} else {
			t.Logf("%s: refused (%s)", what, firstLine(got))
		}
	}

	// Tier 2: the key added on the way out, never in the silo.
	added := `"auth": "` + authHash("Bearer "+apiKey) + `"`
	// intercept: the silo's own HTTPS, trusting its own CA (no -k). The gate goes to the real host
	// itself, so the address the silo resolved the name to doesn't matter.
	intercepted := func() string {
		return curl("agent", "api.allowed.test", "203.0.113.9", "-v -H 'Authorization: Bearer fake'")
	}
	got := intercepted()
	expect("intercept: the gate adds the key (the silo's own Authorization replaced)", got, added)
	expect("intercept: served with the silo's own CA", got, "Kevaso intercept CA for silo")
	ca := in("agent", "f=/etc/kevaso/intercept-ca.crt; openssl x509 -in $f -noout -subject -ext nameConstraints; "+
		"openssl x509 -in $f -noout -checkend 518400 >/dev/null && echo past-6-days; openssl x509 -in $f -noout -checkend 691200 >/dev/null || echo before-8-days")
	expect("the intercept CA: the silo's own", ca, "Kevaso intercept CA for silo")
	expect("the intercept CA: name-constrained to its host", ca, "DNS:api.allowed.test")
	expect("the intercept CA: lives a week", ca, "past-6-days\nbefore-8-days")
	other := curl("agent", "other.blocked.test", clientIP, "-kv -H 'Authorization: Bearer mine'")
	expect("another host passes through: the real certificate", other, "CN=internet-ca")
	expect("another host passes through: the silo's own header, unchanged", other, `"auth": "`+authHash("Bearer mine")+`"`)
	// A client with its own CA list (as one that pins) refuses the gate's certificate; the log says
	// what to use instead.
	// (--capath too: the silo's own CA is in the VM's trust store, and curl reads /etc/ssl/certs
	// besides --cacert unless told another directory.)
	in("agent", fmt.Sprintf("mkdir -p /root/nocapath && printf '%%s' '%s' > /root/inet-ca.pem", strings.TrimSpace(inetCA)))
	fails("intercept, to a client with its own CA list", curl("agent", "api.allowed.test", "203.0.113.9", "--cacert /root/inet-ca.pem --capath /root/nocapath"))
	var j string
	for i := 0; i < 5 && !strings.Contains(j, gate.PinningHint); i++ {
		time.Sleep(2 * time.Second)
		j, _ = sh("metal", "journalctl -u kevasod --no-pager --since '-5min' | grep -F 'refused Kevaso' | tail -1")
	}
	if !strings.Contains(j, gate.PinningHint) {
		g, _ := sh("metal", "journalctl -u kevasod --no-pager --since '-5min' | grep -F 'api.allowed.test' | tail -5")
		t.Errorf("no pinning hint in kevasod's journal: %q; the gate's lines for the host:\n%s", j, g)
	} else {
		t.Log("the pinning hint is in kevasod's journal")
	}
	// proxy: plain HTTP to the egress proxy, which calls https://HOST itself.
	proxied := func() string {
		return in("agent", "curl -sS --max-time 15 -x "+proxyURL+" -H 'Authorization: Bearer fake' http://api.allowed.test/v1/models 2>&1")
	}
	expect("proxy, as a forward proxy (HTTP_PROXY)", proxied(), added)
	expect("proxy, as a base URL with Host", in("agent", "curl -sS --max-time 15 -H 'Host: api.allowed.test' "+proxyURL+"/v1/models 2>&1"), added)
	status := func(args string) string {
		return in("agent", "curl -sS -o /dev/null --max-time 15 -w '%{http_code}' "+args+" 2>&1")
	}
	expect("proxy: a host with no proxy entry", status("-x "+proxyURL+" http://other.blocked.test/"), "403")
	expect("proxy: an https:// URL (the proxy calls https itself)", status("--request-target https://api.allowed.test/ "+proxyURL+"/"), "400")
	expect("proxy: CONNECT (it can't add a header to a tunnel)", in("agent", "curl -sS --max-time 15 -p -x "+proxyURL+" http://api.allowed.test/ 2>&1"), "405")
	if got := in("plain", "curl -sS --max-time 8 -o /dev/null -w '%{http_code}' -x "+proxyURL+" http://api.allowed.test/ 2>&1"); got == "200" {
		t.Errorf("a silo with no proxy entry used the proxy: %q", got)
	} else {
		t.Logf("a silo with no proxy entry: refused (%s)", got)
	}

	// Egress, default allow: with no EgressPolicy, both silos reach the internet by name and by address.
	reaches := func(what, got string) { t.Helper(); expect(what, got, `"host"`) }
	reaches("agent, before any policy: a name", curl("agent", "other.blocked.test", clientIP, "-k"))
	reaches("plain, no policy: a name", curl("plain", "api.allowed.test", clientIP, "-k"))
	reaches("plain, no policy: by address", in("plain", "curl -sSk --max-time 8 https://"+clientIP+"/ 2>&1"))

	// An EgressPolicy selecting agent: one name, nothing else; its own intercept and proxy host stays
	// reachable. The gate resolves a name itself, so the address the silo resolved it to doesn't matter.
	must(kvo.Run, egressPolicy("dev", "agent-out", "egress=agent", "{ to: pass.test }"), "apply", "-f", "-")
	waitGone := func(what string, f func() string) {
		t.Helper()
		var got string
		for i := 0; i < 30; i++ {
			if got = f(); !strings.Contains(got, `"host"`) {
				t.Logf("%s: refused (%s)", what, firstLine(got))
				return
			}
			time.Sleep(2 * time.Second)
		}
		t.Errorf("%s should fail, got %q", what, got)
	}
	waitGone("a host no policy rule names", func() string { return curl("agent", "other.blocked.test", clientIP, "-k") })
	for _, what := range []string{"its own intercept host, which the policy doesn't list", "its own proxy host, which the policy doesn't list",
		"a name the policy lists passes through (the real certificate, nothing added)"} {
		t.Logf("%s: %s", what, onMetal)
	}
	fails("no SNI (by address)", in("agent", "curl -sSk --max-time 8 https://"+clientIP+"/ 2>&1"))
	fails("plain HTTP", in("agent", "curl -sS --max-time 5 http://"+clientIP+"/ 2>&1"))
	reaches("plain, still no policy: a name the agent's policy doesn't list", curl("plain", "other.blocked.test", clientIP, "-k"))

	// Tiers 3 and 4: the local endpoint (curl, nothing of Kevaso's in the silo) and a file the host wrote.
	// ep prints the body, then the status.
	// ep asks the local endpoint with exactly these headers.
	ep := func(silo, path, headers string) string {
		return in(silo, "curl -sS --max-time 10 -w ' %{http_code}' "+headers+" 'http://169.254.42.1"+path+"' 2>&1")
	}
	const local = "-H 'Kevaso-Local: 1'"
	expect("broker: db-password", ep("agent", "/v1/secrets/db-password/password", local), dbPassword+" 200")
	expect("file delivery in tmpfs", in("agent", "cat /run/secrets/tls.pem; echo; stat -c '%a %U' /run/secrets/tls.pem; df --output=fstype /run/secrets | tail -1"), tlsValue+"\n444 root\ntmpfs") // 0444, as Kubernetes (249f8b15)
	expect("broker: a key only for intercept and proxy", ep("agent", "/v1/secrets/api-key/token", local), " 404")
	expect("broker: a secret the silo doesn't name", ep("agent", "/v1/secrets/nope/token", local), " 404")
	expect("broker: the signing key itself", ep("agent", "/v1/secrets/validator-key/private-key", local), "no secret")
	expect("broker: a file secret isn't the endpoint's", ep("agent", "/v1/secrets/tls-key/tls.pem", local), " 404")
	// No header at all (a second -H 'Kevaso-Local:' wouldn't take the first one away: curl sends the first).
	expect("broker: no header, nothing", ep("agent", "/v1/secrets/db-password/password", ""), " 403")
	expect("broker: a browser's request, nothing", ep("agent", "/v1/secrets/db-password/password", local+" -H 'Origin: http://evil.example'"), " 403")
	if got := ep("plain", "/v1/secrets/db-password/password", local); strings.Contains(got, dbPassword) || strings.Contains(got, " 200") {
		t.Errorf("a silo that uses no secret reached the endpoint: %q", got)
	} else {
		t.Logf("a silo that uses no secret has no endpoint: %s", firstLine(got))
	}
	var key v1.Secret
	if err := json.Unmarshal([]byte(must(kvo.Run, "", "get", "secret", "validator-key", "-n", "dev", "-o", "json")), &key); err != nil {
		t.Fatal(err)
	}
	pub, _ := hex.DecodeString(key.Status.PublicKey)
	sigHex := in("agent", "printf 'block 1' | curl -fsS -H 'Kevaso-Local: 1' --data-binary @- 'http://169.254.42.1/v1/sign/validator-key'")
	sig, _ := hex.DecodeString(sigHex)
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, []byte("block 1"), sig) {
		t.Errorf("Sign: %q doesn't verify with the key's public half", sigHex)
	} else {
		t.Log("Sign through the local endpoint verifies with the public key")
	}

	// Rotation: one place, the silo follows (the broker at once, the file within seconds, the gate
	// and proxy within the minute they keep what they were given).
	dbPassword2, tls2, apiKey2 := randomToken(t), "-----TLS "+randomToken(t)+"-----", randomToken(t)
	must(kvo.Run, apiKey2, "secret", "set", "api-key", "-n", "dev", "--from-file", "token=-")
	must(kvo.Run, dbPassword2, "secret", "set", "db-password", "-n", "dev", "--from-file", "password=-")
	must(kvo.Run, tls2, "secret", "set", "tls-key", "-n", "dev", "--from-file", "tls.pem=-")
	waitFor := func(what string, f func() bool) {
		t.Helper()
		start := time.Now()
		for time.Since(start) < 90*time.Second {
			if f() {
				t.Logf("%s: ok after %s", what, time.Since(start).Round(time.Second))
				return
			}
			time.Sleep(time.Second)
		}
		t.Errorf("%s: never happened", what)
	}
	waitFor("rotated password from the broker", func() bool {
		return ep("agent", "/v1/secrets/db-password/password", local) == dbPassword2+" 200"
	})
	waitFor("rotated file rewritten", func() bool { return in("agent", "cat /run/secrets/tls.pem") == tls2 })
	t.Logf("rotated key intercepted and proxied: %s", onMetal)

	// Never inside: the silo's whole memory and disk, from the host. The file delivery is in its RAM
	// (tmpfs), never on its disk.
	var s v1.Silo
	if err := json.Unmarshal([]byte(must(kvo.Run, "", "get", "silo", "agent", "-n", "dev", "-o", "json")), &s); err != nil {
		t.Fatal(err)
	}
	n := cloudhypervisor.NamesFor(kri.ID{Namespace: s.Namespace, Name: s.Name, UID: s.UID})
	chr := cloudhypervisor.BinDir + "/ch-remote --api-socket " + n.Socket
	snap := n.Dir + "/snap"
	if out, err := sh("metal", fmt.Sprintf("rm -rf %[1]s && install -d -o %[2]s -g %[2]s %[1]s && %[3]s pause && %[3]s snapshot file://%[1]s; %[3]s resume; ls -la %[1]s", snap, cloudhypervisor.VMMUser, chr)); err != nil || !strings.Contains(out, "memory-ranges") {
		t.Fatalf("snapshot: %v\n%s", err, out)
	}
	count := func(file, needle string) int {
		out, err := sh("metal", fmt.Sprintf("grep -a -o -F -e '%s' %s | wc -l", needle, file))
		if err != nil {
			t.Fatalf("scan %s: %v %s", file, err, out)
		}
		c, _ := strconv.Atoi(strings.TrimSpace(out))
		return c
	}
	mem, disk := snap+"/memory-ranges", "/dev/"+cloudhypervisor.VG+"/"+n.LV
	for _, c := range []struct {
		where, file, needle string
		want0               bool
	}{
		{"memory", mem, apiKey, true},
		{"memory", mem, apiKey2, true},
		{"memory", mem, tls2, false}, // control: the file delivery is in its RAM (tmpfs)
		{"disk", disk, apiKey, true},
		{"disk", disk, apiKey2, true},
		{"disk", disk, tls2, true},                      // tmpfs: a file delivery never reaches the disk
		{"disk", disk, "kevaso-e2e-disk-marker", false}, // control: the scan reads the disk
	} {
		got := count(c.file, c.needle)
		what := "the API key"
		switch c.needle {
		case apiKey2:
			what = "the rotated API key"
		case tls2:
			what = "the delivered file's value"
		case "kevaso-e2e-disk-marker":
			what = "the disk marker"
		}
		if c.want0 && got != 0 {
			t.Errorf("%s found %d times in the silo's %s", what, got, c.where)
		} else if !c.want0 && got == 0 {
			t.Errorf("control: %s not found in the silo's %s: the scan doesn't work", what, c.where)
		} else {
			t.Logf("%s in the silo's %s: %d", what, c.where, got)
		}
	}
	_, _ = sh("metal", "rm -rf "+snap)

	// The master key rotates under the secrets; every call above is in the audit log.
	rot, err := sh("metal", "kevasod admin kms-rotate")
	if err != nil || !strings.Contains(rot, `"rewrapped":4`) {
		t.Errorf("kms-rotate: %v %s", err, rot)
	}
	expect("after the master key rotation", must(kvo.Run, "", "get", "secret", "db-password", "-n", "dev", "--reveal", "--key", "password"), dbPassword2)
	if out, _ := kvoRun(ctx, "", "get", "secret", "api-key", "-n", "dev", "--reveal", "--key", "token"); !strings.Contains(out, "write-only") {
		t.Errorf("revealing a write-only secret: %q", out)
	}
	audit, _ := sh("metal", `grep -c '"event":"broker"' /var/lib/kevaso/audit.log; grep '"event":"broker"' /var/lib/kevaso/audit.log | grep -c '"allowed":false'`)
	t.Logf("broker calls in the audit log (all, refused): %s", strings.Join(strings.Fields(audit), ", "))
	if f := strings.Fields(audit); len(f) != 2 || f[0] == "0" || f[1] == "0" {
		t.Errorf("audit log: %q", audit)
	}
	if leaked, _ := sh("metal", fmt.Sprintf("grep -c -F -e '%s' /var/lib/kevaso/audit.log; journalctl -u kevasod --no-pager | grep -c -F -e '%s'", apiKey, apiKey)); strings.Fields(leaked)[0] != "0" || strings.Fields(leaked)[1] != "0" {
		t.Errorf("the API key is in the audit log or kevasod's journal: %q", leaked)
	}
}

// kvoRun runs kvo and returns its combined output and exit code.
func kvoRun(ctx context.Context, stdin string, args ...string) (string, int) {
	var o bytes.Buffer
	code := kvo.Run(ctx, args, strings.NewReader(stdin), &o, &o)
	return o.String(), code
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return l
}
