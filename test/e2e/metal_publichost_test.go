//go:build metal

package e2e

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/testbed/remote"
)

// The fake API on the internet for TestMetalPublicHost: three names on one public address, on a
// machine outside the cluster.
const (
	pubAPI   = "api.kvt-public.test"   // the silos' intercept and proxy host
	pubPass  = "pass.kvt-public.test"  // the one name the EgressPolicy lists
	pubOther = "other.kvt-public.test" // a name nothing lists
	pubUnit  = "kvt-pubapi"            // its transient unit there
)

// TestMetalPublicHost is egress by name to a public address, under an EgressPolicy: what Lima
// can't show, since under a policy a name never leads to a private address (K-057), and Lima's
// stand-in internet is one. The owner's call: no exception for tests; these checks run here,
// against a fake API on a public address of a machine outside the cluster (every cluster host's
// address is refused to a name as well).
//
// From a microVM and a container, with a policy that lists one name and no address:
//
//   - its own intercept host, which the policy doesn't list: reached, the key added by the gate;
//   - its own proxy host, the same: reached through the egress proxy, the key added;
//   - the name the policy lists: passed through with the real certificate, nothing added;
//   - a name nothing lists, and the address itself (no SNI): refused;
//   - the key rotated: the gate adds the new one, by intercept and by proxy.
//
// The outside machine: KEVASO_METAL_INET_HOST (USER@ADDRESS), KEVASO_METAL_INET_HOSTKEY and
// KEVASO_METAL_INET_EXTERNAL_IP (its public IPv4; the key is KEVASO_METAL_KEY unless
// KEVASO_METAL_INET_KEY says another). It needs python3 and 443 free and open to the cluster's
// machine. The test serves the API there as a transient unit, and stops it and removes its files
// when it ends; nothing of Kevaso's is installed there.
func TestMetalPublicHost(t *testing.T) {
	cfg, err := remote.FromEnvPrefix(os.Getenv, "KEVASO_METAL_INET")
	if errors.Is(err, remote.ErrNotConfigured) {
		t.Skipf("a fake API on a public address outside the cluster: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	c := metal(t)
	if cfg.ExternalIP == c.cfg.ExternalIP || cfg.Address == c.cfg.Address {
		t.Fatalf("KEVASO_METAL_INET_* names the cluster's own machine: a name never leads to a cluster host's address either; use a machine outside the cluster")
	}
	inet := remote.New(cfg)
	defer func() { _ = inet.Close() }()

	// The API's certificate, from the suite's test CA on the cluster's machine (kevasod trusts it
	// through --egress-extra-ca), served on the outside machine.
	leaf := c.mustSh(`set -e; d=$(mktemp -d); cd $d
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj /CN=` + pubAPI + ` 2>/dev/null
printf 'subjectAltName=DNS:` + pubAPI + `,DNS:` + pubPass + `,DNS:` + pubOther + `\n' > ext
openssl x509 -req -in leaf.csr -CA /var/lib/kvt-inet/ca.pem -CAkey /var/lib/kvt-inet/ca.key -CAcreateserial -days 2 -extfile ext -out leaf.pem 2>/dev/null
cat leaf.pem leaf.key; rm -rf $d`)
	serve := `set -e
command -v python3 >/dev/null || { echo "no python3 on the outside machine"; exit 1; }
mkdir -p /var/lib/` + pubUnit + ` && cd /var/lib/` + pubUnit + `
cat > leaf.pem
cat > server.py <<'PY'
import ssl, hashlib, json, http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        a = self.headers.get("Authorization")
        body = json.dumps({"host": self.headers.get("Host"), "auth": hashlib.sha256(a.encode()).hexdigest()[:16] if a else "none"}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("/var/lib/` + pubUnit + `/leaf.pem")
s = http.server.ThreadingHTTPServer(("0.0.0.0", 443), H); s.socket = ctx.wrap_socket(s.socket, server_side=True); s.serve_forever()
PY
systemctl stop ` + pubUnit + ` 2>/dev/null || true
systemctl reset-failed ` + pubUnit + ` 2>/dev/null || true
systemd-run --unit=` + pubUnit + ` python3 /var/lib/` + pubUnit + `/server.py
sleep 1; systemctl is-active ` + pubUnit
	if out, err := inet.Run(c.ctx, serve, []byte(leaf)); err != nil {
		t.Fatalf("the fake API on %s: %v\n%s", cfg.Address, err, out)
	}
	t.Cleanup(func() {
		_, _ = inet.Run(c.ctx, "systemctl stop "+pubUnit+" 2>/dev/null; systemctl reset-failed "+pubUnit+" 2>/dev/null; rm -rf /var/lib/"+pubUnit, nil)
		_, _ = c.sh("sed -i '/kvt-public.test/d' /etc/hosts")
	})
	// The gate resolves a name itself, on the host: the names lead to the outside machine.
	c.mustSh(fmt.Sprintf("sed -i '/kvt-public.test/d' /etc/hosts; printf '%%s %%s %%s %%s %%s\\n' %s %s %s %s '%s' >> /etc/hosts",
		cfg.ExternalIP, pubAPI, pubPass, pubOther, remote.HostsMarker))
	if out, err := c.sh("curl -sS --max-time 10 --cacert /var/lib/kvt-inet/ca.pem https://" + pubPass + "/ 2>&1"); err != nil || !strings.Contains(out, `"host"`) {
		t.Fatalf("the cluster's machine can't reach the fake API at %s:443 (a provider firewall?): %v %s", cfg.ExternalIP, err, out)
	}

	ns := "pubhost"
	c.namespace(ns, "egresspolicy/one-name", "secret/api-key")
	apiKey := randomValue(t, "sk-")
	c.must(apiKey, "create", "secret", "api-key", "-n", ns, "--from-file", "token=-", "--allow", "intercept,proxy", "--write-only")
	keyed := "    - { name: api-key, key: token, deliver: intercept, to: { host: " + pubAPI + " } }\n" +
		"    - { name: api-key, key: token, deliver: proxy, to: { host: " + pubAPI + " } }\n"
	// One name, no address: the outside machine's address is reached only through names.
	c.apply(egressPolicy(ns, "one-name", "egress=pub", "{ to: "+pubPass+" }") + `apiVersion: kevaso/v1
kind: Silo
metadata: { name: vm, namespace: ` + ns + `, labels: { egress: pub } }
spec:
  runtime: cloud-hypervisor
  vm: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 768Mi } }
  disk: { size: 5Gi }
  secrets:
` + keyed + `---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: box, namespace: ` + ns + `, labels: { egress: pub } }
spec:
  runtime: docker
  container: { image: ` + metalShell + `, command: [sh, -c, "while :; do sleep 3600; done"] }
  resources: { requests: { cpu: 1, memory: 256Mi } }
  secrets:
` + keyed)
	c.waitRunning(ns, 20*time.Minute, "vm", "box")

	// The silo resolves the names anywhere (203.0.113.9, TEST-NET-3): the gate goes by the name.
	check := func(silo, apiKey, step string) {
		t.Run(silo+"/"+step, func(t *testing.T) {
			c := &mt{metalSuite: c.metalSuite, t: t, ctx: c.ctx}
			in := func(script string) string { o, _ := c.in(ns, silo, script); return o }
			want := `"auth": "` + authHash("Bearer "+apiKey) + `"`
			intercepted := func() string {
				return in("curl -sS --max-time 15 -H 'Authorization: Bearer fake' --resolve " + pubAPI + ":443:203.0.113.9 https://" + pubAPI + "/v1/models 2>&1")
			}
			proxied := func() string {
				return in("curl -sS --max-time 15 -x " + proxyURL + " -H 'Authorization: Bearer fake' http://" + pubAPI + "/v1/models 2>&1")
			}
			var got string
			for i := 0; i < 45; i++ { // a rotation reaches the gate within its own time
				if got = intercepted(); strings.Contains(got, want) {
					break
				}
				time.Sleep(2 * time.Second)
			}
			c.expect("its own intercept host, which the policy doesn't list: the key added", got, want)
			c.expect("its own proxy host, which the policy doesn't list: the key added", proxied(), want)
			if step != "first" {
				return
			}
			pass := in("curl -sSvk --max-time 15 --resolve " + pubPass + ":443:203.0.113.9 https://" + pubPass + "/ 2>&1")
			c.expect("the name the policy lists passes through (the real certificate)", pass, "CN=kvt-internet-ca")
			c.expect("…with nothing added", pass, `"auth": "none"`)
			refused := func(what, got string) {
				if strings.Contains(got, `"host"`) {
					t.Errorf("%s should be refused, got %q", what, got)
				} else {
					t.Logf("%s: refused (%s)", what, firstLineOf(got))
				}
			}
			refused("a name nothing lists", in("curl -sSk --max-time 10 --resolve "+pubOther+":443:203.0.113.9 https://"+pubOther+"/ 2>&1"))
			refused("the address itself (no SNI)", in("curl -sSk --max-time 10 https://"+cfg.ExternalIP+"/ 2>&1"))
		})
	}
	for _, s := range []string{"vm", "box"} {
		check(s, apiKey, "first")
	}
	apiKey2 := randomValue(t, "sk-")
	c.must(apiKey2, "secret", "set", "api-key", "-n", ns, "--from-file", "token=-")
	for _, s := range []string{"vm", "box"} {
		check(s, apiKey2, "rotated")
	}
}
