//go:build metal

package e2e

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/builtin/kri/cloudhypervisor"
	"kevaso.com/core/builtin/kri/openshell"
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/sdk/kri"
)

// TestMetalOpenShell is OpenShell on the machine, both drivers (openshell: a VM sandbox;
// openshell-container: a Docker one), added to the worker with kvoadm host enable-worker next to
// cloud-hypervisor and docker, whose silos keep running untouched throughout:
//
//   - both runtimes install on the machine's Ubuntu and get Ready;
//   - a silo of each runs: kvo exec, a terminal of the Mac's size (kvo exec -it), the name it
//     has on its gateway;
//   - what OpenShell can't do is refused at admission with its reason: a service (a HostPort
//     one: it has no network card), an intercept secret (not supported by this runtime: OpenShell's
//     own proxy terminates the sandbox's TLS), a registry pull; env, envFrom, broker, sign and
//     proxy are accepted (TestOpenShellSilos covers them on Lima);
//   - file and once secrets are written into the sandbox's /dev/shm as its own user: a file
//     there, rewritten on rotation, and a once file read once, then gone;
//   - egress: with no EgressPolicy a sandbox reaches nothing outside (OpenShell allows only what
//     its policy lists); an EgressPolicy selecting it opens the stand-in API's name, applied to
//     the running sandbox, and a name it doesn't list stays refused;
//   - the gateway stopped behind Kevaso's back: the agent starts the silo again; kvo reset makes
//     it fresh (a file written before is gone); delete leaves nothing of it on its gateway;
//   - the runtimes are taken off again. kvoadm reset at the end of the run covers what they
//     installed (the package, the gateways' units, users and state, the sandboxes' images):
//     its checklist, and TestMetalCheck.
//
// Listens on nothing outside (the service is refused).
func TestMetalOpenShell(t *testing.T) {
	c := metal(t)
	ns := "osh"
	c.namespace(ns, "egresspolicy/api", "secret/plain", "secret/signer", "secret/shm", "secret/shm-once", "secret/regcred")

	// Side by side: a microVM and a docker silo, from before the runtimes are added.
	c.apply(vmEcho(ns, "vmside", 8080) + "---\n" + boxEcho(ns, "ctside", 8080))
	c.waitRunning(ns, 20*time.Minute, "vmside", "ctside")
	vm := c.silo(ns, "vmside")
	vmUnit := cloudhypervisor.NamesFor(kri.ID{Namespace: ns, Name: vm.Name, UID: vm.UID}).Unit
	ctUID := c.silo(ns, "ctside").UID
	sides := func() string {
		return strings.TrimSpace(c.mustSh(`docker ps -q --filter label=kevaso.com/uid=`+ctUID+` --filter label=kevaso.com/name | xargs -r docker inspect -f '{{.State.StartedAt}}'`)) + " " +
			strings.TrimSpace(c.mustSh("systemctl show -p ActiveEnterTimestamp,ActiveState --value "+vmUnit))
	}
	before := sides()

	c.enableWorker("cloud-hypervisor", "docker", "openshell", "openshell-container")
	t.Cleanup(func() { c.enableWorker("cloud-hypervisor", "docker") })
	c.runtimeReady("openshell", 25*time.Minute)
	c.runtimeReady("openshell-container", 25*time.Minute)
	c.expect("OpenShell's package is installed", c.mustSh("dpkg-query -W -f '${Status} ${Version}' "+openshell.Package+" 2>&1"), "install ok installed "+strings.TrimPrefix(openshell.Version, "v"))

	// Refused at admission, each with its reason. The secrets allow every way, so the refusal is
	// OpenShell's.
	c.must("x", "create", "secret", "plain", "-n", ns, "--from-file", "token=-")
	c.must("x", "create", "secret", "regcred", "-n", ns, "--type", "registry", "--server", "registry.example", "--username", "u", "--from-file", "password=-")
	osSilo := func(name, runtime, extra string) string {
		return fmt.Sprintf("---\napiVersion: kevaso/v1\nkind: Silo\nmetadata: { name: %s, namespace: %s }\nspec:\n  runtime: %s\n  container: { image: ubuntu-24.04 }\n  resources: { requests: { cpu: 1, memory: 1Gi } }\n%s",
			name, ns, runtime, extra)
	}
	for _, rt := range []string{"openshell", "openshell-container"} {
		for what, c2 := range map[string]struct{ extra, want string }{
			"a HostPort service":      {"  ports: [{ name: web, port: 18150 }]\n  services:\n    - type: HostPort\n      ports: [{ port: web }]\n", "no network interface, so no service"},
			"a file outside /dev/shm": {"  secrets: [{ name: plain, key: token, deliver: file, path: /run/secrets/plain }]\n", "must be a clean path under /dev/shm/"},
			"intercept":               {"  secrets: [{ name: plain, key: token, deliver: intercept, to: { host: " + osInetName + " } }]\n", "not supported by this runtime (" + rt + "): use proxy, broker or env instead"},
			"a registry pull":         {"", "OpenShell pulls images through its own gateway"},
		} {
			m := osSilo("refused", rt, c2.extra)
			if what == "a registry pull" {
				m = strings.Replace(m, "container: { image: ubuntu-24.04 }", "container: { image: registry.example/x:1, pull: { secrets: [regcred] } }", 1)
			}
			out, code := c.kvo(m, "apply", "-f", "-")
			if code == 0 {
				t.Errorf("%s: %s accepted", rt, what)
				_, _ = c.kvo("", "delete", "silo", "refused", "-n", ns)
				continue
			}
			c.expect(rt+": "+what+" refused, saying why", out, c2.want)
		}
	}

	// A silo of each, labelled for the EgressPolicy below. A sandbox resolves names through
	// OpenShell's own DNS, not the host's /etc/hosts, and that refuses a name for a loopback
	// address: the stand-in API gets a public name (sslip.io) for a private address on a link of
	// the test's on the machine (kvt-inet0, which the reset removes), with a certificate from the
	// stand-in internet's CA (which OpenShell's proxy trusts through --egress-extra-ca).
	c.mustSh(osInetSetup)
	// Each with a file and a once secret, written as the sandbox's user into its /dev/shm.
	shm, shmOnce := randomValue(t, "shm-"), randomValue(t, "once-")
	c.must(shm, "create", "secret", "shm", "-n", ns, "--from-file", "token=-")
	c.must(shmOnce, "create", "secret", "shm-once", "-n", ns, "--from-file", "token=-")
	const shmSecrets = "  secrets:\n    - { name: shm, key: token, deliver: file }\n    - { name: shm-once, key: token, deliver: once }\n"
	c.apply(withLabels(osSilo("osvm", "openshell", shmSecrets), "egress: os") + withLabels(osSilo("osct", "openshell-container", shmSecrets), "egress: os"))
	c.waitRunning(ns, 35*time.Minute, "osvm", "osct")

	// No EgressPolicy: OpenShell allows nothing outside. (OpenShell takes at most 4 MiB of piped
	// stdin: the client compressed.)
	hget := buildHget(t, c.arch)
	kvoBin := buildKvo(t)
	for _, s := range []string{"osvm", "osct"} {
		var o bytes.Buffer
		if code := kvo.Run(c.ctx, []string{"exec", "silo", s, "-n", ns, "--", "sh", "-c", "gunzip -c > /sandbox/hget && chmod +x /sandbox/hget"}, bytes.NewReader(hget), &o, &o); code != 0 {
			t.Fatalf("upload hget to %s: %d %s", s, code, o.String())
		}
		if got, _ := c.in(ns, s, `/sandbox/hget https://`+osInetName+`/`); strings.HasPrefix(got, "200") {
			t.Errorf("%s, no EgressPolicy: the stand-in API answered: %q", s, got)
		} else {
			t.Logf("%s, no EgressPolicy: the stand-in API refused (%s)", s, firstLineOf(got))
		}
	}
	// An EgressPolicy selecting both opens the stand-in API's name.
	c.apply(egressPolicy(ns, "api", "egress=os", "{ to: "+osInetName+" }"))
	for _, s := range []string{"osvm", "osct"} {
		t.Run(s, func(t *testing.T) {
			c := c.with(t)
			c.expect("kvo exec", func() string { o, _ := c.in(ns, s, "echo exec-ok"); return o }(), "exec-ok")
			// file and once, in /dev/shm.
			c.eventually("a file secret in /dev/shm", 2*time.Minute, func() (bool, string) {
				o, _ := c.in(ns, s, "cat /dev/shm/secrets/shm/token")
				return o == shm, o
			})
			o, _ := c.in(ns, s, "cat /dev/shm/secrets/shm-once/token")
			c.expect("a once secret: its first read gives the value", o, shmOnce)
			c.eventually("a once secret: gone after its first read", 30*time.Second, func() (bool, string) {
				o, _ := c.in(ns, s, "cat /dev/shm/secrets/shm-once/token 2>/dev/null || echo gone")
				return o == "gone", o
			})
			// A terminal of the Mac's size, its exit code.
			p := startPty(t, c.ctx, kvoBin, 29, 97, "exec", "-it", "silo", s, "-n", ns, "--", "sh", "-c", `echo "tty=$(tty) size=$(stty size)"; exit 5`)
			p.waitFor("kvo exec -it: a terminal of the Mac's size", regexp.MustCompile(`tty=/dev/pts/\d+ size=29 97`), 2*time.Minute)
			if code := p.exit(time.Minute); code != 5 {
				t.Errorf("kvo exec -it exit code %d, want 5", code)
			}
			// Its name on its gateway.
			id := kri.ID{Namespace: ns, Name: s, UID: c.silo(ns, s).UID}
			name := openshell.SandboxName(id)
			if s == "osct" {
				c.expect("the Docker sandbox is named for the silo", c.mustSh("docker ps --format '{{.Names}}'"), name)
			}
			t.Logf("its hostname inside: %s; its sandbox: %s", func() string { o, _ := c.in(ns, s, "hostname"); return o }(), name)

			// The EgressPolicy, applied to the running sandbox: its name answers, nothing else.
			c.eventually("the name the EgressPolicy lists answers", 3*time.Minute, func() (bool, string) {
				got, _ := c.in(ns, s, `/sandbox/hget https://`+osInetName+`/v1/models`)
				return strings.HasPrefix(got, "200") && strings.Contains(got, `"auth": "none"`), got
			})
			if got, _ := c.in(ns, s, `/sandbox/hget https://example.com/`); strings.HasPrefix(got, "200") {
				t.Errorf("a name the EgressPolicy doesn't list answered: %q", got)
			} else {
				t.Logf("a name the EgressPolicy doesn't list: refused (%s)", firstLineOf(got))
			}

			// Its gateway stopped behind Kevaso's back: the silo is started again.
			c.upload(ns, s, "/sandbox/marker", "before-reset")
			driver := map[string]string{"osvm": openshell.DriverVM, "osct": openshell.DriverDocker}[s]
			gw := openshell.Gateway{Key: openshell.GatewayKey(driver, openshell.ScopeNamespace, id)}.Unit()
			c.expect("its gateway runs", c.mustSh("systemctl is-active "+gw+" || true"), "active")
			c.mustSh("systemctl stop " + gw)
			c.eventually("the gateway stopped: the agent starts it and the silo again", 10*time.Minute, func() (bool, string) {
				active, _ := c.sh("systemctl is-active " + gw)
				out, code := c.in(ns, s, "echo back")
				return strings.TrimSpace(active) == "active" && code == 0 && out == "back", strings.TrimSpace(active) + " " + out
			})
			// Does the gateway bring its sandbox back by itself (outside Runtime.Start)? With
			// kevasod stopped, so the agent starts nothing: the gateway restarted, then a minute.
			// Recorded either way (a finding, not an expectation).
			c.mustSh("systemctl stop kevasod")
			c.mustSh("systemctl restart " + gw)
			time.Sleep(time.Minute)
			own := strings.TrimSpace(c.mustSh(`systemctl is-active ` + gw + ` || true; ` +
				`docker ps --filter name=` + name + ` --format '{{.Names}} {{.Status}}' 2>/dev/null; pgrep -af -- '` + name + `' | grep -v pgrep | head -3 || true`))
			t.Logf("FINDING (b) %s: its gateway restarted with kevasod stopped, a minute later: %q", s, own)
			c.mustSh("systemctl start kevasod")
			c.eventually("kevasod back: the silo runs", 10*time.Minute, func() (bool, string) {
				out, code := c.in(ns, s, "echo back")
				return code == 0 && out == "back", out
			})
			// kvo reset: fresh, the file is gone.
			c.must("", "reset", "silo", s, "-n", ns)
			c.eventually("kvo reset: a fresh sandbox", 10*time.Minute, func() (bool, string) {
				out, code := c.in(ns, s, "cat /sandbox/marker 2>/dev/null || echo gone")
				return code == 0 && out == "gone", out
			})
		})
	}
	if after := sides(); after != before {
		t.Errorf("the docker and microVM silos restarted while OpenShell came and went: %q → %q", before, after)
	} else {
		t.Log("the docker and microVM silos kept running throughout")
	}

	// Delete: nothing of them left on their gateways.
	ct := openshell.SandboxName(kri.ID{Namespace: ns, Name: "osct", UID: c.silo(ns, "osct").UID})
	for _, s := range []string{"osvm", "osct"} {
		c.must("", "delete", "silo", s, "-n", ns)
	}
	c.eventually("deleted: the Docker sandbox is gone", 5*time.Minute, func() (bool, string) {
		out := c.mustSh("docker ps -a --format '{{.Names}}'")
		return !strings.Contains(out, ct), out
	})
	t.Logf("on the host after the deletes:\n%s", c.mustSh(`systemctl list-units --plain --no-legend 'kevaso-openshell-*'; ls /var/lib/kevaso-openshell/gw 2>&1; docker images --format '{{.Repository}}:{{.Tag}}' | grep -iv python | head`))
}

// TestMetalOpenShellPanes is panes from OpenShell silos (ADR 0014), both drivers: each pushes a
// status pane and an HTML pane with its bundle to its host's sandbox endpoint, through OpenShell's
// own proxy, which puts the silo's token in place of $KEVASO_TOKEN; the bundle comes back byte for
// byte. A push without the token is refused, and so is one from a silo without spec.panes. A push
// over the limit cuts that silo off.
//
// Listens on nothing outside.
func TestMetalOpenShellPanes(t *testing.T) {
	c := metal(t)
	ns := "ospanes"
	c.enableWorker("cloud-hypervisor", "docker", "openshell", "openshell-container")
	t.Cleanup(func() { c.enableWorker("cloud-hypervisor", "docker") })
	// Cleanups run last to first: the namespace and its silos go, then their sandboxes on the
	// host, and only then are the runtimes that remove them turned off.
	t.Cleanup(func() {
		c.eventually("the sandboxes' containers are gone", 5*time.Minute, func() (bool, string) {
			out := c.mustSh("docker ps -a --format '{{.Names}}' | grep '^openshell-' || true")
			return strings.TrimSpace(out) == "", out
		})
	})
	c.namespace(ns)
	c.runtimeReady("openshell", 25*time.Minute)
	c.runtimeReady("openshell-container", 25*time.Minute)
	silo := func(name, runtime, extra string) string {
		return "---\napiVersion: kevaso/v1\nkind: Silo\nmetadata: { name: " + name + ", namespace: " + ns + " }\nspec:\n  runtime: " + runtime +
			"\n  container: { image: ubuntu-24.04 }\n  resources: { requests: { cpu: 1, memory: 1Gi } }\n" + extra
	}
	const on = "  panes: { allow: [status, html] }\n"
	c.apply(silo("osvm", "openshell", on) + silo("osct", "openshell-container", on) + silo("quiet", "openshell-container", ""))
	c.waitRunning(ns, 35*time.Minute, "osvm", "osct", "quiet")

	push := func(c *mt, silo, args string) (string, int) {
		c.t.Helper()
		return c.in(ns, silo, "/sandbox/pane-push "+args)
	}
	tool := buildSandboxTool(t, c.arch, sandboxPanePushGo)
	for _, s := range []string{"osvm", "osct", "quiet"} {
		var o bytes.Buffer
		if code := kvo.Run(c.ctx, []string{"exec", "silo", s, "-n", ns, "--", "sh", "-c", "gunzip -c > /sandbox/pane-push && chmod +x /sandbox/pane-push"}, bytes.NewReader(tool), &o, &o); code != 0 {
			t.Fatalf("upload pane-push to %s: %d %s", s, code, o.String())
		}
		c.upload(ns, s, "/tmp/status.json", `{"panes": [{"pane": "build", "kind": "status", "state": "running", "progress": 0.5, "title": "Building", "ttl": "5m"}]}`)
	}
	for _, s := range []string{"osvm", "osct"} {
		t.Run(s, func(t *testing.T) {
			c := c.with(t)
			// The sandbox holds OpenShell's placeholder, never the token. It comes a little after
			// the silo runs, when the gateway has taken the credential.
			if !c.eventually("$KEVASO_TOKEN is OpenShell's placeholder", 2*time.Minute, func() (bool, string) {
				tok, _ := c.in(ns, s, "echo $KEVASO_TOKEN")
				return strings.HasPrefix(tok, "openshell:"), tok
			}) {
				return
			}
			if out, code := push(c, s, "/tmp/status.json"); code != 0 {
				t.Fatalf("a status pane: %d %s", code, out)
			}
			bundle := "<!doctype html><title>" + s + "</title>\n"
			c.upload(ns, s, "/tmp/bundle", bundle)
			if out, code := push(c, s, "--bundle /tmp/bundle"); code != 0 {
				t.Fatalf("a bundle: %d %s", code, out)
			}
			c.upload(ns, s, "/tmp/html.json", fmt.Sprintf(`{"panes": [{"pane": "preview", "kind": "html", "bundle": "sha256:%x", "title": "Preview"}]}`, sha256.Sum256([]byte(bundle))))
			if out, code := push(c, s, "/tmp/html.json"); code != 0 {
				t.Fatalf("an HTML pane: %d %s", code, out)
			}
			c.eventually("kvo get panes shows both", 2*time.Minute, func() (bool, string) {
				out, _ := c.kvo("", "get", "panes", "-n", ns)
				return strings.Contains(out, s+".build") && strings.Contains(out, s+".preview"), out
			})
			file := filepath.Join(t.TempDir(), "bundle")
			c.must("", "pane", "bundle", s+".preview", "-n", ns, "-o", file)
			if got, err := os.ReadFile(file); err != nil || string(got) != bundle {
				t.Errorf("the bundle came back as %q (%v), want %q", got, err, bundle)
			}
			if out, code := c.in(ns, s, "KEVASO_TOKEN=wrong /sandbox/pane-push /tmp/status.json"); code != 1 {
				t.Errorf("a push with a wrong token: exit %d, want refused: %s", code, out)
			} else {
				t.Logf("a wrong token: refused (%s)", firstLineOf(out))
			}
			// Last: it cuts the silo off.
			c.upload(ns, s, "/tmp/big.json", `{"panes": [{"pane": "build", "kind": "status", "message": "`+strings.Repeat("x", 400<<10)+`"}]}`)
			if out, code := push(c, s, "/tmp/big.json"); code != 1 {
				t.Errorf("an oversized push: exit %d, want refused: %s", code, out)
			}
			c.eventually("an oversized push cuts the silo off", time.Minute, func() (bool, string) {
				for _, cd := range c.silo(ns, s).Status.Conditions {
					if cd.Type == "Panes" && cd.Reason == "CutOff" {
						return true, cd.Message
					}
				}
				return false, ""
			})
		})
	}
	if out, code := push(c, "quiet", "/tmp/status.json"); code != 1 {
		t.Errorf("a silo without spec.panes: exit %d, want refused: %s", code, out)
	} else {
		t.Logf("a silo without spec.panes: refused (%s)", firstLineOf(out))
	}
	if out, _ := c.kvo("", "get", "panes", "-n", ns); strings.Contains(out, "quiet.") {
		t.Errorf("a silo without spec.panes has a pane:\n%s", out)
	}
}

// osInetName is the stand-in API for OpenShell's sandboxes: a public name for 192.168.250.1.
const osInetName = "kvt-api.192-168-250-1.sslip.io"

// osInetSetup serves osInetName on 192.168.250.1:443 (a dummy link, kvt-inet0) like
// metalInetSetup's server (the same CA, which OpenShell's proxy trusts), as a transient unit the
// reset stops (kvt-inet-os).
const osInetSetup = `set -e; cd /var/lib/kvt-inet
ip link show kvt-inet0 >/dev/null 2>&1 || { ip link add kvt-inet0 type dummy; ip link set kvt-inet0 up; }
ip addr show dev kvt-inet0 | grep -qF ' 192.168.250.1/' || ip addr add 192.168.250.1/32 dev kvt-inet0
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout os.key -out os.csr -subj /CN=` + osInetName + ` 2>/dev/null
printf 'subjectAltName=DNS:` + osInetName + `\n' > os.ext
openssl x509 -req -in os.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile os.ext -out os.pem 2>/dev/null
sed -e 's#/var/lib/kvt-inet/leaf.pem#/var/lib/kvt-inet/os.pem#' -e 's#/var/lib/kvt-inet/leaf.key#/var/lib/kvt-inet/os.key#' -e 's#"` + metalInetAddr + `"#"192.168.250.1"#' server.py > os-server.py
systemctl stop kvt-inet-os 2>/dev/null || true
systemd-run --unit=kvt-inet-os python3 /var/lib/kvt-inet/os-server.py >/dev/null
`

// buildHget builds the tiny HTTP client for the sandboxes (OpenShell's image has no curl), gzipped.
func buildHget(t *testing.T, arch string) []byte { return buildSandboxTool(t, arch, hgetGo) }

// buildSandboxTool builds one-file Go program source for the sandboxes, static and gzipped
// (OpenShell takes at most 4 MiB of piped stdin).
func buildSandboxTool(t *testing.T, arch, source string) []byte {
	t.Helper()
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "tool.go"), filepath.Join(dir, "tool")
	if err := os.WriteFile(src, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	b := exec.Command("go", "build", "-ldflags", "-s -w", "-o", bin, src)
	b.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if out, err := b.CombinedOutput(); err != nil {
		t.Fatalf("build a sandbox tool: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return gz.Bytes()
}

func firstLineOf(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

// with is the suite's cluster reporting to a subtest.
func (c *mt) with(t *testing.T) *mt {
	d := *c
	d.t = t
	return &d
}
