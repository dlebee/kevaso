//go:build e2e

package e2e

import (
	"bytes"
	"compress/gzip"
	"context"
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
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/testbed"
)

// TestOpenShellSilos is M8's "done when" on both drivers: one KVM host runs the openshell (VM) and
// openshell-container (Docker) runtimes, each sandbox under a gateway of its own user in a
// locked-down unit. With no EgressPolicy an OpenShell silo reaches nothing outside (OpenShell only
// allows what its policy lists); an EgressPolicy selecting it becomes OpenShell's policy, applied
// to the running sandbox: the name it lists answers, everything else is refused. Secrets: file and
// once are written into the sandbox's /dev/shm as its own user (a file rewritten on rotation, a
// once file read once, then gone); broker and proxy go to the host's sandbox endpoint
// (https://10.66.0.1:15443), where OpenShell's proxy puts the silo's identity token in place of
// the placeholder in $KEVASO_TOKEN (the sandbox never holds the token, and without it the endpoint
// knows no silo); env is set when the sandbox is made, so a rotated value waits (SecretsDelivered
// and kvo describe say so) until kvo reset silo makes it again; intercept is refused at apply.
//
//	metal-1  control plane + worker with openshell and openshell-container
//	client   "the internet": HTTPS for api.*, pass.* and other.* (names from sslip.io)
func TestOpenShellSilos(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Minute)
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
		"metal":  {Role: "metal", CPUs: 6, Memory: "8GiB", Disk: "40GiB", KVM: true, Shared: true},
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
	zone := strings.ReplaceAll(clientIP, ".", "-") + ".sslip.io" // public DNS: NAME.<ip>.sslip.io → ip
	apiHost, passHost, otherHost := "api."+zone, "pass."+zone, "other."+zone
	t.Logf("metal-1 %s, client %s (%s)", metalIP, clientIP, zone)

	setup := strings.ReplaceAll(inetSetup, "DNS:api.allowed.test,DNS:pass.test,DNS:other.blocked.test", "DNS:"+apiHost+",DNS:"+passHost+",DNS:"+otherHost)
	caOut, err := sh("client", setup)
	if err != nil {
		t.Fatalf("internet: %v\n%s", err, caOut)
	}
	inetCA := caOut[strings.Index(caOut, "-----BEGIN CERTIFICATE-----"):]
	if _, err := sh("metal", fmt.Sprintf("mkdir -p /etc/kevaso && printf '%%s' '%s' > /etc/kevaso/test-internet-ca.pem && chmod 0644 /etc/kevaso/test-internet-ca.pem", strings.TrimSpace(inetCA))); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	bin := filepath.Join(tmp, "kevasod")
	hget := filepath.Join(tmp, "hget")
	_ = os.WriteFile(filepath.Join(tmp, "hget.go"), []byte(hgetGo), 0o644)
	for _, b := range [][]string{{"-o", bin, "kevaso.com/core/cmd/kevasod"}, {"-ldflags", "-s -w", "-o", hget, filepath.Join(tmp, "hget.go")}} {
		build := exec.CommandContext(ctx, "go", append([]string{"build"}, b...)...)
		build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %v: %v\n%s", b, err, out)
		}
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
		"--api-server", "https://127.0.0.1:6443", "--internal-ip", metalIP, "--worker",
		"--runtime", "openshell", "--runtime", "openshell-container", "--openshell-gateway-scope", "namespace",
		"--egress-extra-ca", "/etc/kevaso/test-internet-ca.pem")...)
	useAdminKvo(t, "e2e") // kvo's own context is a plain user; these steps are an admin's

	must(kvo.Run, "apiVersion: kevaso/v1\nkind: Namespace\nmetadata: { name: agents }\n", "apply", "-f", "-")
	shm, shmOnce := randomToken(t), randomToken(t)
	must(kvo.Run, shm, "create", "secret", "shm", "-n", "agents", "--from-file", "token=-")
	must(kvo.Run, shmOnce, "create", "secret", "shm-once", "-n", "agents", "--from-file", "token=-")
	brk, prx, envVal := randomToken(t), randomToken(t), randomToken(t)
	must(kvo.Run, envVal, "create", "secret", "envs", "-n", "agents", "--from-file", "token=-")
	must(kvo.Run, brk, "create", "secret", "brk", "-n", "agents", "--from-file", "token=-")
	must(kvo.Run, prx, "create", "secret", "prx", "-n", "agents", "--from-file", "token=-")
	osSilo := func(name, runtime string) string {
		return fmt.Sprintf(`---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: %s, namespace: agents, labels: { egress: agents } }
spec:
  runtime: %s
  container: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 1Gi } }
  env: [{ name: SECRET_ENV, valueFrom: { secretKeyRef: { name: envs, key: token } } }]
  secrets:
    - { name: shm, key: token, deliver: file }
    - { name: shm-once, key: token, deliver: once }
    - { name: brk, key: token }
    - { name: prx, key: token, deliver: proxy, to: { host: %s } }
`, name, runtime, apiHost)
	}
	// intercept is the one way in OpenShell can't take: refused at apply, saying what to use instead.
	for _, rt := range []string{"openshell", "openshell-container"} {
		m := fmt.Sprintf("apiVersion: kevaso/v1\nkind: Silo\nmetadata: { name: refused, namespace: agents }\nspec:\n  runtime: %s\n  container: { image: ubuntu-24.04 }\n  resources: { requests: { cpu: 1, memory: 1Gi } }\n  secrets: [{ name: shm, key: token, deliver: intercept, to: { host: %s } }]\n", rt, apiHost)
		if out, code := kvoRun(ctx, m, "apply", "-f", "-"); code == 0 || !strings.Contains(out, "not supported by this runtime ("+rt+"): use proxy, broker or env instead") {
			t.Errorf("%s, deliver intercept: exit %d %s", rt, code, out)
		} else {
			t.Logf("%s, deliver intercept: refused (%s)", rt, firstLine(out))
		}
	}
	manifest := osSilo("vm", "openshell") + osSilo("ct", "openshell-container")
	must(kvo.Run, manifest, "apply", "-f", "-")

	deadline := time.Now().Add(35 * time.Minute)
	waited := 0
	for {
		out, code := kvoRun(ctx, "", "get", "silos", "-n", "agents")
		if code == 0 && strings.Count(out, "Running") == 2 {
			t.Logf("silos:\n%s", out)
			break
		}
		if waited++; waited%12 == 0 {
			h, _ := kvoRun(ctx, "", "describe", "host", "metal-1")
			t.Logf("still waiting:\n%s\n%s", out, h)
		}
		if time.Now().After(deadline) || strings.Contains(out, "Failed") {
			j, _ := sh("metal", "journalctl -u kevasod -n 80 --no-pager | grep -v 'retry in' | tail -40; journalctl -u 'kevaso-openshell-*' -n 40 --no-pager")
			for _, s := range []string{"vm", "ct"} {
				desc, _ := kvoRun(ctx, "", "describe", "silo", s, "-n", "agents")
				t.Log(desc)
			}
			t.Fatalf("silos:\n%s\nkevasod:\n%s", out, j)
		}
		time.Sleep(10 * time.Second)
	}

	// OpenShell takes at most 4 MiB of piped stdin: send the client compressed.
	raw, err := os.ReadFile(hget)
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	hgetBin := gz.Bytes()
	in := func(s, script string) string {
		var o bytes.Buffer
		kvo.Run(ctx, []string{"exec", "silo", s, "-n", "agents", "--", "sh", "-c", script}, nil, &o, &o)
		return strings.TrimSpace(o.String())
	}
	refused := func(t *testing.T, what, got string) {
		t.Helper()
		if strings.Contains(got, `"host"`) {
			t.Errorf("%s answered: %q", what, got)
		} else {
			t.Logf("%s: refused (%s)", what, firstLine(got))
		}
	}
	for _, s := range []string{"vm", "ct"} {
		t.Run(s, func(t *testing.T) {
			var o, e bytes.Buffer
			if code := kvo.Run(ctx, []string{"exec", "silo", s, "-n", "agents", "--", "sh", "-c", "gunzip -c > /sandbox/hget && chmod +x /sandbox/hget"}, bytes.NewReader(hgetBin), &o, &e); code != 0 {
				t.Fatalf("upload hget: %d %s %s", code, o.String(), e.String())
			}
			// No EgressPolicy: OpenShell allows nothing outside.
			refused(t, "no policy: a name", in(s, `/sandbox/hget https://`+passHost+`/`))
			// file and once, in /dev/shm, written as the sandbox's user.
			if got := in(s, "cat /dev/shm/secrets/shm/token; echo; stat -c %U /dev/shm/secrets/shm/token; grep ' /dev/shm ' /proc/mounts | awk '{print $3}' | sort -u"); got != shm+"\n"+in(s, "id -un")+"\ntmpfs" {
				t.Errorf("a file secret in /dev/shm: %q", got)
			} else {
				t.Log("a file secret in /dev/shm (tmpfs), the sandbox user's")
			}
			if got := in(s, "cat /dev/shm/secrets/shm-once/token"); got != shmOnce {
				t.Errorf("a once secret, first read: %q", got)
			}
			gone := ""
			for i := 0; i < 15 && gone != "gone"; i++ {
				gone = in(s, "cat /dev/shm/secrets/shm-once/token 2>/dev/null || echo gone")
				time.Sleep(time.Second)
			}
			if gone != "gone" {
				t.Errorf("a once secret, after its first read: %q", gone)
			} else {
				t.Log("a once secret: read once, then gone")
			}
			if got := in(s, "echo $SECRET_ENV"); got != envVal {
				t.Errorf("an env secret, set when the sandbox was made: %q", got)
			} else {
				t.Log("an env secret: in the sandbox's environment")
			}
			// broker and proxy: the sandbox endpoint, the identity token added on the way.
			ep := fmt.Sprintf("https://%s:%d", v1.SandboxEndpointAddress, v1.SandboxEndpointPort)
			tok := `"` + v1.TokenHeader + `=$` + v1.TokenEnv + `"`
			if got := in(s, "echo $"+v1.TokenEnv); !strings.HasPrefix(got, "openshell:") {
				t.Errorf("$%s in the sandbox should be OpenShell's placeholder: %q", v1.TokenEnv, got)
			}
			if got := in(s, "/sandbox/hget "+ep+"/v1/secrets/brk/token "+v1.EndpointHeader+"=1 "+tok); !strings.HasPrefix(got, "200 ") || !strings.Contains(got, brk) {
				t.Errorf("broker through the sandbox endpoint: %q", got)
			} else {
				t.Log("broker through the sandbox endpoint: the silo's secret")
			}
			if got := in(s, "/sandbox/hget "+ep+"/v1/secrets/brk/token "+v1.EndpointHeader+"=1"); strings.HasPrefix(got, "200 ") || strings.Contains(got, brk) {
				t.Errorf("the sandbox endpoint without the token answered: %q", got)
			} else {
				t.Logf("the sandbox endpoint without the token: refused (%s)", firstLine(got))
			}
			if got := in(s, "/sandbox/hget "+ep+"/proxy/"+apiHost+"/v1/models "+tok); !strings.Contains(got, `"auth": "`+authHash("Bearer "+prx)+`"`) {
				t.Errorf("proxy through the sandbox endpoint: %q", got)
			} else {
				t.Log("proxy through the sandbox endpoint: the header added, https called by the host")
			}
		})
	}

	// A rotation reaches the file in both running sandboxes.
	shm2 := randomToken(t)
	must(kvo.Run, shm2, "secret", "set", "shm", "-n", "agents", "--from-file", "token=-")
	for _, s := range []string{"vm", "ct"} {
		got := ""
		for i := 0; i < 60 && got != shm2; i++ {
			got = in(s, "cat /dev/shm/secrets/shm/token")
			time.Sleep(2 * time.Second)
		}
		if got != shm2 {
			t.Errorf("%s: the rotated file never arrived: %q", s, got)
		} else {
			t.Logf("%s: the rotated file arrived", s)
		}
	}

	// An EgressPolicy selecting both: one name open. The running sandboxes follow, no restart.
	must(kvo.Run, egressPolicy("agents", "pass", "egress=agents", "{ to: "+passHost+" }"), "apply", "-f", "-")
	for _, s := range []string{"vm", "ct"} {
		t.Run(s+"/policy", func(t *testing.T) {
			var got string
			for i := 0; i < 40; i++ {
				if got = in(s, `/sandbox/hget https://`+passHost+`/`); strings.Contains(got, `"host"`) {
					break
				}
				time.Sleep(3 * time.Second)
			}
			if !strings.Contains(got, `"auth": "none"`) {
				t.Errorf("the name the policy lists should answer: %q", got)
			} else {
				t.Log("the name the policy lists: reached")
			}
			desc := must(kvo.Run, "", "describe", "silo", s, "-n", "agents")
			if !strings.Contains(desc, "PolicyApplied") || strings.Contains(desc, "NotEnforceable") {
				t.Errorf("policy condition:\n%s", desc)
			}
			refused(t, "a name the policy doesn't list", in(s, `/sandbox/hget https://`+otherHost+`/`))
			refused(t, "another name on the same address", in(s, `/sandbox/hget https://`+apiHost+`/`))
		})
	}

	// An env secret rotated: the running sandboxes keep the value they were made with, and say so;
	// kvo reset silo makes them again with the new one. Nothing makes them again by itself.
	env2 := randomToken(t)
	must(kvo.Run, env2, "secret", "set", "envs", "-n", "agents", "--from-file", "token=-")
	for _, s := range []string{"vm", "ct"} {
		desc := ""
		for i := 0; i < 60 && !strings.Contains(desc, v1.ReasonEnvResetPending); i++ {
			desc = must(kvo.Run, "", "describe", "silo", s, "-n", "agents")
			time.Sleep(2 * time.Second)
		}
		if !strings.Contains(desc, v1.ReasonEnvResetPending) || !strings.Contains(desc, "Pending:") || !strings.Contains(desc, "kvo reset silo "+s+" -n agents") {
			t.Errorf("%s: the rotated env secret isn't shown as pending:\n%s", s, desc)
		} else {
			t.Logf("%s: the rotated env secret waits for a reset (describe says so)", s)
		}
		if got := in(s, "echo $SECRET_ENV"); got != envVal {
			t.Errorf("%s: the sandbox's env changed without a reset: %q", s, got)
		}
	}
	for _, s := range []string{"vm", "ct"} {
		must(kvo.Run, "", "reset", "silo", s, "-n", "agents")
	}
	for _, s := range []string{"vm", "ct"} {
		got := ""
		for i := 0; i < 120 && got != env2; i++ {
			got = in(s, "echo $SECRET_ENV")
			time.Sleep(5 * time.Second)
		}
		if got != env2 {
			t.Errorf("%s: after kvo reset silo, the env secret: %q", s, got)
			continue
		}
		t.Logf("%s: after kvo reset silo, the new env value", s)
		desc := ""
		for i := 0; i < 30; i++ {
			if desc = must(kvo.Run, "", "describe", "silo", s, "-n", "agents"); !strings.Contains(desc, v1.ReasonEnvResetPending) {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if strings.Contains(desc, v1.ReasonEnvResetPending) {
			t.Errorf("%s: still pending after the reset:\n%s", s, desc)
		}
	}

	// On the host: each driver's gateway runs as its own user, locked down.
	units, _ := sh("metal", `for u in $(systemctl list-units --plain --no-legend 'kevaso-openshell-*' | awk '{print $1}'); do echo "$u $(systemctl show -p User -p NoNewPrivileges -p ActiveState --value $u | tr '\n' ' ')"; done`)
	t.Logf("gateways:\n%s", units)
	if strings.Count(units, "kevaso-openshell-") != 2 || strings.Contains(units, " root ") || !strings.Contains(units, "yes") {
		t.Errorf("gateways: %q", units)
	}
}
