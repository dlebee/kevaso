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
	"kevaso.com/core/builtin/kri/container"
	"kevaso.com/core/internal/cli/kvo"
	"kevaso.com/core/internal/cli/kvoadm"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/testbed"
)

// TestContainerSilos is M9 on real machines: docker and podman silos on the host's silo bridge, so
// everything the VMs have applies to them: init containers before the main one, a volume that
// outlives a restart, exposure on the host's address with the client's IP kept, egress allowed by
// default and limited to one name by an EgressPolicy (the egress gate on SNI), the broker over
// the local endpoint, and a key added on the way out: intercepted HTTPS (the container trusts its
// silo's own CA through the mounted bundle; another host passes through unchanged) and plain HTTP
// through the egress proxy. The key is never in the container.
//
//	metal-1  control plane + worker with docker and podman (no KVM needed)
//	client   "the internet": HTTPS for api.*, pass.*, other.* (names from sslip.io)
func TestContainerSilos(t *testing.T) {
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
		"metal":  {Role: "metal", CPUs: 4, Memory: "4GiB", Disk: "30GiB", Shared: true},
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
	zone := strings.ReplaceAll(clientIP, ".", "-") + ".sslip.io"
	apiHost, passHost, otherHost := "api."+zone, "pass."+zone, "other."+zone
	t.Logf("metal-1 %s, client %s (%s)", metalIP, clientIP, zone)
	setup := strings.ReplaceAll(inetSetup, "DNS:api.allowed.test,DNS:pass.test,DNS:other.blocked.test", "DNS:"+apiHost+",DNS:"+passHost+",DNS:"+otherHost)
	caOut, err := sh("client", setup)
	if err != nil {
		t.Fatalf("internet: %v\n%s", err, caOut)
	}
	inetCA := caOut[strings.Index(caOut, "-----BEGIN CERTIFICATE-----"):]
	if _, err := sh("metal", fmt.Sprintf("mkdir -p /etc/kevaso && printf '%%s' '%s' > /etc/kevaso/test-internet-ca.pem", strings.TrimSpace(inetCA))); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	bin, hget := filepath.Join(tmp, "kevasod"), filepath.Join(tmp, "hget")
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
		"--runtime", "docker", "--runtime", "podman", "--egress-extra-ca", "/etc/kevaso/test-internet-ca.pem")...)
	useAdminKvo(t, "e2e") // kvo's own context is a plain user; these steps are an admin's

	dbPassword, apiKey := randomToken(t), randomToken(t)
	must(kvo.Run, "apiVersion: kevaso/v1\nkind: Namespace\nmetadata: { name: shop }\n", "apply", "-f", "-")
	must(kvo.Run, dbPassword, "create", "secret", "db-password", "-n", "shop", "--from-file", "password=-")
	must(kvo.Run, apiKey, "create", "secret", "api-key", "-n", "shop", "--from-file", "token=-", "--allow", "intercept,proxy", "--write-only")
	box := func(name, runtime string) string {
		return "---\n" + localClaim("shop", name+"-data", "1Gi") + fmt.Sprintf(`apiVersion: kevaso/v1
kind: Silo
metadata: { name: %[1]s, namespace: shop, labels: { egress: app } }
spec:
  runtime: %[2]s
  container: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 512Mi } }
  volumes: [{ name: data, claim: %[1]s-data, mountPath: /data }]
  secrets:
    - { name: db-password, key: password }
    - { name: api-key, key: token, deliver: intercept, to: { host: %[3]s } }
    - { name: api-key, key: token, deliver: proxy, to: { host: %[3]s } }
  init:
    steps:
      - name: first
        run: echo "made by an init container of %[1]s" > /data/marker
      - name: second
        run: test -s /data/marker && hostname > /data/host
`, name, runtime, apiHost)
	}
	manifest := strings.TrimPrefix(box("dk", "docker"), "---\n") + box("pm", "podman") + `---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: web, namespace: shop }
spec:
  runtime: docker
  container: { image: docker.io/library/python:3.12-slim, command: [python3, -m, http.server, "8080"] }
  ports: [{ name: http, port: 8080 }]
  services:
    - type: HostPort
      hostPort: { worker: internal }
      ports: [{ port: http }]
`
	must(kvo.Run, manifest, "apply", "-f", "-")
	deadline := time.Now().Add(25 * time.Minute)
	waited := 0
	for {
		out, code := kvoRun(ctx, "", "get", "silos", "-n", "shop")
		if code == 0 && strings.Count(out, "Running") == 3 {
			t.Logf("silos:\n%s", out)
			break
		}
		if waited++; waited%12 == 0 {
			t.Logf("still waiting:\n%s", out)
		}
		if time.Now().After(deadline) || strings.Contains(out, "Failed") {
			j, _ := sh("metal", "journalctl -u kevasod -n 80 --no-pager | grep -v 'retry in' | tail -40")
			for _, s := range []string{"dk", "pm", "web"} {
				desc, _ := kvoRun(ctx, "", "describe", "silo", s, "-n", "shop")
				t.Log(desc)
			}
			t.Fatalf("silos:\n%s\nkevasod:\n%s", out, j)
		}
		time.Sleep(10 * time.Second)
	}

	hgetBin, _ := os.ReadFile(hget)
	in := func(silo, script string) string {
		var o bytes.Buffer
		kvo.Run(ctx, []string{"exec", "silo", silo, "-n", "shop", "--", "sh", "-c", script}, nil, &o, &o)
		return strings.TrimSpace(o.String())
	}
	expect := func(what, got, want string) {
		t.Helper()
		if !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want %q", what, got, want)
		} else {
			t.Logf("%s: ok", what)
		}
	}
	// hget in each box, with the stand-in internet's CA (the egress gate passes TLS through on
	// SNI: the silo talks to the server itself).
	upload := func(s, path string, data []byte) {
		t.Helper()
		var o, e bytes.Buffer
		if code := kvo.Run(ctx, []string{"exec", "silo", s, "-n", "shop", "--", "sh", "-c", "cat > " + path + " && chmod +x " + path}, bytes.NewReader(data), &o, &e); code != 0 {
			t.Fatalf("upload %s to %s: %d %s", path, s, code, e.String())
		}
	}
	hgetTLS := "SSL_CERT_FILE=/data/inet-ca.pem /data/hget"
	key := `"auth": "` + authHash("Bearer "+apiKey) + `"`
	intercepted := "/data/hget https://" + apiHost + "/v1 'Authorization=Bearer fake'"
	proxied := "HTTP_PROXY=" + proxyURL + " /data/hget http://" + apiHost + "/v1 'Authorization=Bearer fake'"
	// ssh is the client's sshd banner over raw TCP: an address and a port no name rule opens.
	ssh := "timeout 5 bash -c 'exec 3<>/dev/tcp/" + clientIP + "/22; head -c 7 <&3' 2>&1 || echo closed"
	for _, s := range []string{"dk", "pm"} {
		t.Run(s, func(t *testing.T) {
			expect("init containers ran first, in order, on the volume", in(s, "cat /data/marker /data/host"), "made by an init container of "+s+"\n"+s)
			upload(s, "/data/hget", hgetBin)
			upload(s, "/data/inet-ca.pem", []byte(inetCA))
			// Nothing of Kevaso's is in a user's container: no socket, no program; /run is a tmpfs
			// (where the host writes file secrets), and the local endpoint is plain HTTP (ADR 0009).
			if got := in(s, "ls /run/kevaso/broker.sock 2>/dev/null || echo none"); got != "none" {
				t.Errorf("a broker socket in a user's container: %q", got)
			}
			expect("/run is a tmpfs", in(s, "grep ' /run ' /proc/mounts"), "tmpfs")
			expect("default allow: a name no policy limits", in(s, hgetTLS+" https://"+otherHost+"/"), `"host": "`+otherHost+`"`)
			// intercept: the container's own HTTPS, trusting its silo's CA (SSL_CERT_FILE is the mounted
			// bundle); its own Authorization is replaced.
			expect("intercept: the gate adds the key", in(s, intercepted), key)
			expect("intercept: another host passes through unchanged", in(s, hgetTLS+" https://"+otherHost+"/ 'Authorization=Bearer mine'"), `"auth": "`+authHash("Bearer mine")+`"`)
			expect("proxy: plain HTTP through the egress proxy (HTTP_PROXY)", in(s, proxied), key)
			if got := in(s, "HTTP_PROXY="+proxyURL+" /data/hget http://"+otherHost+"/"); !strings.HasPrefix(got, "403") {
				t.Errorf("proxy: a host with no proxy entry: %q", got)
			}
			half := len(apiKey) / 2
			scan := fmt.Sprintf(`k='%s''%s'; grep -rl -F -e "$k" / --exclude-dir=proc --exclude-dir=sys 2>/dev/null | head -5; `+
				`for e in /proc/[0-9]*/environ; do grep -q -a -F -e "$k" "$e" 2>/dev/null && echo "$e"; done; echo end`, apiKey[:half], apiKey[half:])
			if got := in(s, scan); got != "end" {
				t.Errorf("the key inside the container:\n%s", got)
			} else {
				t.Log("the key inside the container (files, environments): none")
			}
			expect("default allow: an address and port outside", in(s, ssh), "SSH-2.0")
			expect("broker over the local endpoint", in(s, "/data/hget http://169.254.42.1/v1/secrets/db-password/password Kevaso-Local=1"), "200 "+dbPassword)
			if got := in(s, "/data/hget http://169.254.42.1/v1/secrets/other/token Kevaso-Local=1"); !strings.Contains(got, "404") {
				t.Errorf("a secret the silo doesn't name: %q", got)
			}
			if got := in(s, "/data/hget http://169.254.42.1/v1/secrets/db-password/password"); !strings.HasPrefix(got, "403") {
				t.Errorf("the endpoint answered without its header: %q", got)
			}
		})
	}

	// An EgressPolicy selecting the boxes: one name on 443, nothing else outside but their own
	// intercept and proxy host.
	must(kvo.Run, egressPolicy("shop", "pass-only", "egress=app", "{ to: "+passHost+" }"), "apply", "-f", "-")
	for _, s := range []string{"dk", "pm"} {
		t.Run(s+"/policy", func(t *testing.T) {
			var got string
			for i := 0; i < 30; i++ {
				if got = in(s, hgetTLS+" https://"+otherHost+"/"); !strings.Contains(got, `"host"`) {
					break
				}
				time.Sleep(2 * time.Second)
			}
			if strings.Contains(got, `"host"`) {
				t.Errorf("a name the policy doesn't list still answers: %q", got)
			} else {
				t.Logf("a name the policy doesn't list: refused (%s)", got)
			}
			expect("the name the policy lists", in(s, hgetTLS+" https://"+passHost+"/v1"), `"host": "`+passHost+`"`)
			expect("its own intercept host, which the policy doesn't list", in(s, intercepted), key)
			expect("its own proxy host, which the policy doesn't list", in(s, proxied), key)
			if got := in(s, ssh); strings.Contains(got, "SSH-") {
				t.Errorf("an address and port the policy doesn't list answered: %q", got)
			} else {
				t.Logf("an address and port the policy doesn't list: %s", got)
			}
			expect("the local endpoint is not outside", in(s, "/data/hget http://169.254.42.1/v1/secrets/db-password/password Kevaso-Local=1"), "200 "+dbPassword)
		})
	}

	// A restart keeps the volume: stop the main container behind Kevaso's back; the agent starts it again.
	var dk v1.Silo
	if err := json.Unmarshal([]byte(must(kvo.Run, "", "get", "silo", "dk", "-n", "shop", "-o", "json")), &dk); err != nil {
		t.Fatal(err)
	}
	main := container.NamesFor(kri.ID{Namespace: dk.Namespace, Name: dk.Name, UID: dk.UID}).Main
	if _, err := sh("metal", "docker stop -t 2 "+main); err != nil {
		t.Fatal(err)
	}
	restarted := false
	for i := 0; i < 30 && !restarted; i++ {
		time.Sleep(3 * time.Second)
		st, _ := sh("metal", "docker inspect --format '{{.State.Status}} {{.State.StartedAt}}' "+main)
		restarted = strings.HasPrefix(st, "running")
	}
	if !restarted {
		t.Fatal("the agent didn't start the stopped container again")
	}
	expect("after a restart the volume is still there", in("dk", "cat /data/marker"), "made by an init container of dk")

	// Exposure on the host's address: the client reaches the web silo, which sees the client's IP.
	got, _ := sh("client", "curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://"+metalIP+":8080/")
	expect("hostPort from the internet", got, "200")
	logs, _ := sh("metal", "docker logs "+container.NamesFor(kri.ID{Namespace: "shop", Name: "web", UID: uid(t, "web")}).Main+" 2>&1 | tail -3")
	expect("the silo sees the client's own address", logs, clientIP)
}

func uid(t *testing.T, silo string) string {
	var o bytes.Buffer
	kvo.Run(context.Background(), []string{"get", "silo", silo, "-n", "shop", "-o", "json"}, nil, &o, io.Discard)
	var s v1.Silo
	if err := json.Unmarshal(o.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	return s.UID
}
