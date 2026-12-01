//go:build metal

package e2e

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMetalSecretKeys is a Secret with named keys (hack/design/secret-keys.md), in a microVM and
// in a container, each naming its secrets in its own spec: every key (an entry without a key) as
// files in a folder and (envFrom) as PREFIX_KEY variables, one key as a file and (env) as one
// variable, the endpoint answering one key or every key (/v1/secrets/NAME/*) and refusing a bare
// /v1/secrets/NAME; then one key rotated and one removed, reaching each delivery. Admission
// refuses "*" as a key, deliver env in secrets, an env reference without a key, a key the secret
// doesn't have, proxy and intercept without a key or a host, and a mode the secret's
// allowedDelivery doesn't list (proxy and intercept are listed apart). A silo needs no service
// account and no use to name a secret of its namespace.
func TestMetalSecretKeys(t *testing.T) {
	c := metal(t)
	ns := "keys"
	c.namespace(ns, "secret/db", "secret/api", "secret/proxied")
	user, pw, pw2 := randomValue(t, "u-"), randomValue(t, "pw-"), randomValue(t, "pw2-")
	tok, id := randomValue(t, "sk-"), randomValue(t, "id-")
	dir := t.TempDir()
	file := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A value without its key is refused by kvo, showing the form.
	if out, code := c.kvo(pw, "create", "secret", "nokey", "-n", ns, "--from-file", "-"); code == 0 || !strings.Contains(out, "--from-file KEY=") {
		t.Fatalf("--from-file - without a key: exit %d %s", code, out)
	}
	out := c.must("", "create", "secret", "db", "-n", ns, "--from-file", "username="+file("u", user), "--from-file", "password="+file("p", pw))
	c.expect("create names the keys", out, "keys password, username")
	c.must("", "create", "secret", "api", "-n", ns, "--from-file", "token="+file("t", tok), "--from-file", "id="+file("i", id))
	c.expect("describe lists the keys, not the values", c.must("", "describe", "secret", "db", "-n", ns), "password, username")
	if out, code := c.kvo("", "get", "secret", "db", "-n", ns, "--reveal"); code == 0 || !strings.Contains(out, "--key") {
		t.Fatalf("--reveal without --key: exit %d %s", code, out)
	}

	// A secret that allows proxy only, not intercept.
	c.must(tok, "create", "secret", "proxied", "-n", ns, "--from-file", "token=-", "--allow", "proxy")

	// What admission refuses.
	bad := func(spec string) string {
		return `apiVersion: kevaso/v1
kind: Silo
metadata: { name: bad, namespace: ` + ns + ` }
spec:
  runtime: docker
  container: { image: ` + metalShell + ` }
  resources: { requests: { cpu: 1, memory: 256Mi } }
` + spec
	}
	for _, r := range []struct{ what, spec, want string }{
		{`"*" as a key`, "  secrets: [{ name: db, key: \"*\" }]\n", "leave it out for every key"},
		{"deliver env in secrets", "  secrets: [{ name: db, deliver: env }]\n", "deliver env goes in env"},
		{"an env reference without a key", "  env: [{ name: X, valueFrom: { secretKeyRef: { name: db } } }]\n", "secretKeyRef.key"},
		{"an unknown key", "  secrets: [{ name: api, key: nope }]\n", `has no key "nope"`},
		{"proxy without a key", "  secrets: [{ name: proxied, deliver: proxy, to: { host: api.example.com } }]\n", "proxy adds one key"},
		{"intercept without a host", "  secrets: [{ name: api, key: token, deliver: intercept }]\n", "intercept needs to.host"},
		{"intercept, which allowedDelivery doesn't list", "  secrets: [{ name: proxied, key: token, deliver: intercept, to: { host: api.example.com } }]\n", "doesn't allow delivery intercept"},
	} {
		if out, code := c.kvo(bad(r.spec), "apply", "-f", "-"); code == 0 || !strings.Contains(out, r.want) {
			t.Fatalf("%s: exit %d %s", r.what, code, out)
		} else {
			t.Logf("refused, %s: %s", r.what, strings.TrimSpace(out))
		}
	}

	keys := `  envFrom:
    - { secretRef: { name: db }, prefix: DB_ }
  env:
    - { name: PGPASSWORD, valueFrom: { secretKeyRef: { name: db, key: password } } }
    - { name: API_ID, valueFrom: { secretKeyRef: { name: api, key: id } } }
  secrets:
    - { name: db }
    - { name: api, key: id }
    - { name: db, deliver: file }
    - { name: db, key: password, deliver: file, path: /run/pg/password }
    - { name: api, key: id, deliver: file }
`
	c.apply(`apiVersion: kevaso/v1
kind: Silo
metadata: { name: vm, namespace: ` + ns + ` }
spec:
  runtime: cloud-hypervisor
  vm: { image: ubuntu-24.04 }
  resources: { requests: { cpu: 1, memory: 768Mi } }
  disk: { size: 5Gi }
` + keys + `---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: box, namespace: ` + ns + ` }
spec:
  runtime: docker
  container: { image: ` + metalShell + `, command: [sh, -c, "while :; do sleep 3600; done"] }
  resources: { requests: { cpu: 1, memory: 256Mi } }
` + keys)
	c.waitRunning(ns, 20*time.Minute, "vm", "box")

	const local = "-H 'Kevaso-Local: 1'"
	envOf := func(silo, name string) string {
		if silo == "box" { // through Kevaso's OCI runtime: the main process's environment
			o, _ := c.in(ns, silo, `tr '\0' '\n' < /proc/1/environ | sed -n 's/^`+name+`=//p'`)
			return o
		}
		o, _ := c.in(ns, silo, `set -a; . /run/kevaso/secrets.env; printf '%s' "$`+name+`"`)
		return o
	}
	for _, silo := range []string{"vm", "box"} {
		t.Run(silo, func(t *testing.T) {
			c := &mt{metalSuite: c.metalSuite, t: t, ctx: c.ctx}
			in := func(script string) string { o, _ := c.in(ns, silo, script); return o }
			ep := func(path string) string {
				return in("curl -sS --max-time 10 -w ' %{http_code}' " + local + " 'http://169.254.42.1" + path + "' 2>&1")
			}
			c.expect("the endpoint: one key", ep("/v1/secrets/db/password"), pw+" 200")
			all := ep("/v1/secrets/db/*")
			c.expect("the endpoint: every key, as JSON (username)", all, `"username":"`+b64(user)+`"`)
			c.expect("the endpoint: every key, as JSON (password)", all, `"password":"`+b64(pw)+`"`)
			c.expect("the endpoint: no key named is refused, showing both forms", ep("/v1/secrets/db"), "/v1/secrets/db/* for every key")
			c.expect("the endpoint: no key named is a 400", ep("/v1/secrets/db"), " 400")
			c.expect("an entry naming one key: that key", ep("/v1/secrets/api/id"), id+" 200")
			some := ep("/v1/secrets/api/*")
			c.expect(`an entry naming one key: "*" is that key alone`, some, `"id":"`+b64(id)+`"`)
			if strings.Contains(some, b64(tok)) || strings.Contains(some, `"token"`) {
				t.Errorf(`/v1/secrets/api/* gave a key the silo doesn't name: %s`, some)
			}
			c.expect("a key the silo doesn't name: none", ep("/v1/secrets/api/token"), " 404")

			// Files and variables the host wrote.
			c.expect(`every key as a folder: username`, in("cat /run/secrets/db/username"), user)
			c.expect(`every key as a folder: password`, in("cat /run/secrets/db/password; echo; stat -c '%a %U' /run/secrets/db/password"), pw+"\n444 root") // 0444, as Kubernetes does: an image running as another user reads it
			c.expect("one key at its own path", in("cat /run/pg/password"), pw)
			c.expect("one key at its default path, /run/secrets/NAME/KEY", in("cat /run/secrets/api/id"), id)
			c.expect(`envFrom: DB_USERNAME`, envOf(silo, "DB_USERNAME"), user)
			c.expect(`envFrom: DB_PASSWORD`, envOf(silo, "DB_PASSWORD"), pw)
			c.expect("one key, named", envOf(silo, "PGPASSWORD"), pw)
			c.expect("env: another secret's key", envOf(silo, "API_ID"), id)
		})
	}

	// One key rotated: every delivery of it changes in both silos, the other key stays.
	c.must(pw2, "secret", "set", "db", "-n", ns, "--from-file", "password=-")
	c.expect("the other key kept", c.must("", "get", "secret", "db", "-n", ns, "--reveal", "--key", "username"), user)
	c.expect(`--reveal --key "*": every key`, c.must("", "get", "secret", "db", "-n", ns, "--reveal", "--key", "*"), "password: "+pw2+"\nusername: "+user)
	for _, silo := range []string{"vm", "box"} {
		in := func(script string) string { o, _ := c.in(ns, silo, script); return o }
		c.eventually(silo+": the rotated key in the folder and at its own path", 2*time.Minute, func() (bool, string) {
			got := in("cat /run/secrets/db/password; echo; cat /run/pg/password; echo; cat /run/secrets/db/username")
			return got == pw2+"\n"+pw2+"\n"+user, got
		})
		c.expect(silo+": the endpoint after rotation", in("curl -sS "+local+" http://169.254.42.1/v1/secrets/db/password"), pw2)
		if silo == "vm" {
			c.eventually("vm: the rotated key as variables", time.Minute, func() (bool, string) {
				got := envOf("vm", "DB_PASSWORD") + " " + envOf("vm", "PGPASSWORD")
				return got == pw2+" "+pw2, got
			})
		}
	}
	// A key removed goes from the folder, the variables and the endpoint's "*".
	c.must("", "secret", "set", "db", "-n", ns, "--remove-key", "username")
	for _, silo := range []string{"vm", "box"} {
		c.eventually(silo+": a removed key's file is gone", 2*time.Minute, func() (bool, string) {
			o, _ := c.in(ns, silo, "ls /run/secrets/db")
			return strings.TrimSpace(o) == "password", o
		})
		o, _ := c.in(ns, silo, "curl -sS "+local+" 'http://169.254.42.1/v1/secrets/db/*'")
		if strings.Contains(o, "username") || !strings.Contains(o, `"password":"`+b64(pw2)+`"`) {
			t.Errorf("%s: /v1/secrets/db/* after the removal: %s", silo, o)
		}
		if silo == "vm" {
			c.eventually("vm: a removed key's variable is gone", time.Minute, func() (bool, string) {
				got := envOf("vm", "DB_USERNAME")
				return got == "", got
			})
		}
	}

}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
