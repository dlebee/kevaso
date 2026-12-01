package integration

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/examples/operator-session/session"
	"kevaso.com/core/internal/kvoconfig"
)

// The example operator (examples/operator-session) is what an operator is (brainstorm §6, rule
// 2): a cluster admin applies its kinds, its controller's service account, roles and SiloSet with
// kvo; its controller, acting as that service account with what operator.yaml grants and nothing
// more, makes a session's silos and reports them, scales them, and lets them go.
func TestTheExampleOperatorRunsAsItsServiceAccount(t *testing.T) {
	c := newCluster(t)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("KVO_CONFIG", cfgPath)
	t.Setenv("KVO_SERVER", "")
	t.Setenv("KVO_TOKEN", "")
	_ = c.admin.Create(c.ctx, ns("dev"))
	key, csr, _ := clientKeyCSR(t)
	cert, ca, _ := c.admin.SignUserCSR(c.ctx, "david", csr)
	_ = kvoconfig.AddContext(cfgPath, "admin", c.url, ca, cert, key)
	ok := func(stdin string, args ...string) string {
		t.Helper()
		out, errs, code := run(c.ctx, kvoCmd, stdin, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d\n%s%s", args, code, out, errs)
		}
		return out
	}
	dir := filepath.Join("..", "..", "examples", "operator-session")
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	ok(read("kinds.yaml")+"\n---\n"+read("policies.yaml"), "apply", "-f", "-")
	ok(strings.ReplaceAll(read("operator.yaml"), "image: IMAGE", "image: example.test/kevaso-operator-session:dev"), "apply", "-f", "-")
	tok := strings.TrimSpace(ok("", "create", "token", "sessions-controller", "-n", "sessions-system", "--duration", "10m"))

	// The controller, as its silo would run it: the service account's token, its LeaderLease.
	sa, err := client.NewTLS(c.url, c.ca, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sa.Token = func(context.Context) (string, error) { return tok, nil }
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	go func() { _ = session.Lead(ctx, sa, "sessions-system", "sessions-controller-0", t.Logf) }()

	ok(read("sample.yaml"), "apply", "-n", "dev", "-f", "-")
	waitFor := func(what string, cond func(string) bool, args ...string) {
		t.Helper()
		last := ""
		for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			out, _, _ := run(c.ctx, kvoCmd, "", args...)
			if last = out; cond(out) {
				return
			}
		}
		t.Fatalf("%s: never; last:\n%s", what, last)
	}
	waitFor("the session's silo", func(o string) bool { return strings.Contains(o, "fix-login-bug-0") }, "get", "silos", "-n", "dev")
	ok("", "scale", "session", "fix-login-bug", "--replicas", "2", "-n", "dev")
	waitFor("its second silo", func(o string) bool { return strings.Contains(o, "fix-login-bug-1") }, "get", "silos", "-n", "dev")
	waitFor("the session's status", func(o string) bool { return strings.Contains(o, "fix-login-bug-1") }, "get", "session", "fix-login-bug", "-n", "dev", "-o", "json")
	if out := ok("", "get", "leaderleases", "-n", "sessions-system"); !strings.Contains(out, "sessions-controller") {
		t.Fatalf("its LeaderLease:\n%s", out)
	}
	ok("", "delete", "session", "fix-login-bug", "-n", "dev")
	waitFor("its silos gone", func(o string) bool { return !strings.Contains(o, "fix-login-bug") }, "get", "silos", "-n", "dev")

	// The README's removal, command by command as written after the session's delete: each one
	// works in that order, and nothing of the operator is left.
	cmds := readmeKvoCommands(t, read("README.md"))
	at := slices.Index(cmds, "kvo delete session fix-login-bug -n dev")
	if at < 0 {
		t.Fatalf("README: no `kvo delete session fix-login-bug -n dev` in %q", cmds)
	}
	for _, line := range cmds[at+1:] {
		if args := strings.Fields(line); args[2] == "namespace" {
			// This cluster has no control plane to empty a namespace (the cascade): the API's
			// delete is what refuses a namespace still named from outside, so it stands for the
			// step, and the namespace is left Terminating.
			if err := c.admin.DeleteNamespace(c.ctx, args[3], client.DeleteOptions{Cascade: true}); err != nil {
				t.Fatalf("README's %q: %v", line, err)
			}
			continue
		}
		ok("", strings.Fields(line)[1:]...)
	}
	for _, args := range [][]string{{"get", "clusterrole", "sessions-controller"}, {"get", "clusterrolebinding", "sessions-controller"},
		{"get", "kinddefinition", "sessions.example.dev"}, {"get", "kinddefinition", "sessiontemplates.example.dev"},
		{"get", "validationpolicy", "sessions-not-in-system"}} {
		if _, _, code := run(c.ctx, kvoCmd, "", args...); code == 0 {
			t.Errorf("the README's removal leaves %s", strings.Join(args[1:], " "))
		}
	}
}

// readmeKvoCommands are the kvo commands of a README's bash blocks, in order.
func readmeKvoCommands(t *testing.T, md string) []string {
	t.Helper()
	var out []string
	in := false
	for _, line := range strings.Split(md, "\n") {
		switch {
		case strings.HasPrefix(line, "```bash"):
			in = true
		case strings.HasPrefix(line, "```"):
			in = false
		case in && strings.HasPrefix(line, "kvo "):
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}
