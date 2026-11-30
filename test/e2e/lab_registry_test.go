//go:build metal

package e2e

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/testbed/registry"
)

// TestLabRegistryPull is testbed/registry on a worktree lab: an image built in the test is pushed
// to the registry in the test's process, each worker reaches it on its own 127.0.0.1:5000 through
// an SSH reverse tunnel (Docker trusts loopback over HTTP: no host configuration), and a silo
// with the registry's pull secret runs it, while one without the secret is refused. Source
// testbed/lab/.labs/NAME/env.sh.
func TestLabRegistryPull(t *testing.T) {
	admin := labAdmin(t)
	key := os.Getenv("KEVASO_METAL_KEY")
	if key == "" {
		t.Fatal("KEVASO_METAL_KEY comes from the lab env file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	t.Cleanup(cancel)
	reg := registry.Start(t)
	ref := reg.PushGoProgram(t, "kvt/waiter", "../../testbed/registry/testdata/waiter", "amd64")
	for _, w := range []string{"w1", "w2"} {
		reg.Tunnel(t, labDial(t, ctx, labGetHost(t, ctx, admin, w), key).d)
	}
	t.Logf("pushed %s; w1 and w2 reach the registry on %s", ref, registry.Remote)

	const ns = "kvt-reg"
	labNamespace(t, ctx, admin, ns)
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer ccancel()
		labForget(t, cctx, "delete", "--context", admin, "namespace", ns, "--yes")
	})
	sec := reg.Secret(ns, "test-registry")
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, sec.Spec.Data[v1.PasswordKey], 0o600); err != nil {
		t.Fatal(err)
	}
	labKvo(t, ctx, "", "create", "secret", sec.Name, "-n", ns, "--context", admin, "--type", "registry",
		"--server", sec.Spec.Server, "--username", sec.Spec.Username, "--from-file", v1.PasswordKey+"="+pw)
	silo := func(name, pull string) string {
		return `apiVersion: kevaso/v1
kind: Silo
metadata: { name: ` + name + `, namespace: ` + ns + ` }
spec:
  runtime: docker
  container:
    image: ` + ref + pull + `
  resources: { requests: { cpu: 1, memory: 64Mi } }
`
	}
	labKvo(t, ctx, silo("with", "\n    pull: { secrets: [test-registry] }"), "apply", "--context", admin, "-f", "-")
	s := labWaitRunning(t, ctx, admin, ns, "with", 10*time.Minute)
	t.Logf("with the pull secret: Running on %s", s.Status.Host)

	labKvo(t, ctx, silo("without", ""), "apply", "--context", admin, "-f", "-")
	labEventually(t, "the silo without the secret refused", 5*time.Minute, func() (bool, string) {
		x := labGetSilo(t, ctx, admin, ns, "without")
		b, _ := json.Marshal(x.Status)
		st := strings.ToLower(string(b))
		if x.Status.Phase == "Running" {
			t.Fatalf("a silo without the pull secret runs: %s", b)
		}
		return strings.Contains(st, "unauthorized") || strings.Contains(st, "authentication required") || strings.Contains(st, "no basic auth"), string(b)
	})
	t.Log("without it: refused by the registry, and the silo's status says so")
}
