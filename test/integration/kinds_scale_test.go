package integration

import (
	"context"
	"os"
	"strings"
	"testing"
)

// kvo scale works on a defined kind whose definition declares the scale subresource.
func TestKvoScaleDefinedKind(t *testing.T) {
	h := newHarness(t)
	kinds, err := os.ReadFile("testdata/session-kinds.yaml")
	if err != nil {
		t.Fatal(err)
	}
	h.ok("apiVersion: kevaso/v1\nkind: Namespace\nmetadata: { name: demo }\n---\n"+string(kinds), "apply", "-f", "-")
	h.ok("apiVersion: example.dev/v1\nkind: Session\nmetadata: { name: s1 }\nspec: { template: t }\n", "apply", "-f", "-", "-n", "demo")
	if out := h.ok("", "scale", "session", "s1", "--replicas", "4", "-n", "demo"); !strings.Contains(out, "sessions.example.dev/s1 scaled to 4") {
		t.Errorf("kvo scale:\n%s", out)
	}
	if out := h.ok("", "get", "sessions", "-n", "demo"); !strings.Contains(out, "4") {
		t.Errorf("get after scale:\n%s", out)
	}
	if _, errOut, code := h.kvo(context.Background(), "", "scale", "sessiontemplates", "t", "--replicas", "2", "-n", "demo"); code == 0 || !strings.Contains(errOut, "no scale subresource") {
		t.Errorf("kvo scale on a kind without scale: %d %s", code, errOut)
	}
}
