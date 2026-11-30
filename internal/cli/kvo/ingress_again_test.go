package kvo

import (
	"bytes"
	"strings"
	"testing"
)

// kvo ingress install again with other flags leaves the silo that is there as it is, so its summary
// says what that silo does, and that it isn't what this run asked, not what the flags asked.
func TestIngressInstallAgainSaysWhatIsThere(t *testing.T) {
	r := newRoleRig(t)
	var out bytes.Buffer
	if err := ingressInstall(r.ctx, r.admin, []string{"install", "--class", "web"}, &out); err != nil {
		t.Fatalf("first install: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "on its host's external IP") {
		t.Fatalf("first install:\n%s", out.String())
	}
	out.Reset()
	if err := ingressInstall(r.ctx, r.admin, []string{"install", "--class", "web", "--host-port", "internal"}, &out); err != nil {
		t.Fatalf("second install: %v\n%s", err, out.String())
	}
	got := out.String()
	for _, want := range []string{
		"is on its host's external IP, not on its host's internal IP as asked",
		"kvo edit silo ingress-web -n kevaso-system",
		"in silo kevaso-system/ingress-web, on its host's external IP.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("second install says no %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "in silo kevaso-system/ingress-web, on its host's internal IP") || strings.Contains(got, "Namespace kevaso-system") {
		t.Errorf("second install:\n%s", got)
	}
}
