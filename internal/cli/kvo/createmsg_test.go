package kvo

import (
	"strings"
	"testing"
)

// On the lab, kvo create namespace X answered "create token needs the service account's NAME".
// kvo create says what it makes, and where everything else goes.
func TestCreateSomethingElseSaysWhatCreateMakes(t *testing.T) {
	ctx, _ := netRig(t)
	_, errs, code := kvo(t, ctx, "create", "namespace", "after-backup")
	if code == 0 || strings.Contains(errs, "token needs") || !strings.Contains(errs, "kvo apply -f FILE") {
		t.Fatalf("kvo create namespace: %d %q", code, errs)
	}
	if _, errs, code := kvo(t, ctx, "exec", "web", "--", "true"); code == 0 || !strings.Contains(errs, "kvo exec silo NAME") {
		t.Fatalf("kvo exec NAME: %d %q", code, errs)
	}
}
