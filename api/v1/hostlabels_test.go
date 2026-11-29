package v1

import (
	"strings"
	"testing"
)

func TestHostLabelProblems(t *testing.T) {
	if errs := HostLabelProblems("f", map[string]string{"gpu": "true", "kevaso.com/site": "lan-1", "a": "1", "disk_kind": "nvme.v2"}); len(errs) != 0 {
		t.Fatalf("good labels refused: %v", errs)
	}
	if errs := HostLabelProblems("f", nil); len(errs) != 0 {
		t.Fatalf("no labels refused: %v", errs)
	}
	for _, tc := range []struct{ k, v, want string }{
		{"", "x", `f: key ""`},
		{"gpu", "", `f: gpu has the value ""`},
		{"a b", "x", `f: key "a b"`},
		{"gpu-", "x", `f: key "gpu-"`},
		{"gpu", "a,b", `f: gpu has the value "a,b"`},
		{"gpu", "a=b", `f: gpu has the value "a=b"`},
		{strings.Repeat("k", 64), "x", "f: key"},
		{"gpu", strings.Repeat("v", 64), "f: gpu has the value"},
	} {
		errs := HostLabelProblems("f", map[string]string{tc.k: tc.v})
		if len(errs) != 1 || !strings.HasPrefix(errs[0], tc.want) || !strings.Contains(errs[0], "1 to 63 letters and digits") {
			t.Errorf("%q=%q: %v, want %q…", tc.k, tc.v, errs, tc.want)
		}
	}
}
