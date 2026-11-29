package kvo

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// The renew hint is a command kvo takes: --from-file needs KEY=- (it said --from-file -, which kvo
// refuses). One key: that key; more: KEY, since stdin gives one.
func TestDescribeSecretRenewHint(t *testing.T) {
	for _, c := range []struct {
		keys []string
		want string
	}{
		{[]string{"token"}, "renew it soon (kvo secret set api --from-file token=-)"},
		{[]string{"cert", "key"}, "renew it soon (kvo secret set api --from-file KEY=-)"},
	} {
		exp, set := time.Now().Add(48*time.Hour), time.Now()
		s := &v1.Secret{ObjectMeta: meta.ObjectMeta{Name: "api", Namespace: "ai"}}
		s.Spec.ExpiresAt = &exp
		s.Status.Version, s.Status.UpdatedAt, s.Status.Keys = 1, &set, c.keys
		var b bytes.Buffer
		if err := describeObject(&b, s); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), c.want) {
			t.Errorf("keys %v: want %q in:\n%s", c.keys, c.want, b.String())
		}
	}
}
