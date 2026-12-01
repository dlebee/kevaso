package kvo

import (
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// A delete the API accepted but a finalizer holds (a claim a silo still uses) is not "deleted":
// kvo says it is being deleted and what it waits on (seen on bare metal: kvo said "deleted" while
// the claim stayed, held by kevaso.com/claim-in-use).
func TestDeleteSaysWhenAnObjectIsHeld(t *testing.T) {
	r := newRoleRig(t)
	ns := &v1.Namespace{TypeMeta: tmOf("Namespace"), ObjectMeta: meta.ObjectMeta{Name: "lv"}}
	held := &v1.ServiceAccount{TypeMeta: tmOf("ServiceAccount"), ObjectMeta: meta.ObjectMeta{Name: "held", Namespace: "lv", Finalizers: []string{"example.com/hold"}}}
	gone := &v1.ServiceAccount{TypeMeta: tmOf("ServiceAccount"), ObjectMeta: meta.ObjectMeta{Name: "gone", Namespace: "lv"}}
	for _, o := range []meta.Object{ns, held, gone} {
		if err := r.admin.Create(r.ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{
		"held": "serviceaccount/held is being deleted, waiting on example.com/hold",
		"gone": "serviceaccount/gone deleted",
	} {
		if err := r.admin.Delete(r.ctx, "ServiceAccount", "lv", name); err != nil {
			t.Fatal(err)
		}
		if got := deletedLine(r.ctx, r.admin, "ServiceAccount", "lv", name); !strings.HasPrefix(got, want) {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
