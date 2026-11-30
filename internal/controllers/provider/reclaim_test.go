package provider_test

import (
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/sdk/drivertest"
)

// A released volume (its silo deleted) on a class whose reclaimPolicy is Retain, the default, is
// detached and kept at its provider, never deleted: Retain keeps a volume's data where it lives.
func TestAReleasedVolumeOnARetainClassIsDetachedNotDeleted(t *testing.T) {
	x := newK037(t)
	x.reg.StorageClasses = func() []*v1.StorageClass { // the fake's block class, with no policy: Retain
		return []*v1.StorageClass{{ObjectMeta: meta.ObjectMeta{Name: drivertest.ClassBlock}, Spec: v1.StorageClassSpec{Driver: drivertest.ClassBlock}}}
	}
	s := x.silo("db", "w1")
	vol := s.Status.Volumes[0]
	if vol.Handle == "" || vol.AttachedTo != "w1" {
		t.Fatalf("not attached: %+v", vol)
	}
	x.must(x.c.Delete(x.ctx, "Silo", "d", "db"))
	mark := len(x.fake.CallLog())
	for range 4 {
		if _, err := x.volumes().Reconcile(x.ctx, engine.Key{Kind: "Silo", Namespace: "d", Name: "db"}); err != nil {
			t.Fatal(err)
		}
	}
	detached := false
	for _, c := range x.callsOn(mark, vol.Handle) {
		if strings.HasPrefix(c, "delete-volume ") {
			t.Fatalf("a Retain volume was deleted: %v", x.callsOn(mark, vol.Handle))
		}
		detached = detached || strings.HasPrefix(c, "detach ")
	}
	if !detached {
		t.Fatalf("not detached: %v", x.callsOn(mark, vol.Handle))
	}
	if _, vols, _ := x.fake.Snapshot(); vols[vol.Handle].Handle == "" {
		t.Fatal("the volume is gone from the provider")
	}
}
