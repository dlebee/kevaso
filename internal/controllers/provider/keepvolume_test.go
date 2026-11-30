package provider_test

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
)

// A claim's volume taken out of a silo's spec is detached and dropped from the silo; its data
// stays with its claim's Volume. Named again, the same handle attaches again. Deleting the silo
// deletes no data: the claim outlives it. Deleting the claim releases its Volume, which, on a
// Delete class, deletes the data (the owner's P2).
func TestAClaimsVolumeOutlivesItsSiloAndGoesWithItsClaim(t *testing.T) {
	x := newK037(t)
	s := x.silo("db", "w1")
	vol := s.Status.Volumes[0]
	if vol.Handle == "" || vol.AttachedTo != "w1" || vol.Claim != "db-data" {
		t.Fatalf("not attached: %+v", vol)
	}
	noDelete := func(what string, mark int) {
		t.Helper()
		for _, c := range x.callsOn(mark, vol.Handle) {
			if strings.HasPrefix(c, "delete-volume ") {
				t.Fatalf("%s: the data was deleted: %v", what, x.callsOn(mark, vol.Handle))
			}
		}
	}
	mark := len(x.fake.CallLog())
	s.Spec.Volumes = nil
	x.must(x.c.Update(x.ctx, s))
	for range 4 {
		x.reconcile("db")
	}
	noDelete("taken out of the spec", mark)
	if got := x.get("db").Status.Volumes; len(got) != 0 {
		t.Fatalf("still on the silo: %+v", got)
	}
	if len(x.callsOn(mark, vol.Handle)) == 0 || !strings.HasPrefix(x.callsOn(mark, vol.Handle)[0], "detach ") {
		t.Fatalf("not detached: %v", x.callsOn(mark, vol.Handle))
	}

	back := x.get("db")
	back.Spec.Volumes = []v1.Volume{x.dataVolume("db", "")}
	x.must(x.c.Update(x.ctx, back))
	mark = len(x.fake.CallLog())
	for range 3 {
		x.reconcile("db")
	}
	again := x.get("db").Status.Volumes
	if len(again) != 1 || again[0].Handle != vol.Handle || again[0].AttachedTo != "w1" {
		t.Fatalf("attached again: %+v", again)
	}
	for _, c := range x.fake.CallLog()[mark:] {
		if strings.HasPrefix(c, "ensure-volume ") || strings.HasPrefix(c, "delete-volume ") {
			t.Fatalf("a new volume was made: %v", x.fake.CallLog()[mark:])
		}
	}

	x.must(x.c.Delete(x.ctx, "Silo", "d", "db"))
	mark = len(x.fake.CallLog())
	for range 4 {
		if _, err := x.volumes().Reconcile(x.ctx, engine.Key{Kind: "Silo", Namespace: "d", Name: "db"}); err != nil {
			t.Fatal(err)
		}
	}
	noDelete("the silo deleted", mark)

	x.must(x.c.Delete(x.ctx, "VolumeClaim", "d", "db-data"))
	for range 3 {
		x.reconcileClaim("db-data")
	}
	var cl v1.VolumeClaim
	if err := x.c.Get(x.ctx, "VolumeClaim", "d", "db-data", &cl); err == nil {
		t.Fatalf("the claim is still there: %+v", cl)
	}
	for range 3 {
		x.reconcileVolumes()
	}
	deleted := false
	for _, c := range x.callsOn(mark, vol.Handle) {
		deleted = deleted || strings.HasPrefix(c, "delete-volume ")
	}
	if !deleted {
		t.Fatalf("deleting the claim (class Delete) did not delete the data: %v", x.callsOn(mark, vol.Handle))
	}
}
