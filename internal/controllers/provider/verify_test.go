package provider_test

import (
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
)

// The owner: check restored volumes before binding them. After a restore (its gate), a Volume
// made before the restore began is Unverified until its provider confirms the data (KSI
// GetVolume): there, it is what it was (Bound); gone, it is Lost, and so is its claim. Nothing
// attaches it meanwhile.
func TestARestoredVolumeIsCheckedBeforeItIsUsed(t *testing.T) {
	x := newK037(t)
	s := x.silo("db", "w1")
	kept := s.Status.Volumes[0]
	other := x.silo("gone", "w1")
	lost := other.Status.Volumes[0]
	keptVol, lostVol := x.claimNamed("db-data").Status.Volume, x.claimNamed("gone-data").Status.Volume
	// The data of gone-data is gone at the provider (deleted after the backup was taken).
	delete(x.fake.Volumes, lost.Handle)
	x.must(x.c.Create(x.ctx, &v1.RestoreGate{TypeMeta: tm037("RestoreGate"), ObjectMeta: meta.ObjectMeta{Name: v1.RestoreGateName},
		Spec: v1.RestoreGateSpec{History: "h2", Started: time.Now().Add(time.Hour).UTC(), NoHostsAdded: true}}))
	for range 2 {
		for _, n := range []string{keptVol, lostVol} {
			if _, err := x.volumeData().Reconcile(x.ctx, engine.Key{Kind: "Volume", Name: n}); err != nil {
				t.Fatal(err)
			}
		}
	}
	var v v1.StorageVolume
	x.must(x.c.Get(x.ctx, "Volume", "", keptVol, &v))
	if v.Status.Phase != v1.VolumeBound || v.Status.Verified != "h2" || v.Status.Handle != kept.Handle {
		t.Fatalf("a restored Volume whose data is there: %+v", v.Status)
	}
	x.must(x.c.Get(x.ctx, "Volume", "", lostVol, &v))
	if v.Status.Phase != v1.VolumeLost {
		t.Fatalf("a restored Volume whose data is gone: %+v", v.Status)
	}
	x.reconcileClaim("gone-data")
	if cl := x.claimNamed("gone-data"); cl.Status.Phase != v1.ClaimLost {
		t.Fatalf("the claim of a Lost Volume: %+v", cl.Status)
	}
}
