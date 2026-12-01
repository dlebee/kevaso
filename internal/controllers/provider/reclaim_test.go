package provider_test

import (
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/sdk/drivertest"
)

// A claim deleted on a class whose reclaimPolicy is Retain, the default: its Volume is Released,
// its data kept at the provider, never deleted. Another claim takes it only by naming it, the data
// with it. A person deletes it (kvo delete volume NAME) once released: the data goes then.
func TestARetainClaimsVolumeIsReleasedKeptAndTakenOnlyByName(t *testing.T) {
	x := newK037(t)
	x.reg.StorageClasses = func() []*v1.StorageClass { // the fake's block class, with no policy: Retain
		return []*v1.StorageClass{{ObjectMeta: meta.ObjectMeta{Name: drivertest.ClassBlock}, Spec: v1.StorageClassSpec{Driver: drivertest.ClassBlock}}}
	}
	s := x.silo("db", "w1")
	vol := s.Status.Volumes[0]
	cl := x.claimNamed("db-data")
	volName := cl.Status.Volume
	x.must(x.c.Delete(x.ctx, "Silo", "d", "db"))
	for range 4 {
		if _, err := x.volumes().Reconcile(x.ctx, engine.Key{Kind: "Silo", Namespace: "d", Name: "db"}); err != nil {
			t.Fatal(err)
		}
	}
	mark := len(x.fake.CallLog())
	x.must(x.c.Delete(x.ctx, "VolumeClaim", "d", "db-data"))
	for range 3 {
		x.reconcileClaim("db-data")
	}
	for range 2 {
		x.reconcileVolumes()
	}
	for _, c := range x.callsOn(mark, vol.Handle) {
		if strings.HasPrefix(c, "delete-volume ") {
			t.Fatalf("a Retain volume's data was deleted: %v", x.callsOn(mark, vol.Handle))
		}
	}
	var v v1.StorageVolume
	x.must(x.c.Get(x.ctx, "Volume", "", volName, &v))
	if v.Status.Phase != v1.VolumeReleased || v.Spec.ClaimRef != nil || v.Status.Handle != vol.Handle {
		t.Fatalf("not Released with its data: %+v %+v", v.Spec, v.Status)
	}

	// A new claim that doesn't name it gets a new Volume; one that names it takes it.
	other := x.claim("fresh", drivertest.ClassBlock)
	if other.Status.Volume == volName {
		t.Fatal("a Released Volume was taken by a claim that didn't name it")
	}
	x.must(x.c.Create(x.ctx, &v1.VolumeClaim{TypeMeta: tm037("VolumeClaim"), ObjectMeta: meta.ObjectMeta{Name: "again", Namespace: "d"},
		Spec: v1.VolumeClaimSpec{Class: drivertest.ClassBlock, Size: "1Gi", Volume: volName}}))
	for range 2 {
		x.reconcileClaim("again")
	}
	if again := x.claimNamed("again"); again.Status.Phase != v1.ClaimBound || again.Status.Volume != volName {
		t.Fatalf("the claim naming %s: %+v", volName, again.Status)
	}

	// Released again, then deleted by a person: the data goes.
	x.must(x.c.Delete(x.ctx, "VolumeClaim", "d", "again"))
	for range 3 {
		x.reconcileClaim("again")
	}
	if err := x.c.Delete(x.ctx, "Volume", "", volName); err != nil {
		t.Fatal(err)
	}
	mark = len(x.fake.CallLog())
	for range 3 {
		x.reconcileVolumes()
	}
	deleted := false
	for _, c := range x.callsOn(mark, vol.Handle) {
		deleted = deleted || strings.HasPrefix(c, "delete-volume ")
	}
	if !deleted {
		t.Fatalf("deleting the Released Volume did not delete its data: %v", x.callsOn(mark, vol.Handle))
	}
}

// A Volume a claim holds can't be deleted: its claim's deletion releases it first.
func TestABoundVolumeCantBeDeleted(t *testing.T) {
	x := newK037(t)
	cl := x.claim("data", drivertest.ClassBlock)
	if err := x.c.Delete(x.ctx, "Volume", "", cl.Status.Volume); err == nil || !strings.Contains(err.Error(), "bound to claim d/data") {
		t.Fatalf("deleting a bound Volume: %v", err)
	}
}
