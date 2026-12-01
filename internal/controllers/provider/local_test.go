package provider_test

import (
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/provider"
	"kevaso.com/core/internal/engine"
)

// A local claim's Volume (the owner's P2b): bound with no data made; its data placed on the host
// the first silo using it is placed on, once (a later silo elsewhere never moves it); deleted, it
// goes once its host no longer lists it (the agent deletes the data), and waits for a host that is
// gone. A local class whose object says Delete deletes it at release.
func TestALocalClaimsVolumeIsPlacedOnceAndGoesWithItsHostsList(t *testing.T) {
	x := newK037(t)
	x.reg.LocalClass = func() *v1.StorageClass {
		return &v1.StorageClass{ObjectMeta: meta.ObjectMeta{Name: v1.VolumeLocal}, Spec: v1.StorageClassSpec{ReclaimPolicy: v1.ReclaimDelete}}
	}
	cl := x.claim("db", v1.VolumeLocal)
	var vol v1.StorageVolume
	x.must(x.c.Get(x.ctx, "Volume", "", cl.Status.Volume, &vol))
	if vol.Spec.Class != v1.VolumeLocal || vol.Spec.ReclaimPolicy != v1.ReclaimDelete || vol.Status.Host != "" || vol.Status.Phase != v1.VolumeBound {
		t.Fatalf("the local claim's Volume: %+v %+v", vol.Spec, vol.Status)
	}
	place := func(silo, host string) {
		t.Helper()
		s := &v1.Silo{TypeMeta: tm037("Silo"), ObjectMeta: meta.ObjectMeta{Name: silo, Namespace: "d"},
			Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "app"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}},
				Volumes: []v1.Volume{{Name: "data", Claim: "db", MountPath: "/data"}}}}
		x.must(x.c.Create(x.ctx, s))
		lp := &provider.LocalPlacement{Client: x.c, Silos: x.frozen("Silo"), Claims: x.frozen("VolumeClaim"), Volumes: x.frozen("Volume")}
		if _, err := lp.Reconcile(x.ctx, engine.Key{Kind: "Silo", Namespace: "d", Name: silo}); err != nil { // not placed yet: nothing
			t.Fatal(err)
		}
		s.Status.Host, s.Status.Phase = host, "Scheduled"
		x.must(x.c.UpdateStatus(x.ctx, s))
		lp = &provider.LocalPlacement{Client: x.c, Silos: x.frozen("Silo"), Claims: x.frozen("VolumeClaim"), Volumes: x.frozen("Volume")}
		if _, err := lp.Reconcile(x.ctx, engine.Key{Kind: "Silo", Namespace: "d", Name: silo}); err != nil {
			t.Fatal(err)
		}
	}
	place("db", "w1")
	x.must(x.c.Get(x.ctx, "Volume", "", cl.Status.Volume, &vol))
	if vol.Status.Host != "w1" {
		t.Fatalf("the Volume's data isn't placed on the silo's host: %+v", vol.Status)
	}
	x.must(x.c.Delete(x.ctx, "Silo", "d", "db"))
	place("db2", "w2") // a later silo placed elsewhere (the scheduler wouldn't): the data doesn't move
	x.must(x.c.Get(x.ctx, "Volume", "", cl.Status.Volume, &vol))
	if vol.Status.Host != "w1" {
		t.Fatalf("the Volume's data moved: %+v", vol.Status)
	}
	x.must(x.c.Delete(x.ctx, "Silo", "d", "db2"))

	// Its claim deleted (Delete policy): the Volume is deleted, and waits for w1's list.
	x.must(x.c.Delete(x.ctx, "VolumeClaim", "d", "db"))
	for range 3 {
		x.reconcileClaim("db")
	}
	report := func(list ...string) {
		t.Helper()
		var h v1.Host
		x.must(x.c.Get(x.ctx, "Host", "", "w1", &h))
		h.Status.LocalVolumes = &v1.HostLocalVolumes{Held: list}
		x.must(x.c.UpdateStatus(x.ctx, &h))
	}
	report(cl.Status.Volume)
	x.reconcileVolumes()
	x.must(x.c.Get(x.ctx, "Volume", "", cl.Status.Volume, &vol))
	if vol.DeletionTimestamp == nil || vol.Status.Phase != v1.VolumeDeleting || !strings.Contains(vol.Status.Message, "w1") {
		t.Fatalf("while w1 still holds it: %+v %+v", vol.ObjectMeta, vol.Status)
	}
	report()
	x.reconcileVolumes()
	if err := x.c.Get(x.ctx, "Volume", "", cl.Status.Volume, &vol); err == nil {
		t.Fatalf("w1 no longer holds it, and the Volume stays: %+v", vol.Status)
	}
}

// A local Volume being deleted whose host was removed (no Host object: kvoadm host remove, kvo
// delete host --confirm-off) goes at once, its data assumed gone with the host; one whose host is
// only unreachable (its Host still there, its list not saying) waits; one whose data was never
// made goes at once.
func TestALocalVolumesDeleteOnARemovedOrUnreachableHost(t *testing.T) {
	x := newK037(t)
	var w1 v1.Host
	x.must(x.c.Get(x.ctx, "Host", "", "w1", &w1))
	w1.Status.Conditions = []meta.Condition{{Type: "Ready", Status: meta.ConditionFalse, Reason: "Unreachable", LastTransitionTime: time.Now().UTC().Truncate(time.Second)}}
	x.must(x.c.UpdateStatus(x.ctx, &w1))
	for _, c := range []struct{ name, host string }{{"vol-never", ""}, {"vol-removed", "w9"}, {"vol-unreachable", "w1"}} {
		v := &v1.StorageVolume{TypeMeta: tm037("Volume"), ObjectMeta: meta.ObjectMeta{Name: c.name, Finalizers: []string{provider.FinalizerVolumeData}},
			Spec: v1.StorageVolumeSpec{Class: v1.VolumeLocal, Size: "1Gi"}}
		x.must(x.c.Create(x.ctx, v))
		v.Status = v1.StorageVolumeStatus{Phase: v1.VolumeReleased, Host: c.host}
		x.must(x.c.UpdateStatus(x.ctx, v))
		x.must(x.c.Delete(x.ctx, "Volume", "", c.name))
	}
	x.reconcileVolumes()
	var v v1.StorageVolume
	for _, n := range []string{"vol-never", "vol-removed"} {
		if err := x.c.Get(x.ctx, "Volume", "", n, &v); err == nil {
			t.Fatalf("%s stayed: %+v", n, v.Status)
		}
	}
	x.must(x.c.Get(x.ctx, "Volume", "", "vol-unreachable", &v))
	if v.Status.Phase != v1.VolumeDeleting || !strings.Contains(v.Status.Message, "w1") {
		t.Fatalf("on an unreachable host: %+v", v.Status)
	}
}

// After a restore (its gate), a local Volume whose data was placed is checked by its host's list
// in the restored history, never the backup's: Unverified until its host lists its local Volumes
// in that history; listed, it is what it was; not listed, Lost (its claim too); its host gone,
// Unverified. One with no data placed has nothing to check.
func TestARestoredLocalVolumeIsCheckedByItsHostsList(t *testing.T) {
	x := newK037(t)
	vols := map[string]string{}
	for _, n := range []string{"kept", "lost", "away", "fresh"} {
		vols[n] = x.claim(n, v1.VolumeLocal).Status.Volume
	}
	for n, host := range map[string]string{"kept": "w1", "lost": "w1", "away": "w9"} {
		x.must(provider.SetVolumeStatus(x.ctx, x.c, vols[n], func(st *v1.StorageVolumeStatus) { st.Host = host }))
	}
	listed := func(history string, held ...string) {
		t.Helper()
		var h v1.Host
		x.must(x.c.Get(x.ctx, "Host", "", "w1", &h))
		h.Status.LocalVolumes = &v1.HostLocalVolumes{History: history, Held: held}
		x.must(x.c.UpdateStatus(x.ctx, &h))
	}
	listed("h1", vols["kept"], vols["lost"]) // the backup's list
	x.must(x.c.Create(x.ctx, &v1.RestoreGate{TypeMeta: tm037("RestoreGate"), ObjectMeta: meta.ObjectMeta{Name: v1.RestoreGateName},
		Spec: v1.RestoreGateSpec{History: "h2", Started: time.Now().Add(time.Hour).UTC(), NoHostsAdded: true}}))
	phases := func() map[string]string {
		x.reconcileVolumes()
		out := map[string]string{}
		for n, name := range vols {
			var v v1.StorageVolume
			x.must(x.c.Get(x.ctx, "Volume", "", name, &v))
			out[n] = v.Status.Phase
		}
		return out
	}
	if p := phases(); p["kept"] != v1.VolumeUnverified || p["lost"] != v1.VolumeUnverified || p["away"] != v1.VolumeUnverified || p["fresh"] != v1.VolumeBound {
		t.Fatalf("with only the backup's list: %v", p)
	}
	x.reconcileClaim("kept")
	if cl := x.claimNamed("kept"); cl.Status.Phase != v1.ClaimBound {
		t.Fatalf("the claim of an Unverified Volume: %+v", cl.Status)
	}
	listed("h2", vols["kept"])
	if p := phases(); p["kept"] != v1.VolumeBound || p["lost"] != v1.VolumeLost || p["away"] != v1.VolumeUnverified {
		t.Fatalf("with w1's list in h2: %v", p)
	}
	x.reconcileClaim("lost")
	if cl := x.claimNamed("lost"); cl.Status.Phase != v1.ClaimLost {
		t.Fatalf("the claim of a Lost local Volume: %+v", cl.Status)
	}
}
