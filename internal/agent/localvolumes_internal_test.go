package agent

import (
	"slices"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

func localVol(name, ns, claim, host string, mutate func(*v1.StorageVolume)) *v1.StorageVolume {
	v := &v1.StorageVolume{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Volume"}, ObjectMeta: meta.ObjectMeta{Name: name},
		Spec:   v1.StorageVolumeSpec{Class: v1.VolumeLocal, Size: "1Gi", ClaimRef: &v1.ClaimRef{Namespace: ns, Name: claim, UID: "c-" + claim}},
		Status: v1.StorageVolumeStatus{Phase: v1.VolumeBound, Host: host}}
	if mutate != nil {
		mutate(v)
	}
	return v
}

func seedVolumes(g *guardRig, vols ...*v1.StorageVolume) {
	g.a.volumes = informer.New(g.c, "Volume") // what it holds now, nothing else
	objs := make([]meta.Object, len(vols))
	for i, v := range vols {
		objs[i] = v
	}
	g.a.volumes.Seed(objs)
}

// A silo's local claim volume is its Volume's data on this host: the runtime gets the Volume's
// name (it keeps the storage under it), and only once the control plane placed that Volume here.
func TestALocalClaimVolumeIsItsVolumesDataHere(t *testing.T) {
	g := newGuardRig(t, nil, nil)
	s := guardSilo("db", func(s *v1.Silo) {
		s.Spec.Volumes = []v1.Volume{{Name: "data", Claim: "data", Class: v1.VolumeLocal, Size: "1Gi", MountPath: "/data"}}
	})
	for _, c := range []struct {
		name string
		vols []*v1.StorageVolume
		why  string
	}{
		{"no Volume yet", nil, "to be bound"},
		{"not placed yet", []*v1.StorageVolume{localVol("vol-1", "dev", "data", "", nil)}, "to be placed on hv1"},
		{"placed elsewhere", []*v1.StorageVolume{localVol("vol-1", "dev", "data", "hv2", nil)}, "is on hv2"},
		{"another namespace's claim", []*v1.StorageVolume{localVol("vol-1", "prod", "data", "hv1", nil)}, "to be bound"},
		{"restored, not confirmed", []*v1.StorageVolume{localVol("vol-1", "dev", "data", "hv1", func(v *v1.StorageVolume) { v.Status.Phase = v1.VolumeUnverified })}, "Unverified"},
		{"two bound", []*v1.StorageVolume{localVol("vol-1", "dev", "data", "hv1", nil), localVol("vol-2", "dev", "data", "hv1", nil)}, "more than one"},
	} {
		seedVolumes(g, c.vols...)
		vols, ready, msg, err := g.a.mountVolumes(g.ctx, s)
		if err != nil || ready || len(vols) != 0 || !strings.Contains(msg, c.why) {
			t.Fatalf("%s: %v %v %q %v, want a wait saying %q", c.name, vols, ready, msg, err, c.why)
		}
	}
	seedVolumes(g, localVol("vol-1", "dev", "data", "hv1", nil))
	vols, ready, msg, err := g.a.mountVolumes(g.ctx, s)
	if err != nil || !ready || len(vols) != 1 || vols[0].ID != "vol-1" || vols[0].HostPath != "" || vols[0].MountPath != "/data" {
		t.Fatalf("placed here: %+v %v %q %v", vols, ready, msg, err)
	}
}

// The host lists the local Volumes its runtimes hold, and deletes the data of the ones being
// deleted whose data is here: never another host's, never one not being deleted, and never while a
// silo here still has it.
func TestLocalVolumesAreListedAndDeletedWithTheirVolume(t *testing.T) {
	rt := fake.New()
	g := newGuardRig(t, rt, nil)
	if err := g.c.Create(g.ctx, &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: "hv1"},
		Spec: v1.HostSpec{InternalIP: "10.0.0.1", Components: v1.HostComponents{Worker: &v1.WorkerSpec{}}}}); err != nil {
		t.Fatal(err)
	}
	rt.HoldLocal("vol-gone", "vol-kept", "vol-used", "vol-other")
	user := kri.ID{Namespace: "dev", Name: "db", UID: "u1"}
	if err := rt.Create(g.ctx, kri.Spec{ID: user, Image: "ubuntu-24.04", Volumes: []kri.Volume{{Name: "data", ID: "vol-used"}}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	deleting := func(v *v1.StorageVolume) { v.DeletionTimestamp = &now; v.Spec.ClaimRef = nil }
	seedVolumes(g,
		localVol("vol-gone", "dev", "a", "hv1", deleting),
		localVol("vol-kept", "dev", "b", "hv1", nil),
		localVol("vol-used", "dev", "c", "hv1", deleting),
		localVol("vol-other", "dev", "d", "hv2", deleting), // another host's Volume of that name: not this host's to delete
	)
	g.a.deleteVolumes(g.ctx)
	held, _ := rt.ListLocalVolumes(g.ctx)
	if want := []string{"vol-kept", "vol-other", "vol-used"}; !slices.Equal(held, want) {
		t.Fatalf("held %v after the deletes, want %v", held, want)
	}
	if said := g.a.reportLocalVolumes(g.ctx, "\x00"); !strings.HasSuffix(said, "\nvol-kept,vol-other,vol-used") {
		t.Fatalf("reported %q", said)
	}
	var h v1.Host
	if err := g.c.Get(g.ctx, "Host", "", "hv1", &h); err != nil {
		t.Fatal(err)
	}
	if r := h.Status.LocalVolumes; r == nil || !slices.Equal(r.Held, []string{"vol-kept", "vol-other", "vol-used"}) {
		t.Fatalf("Host status: %+v", r)
	}
	if err := rt.Delete(g.ctx, user); err != nil { // the silo that had it is gone: now it goes
		t.Fatal(err)
	}
	g.a.deleteVolumes(g.ctx)
	if held, _ := rt.ListLocalVolumes(g.ctx); slices.Contains(held, "vol-used") {
		t.Fatalf("held %v: the Volume no silo has any more stayed", held)
	}
}
