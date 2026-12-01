package agent

import (
	"os"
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
	if said := g.a.reportLocalVolumes(g.ctx, "\x00"); !strings.Contains(said, "\nvol-kept,vol-other,vol-used\n") {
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

// A host that comes back (removed, or away while its Volume was deleted) wipes the data of a local
// Volume that is gone: one it held for this host under the history it trusts now, which the store
// no longer has. The data of a Volume still there, one never seen here, or one seen under another
// history (a restore older than it) is kept. What it held is remembered beside its watermark, so a
// restart in between doesn't forget it.
func TestAReturningHostWipesTheDataOfAGoneVolumeOnly(t *testing.T) {
	dir := t.TempDir()
	rt := fake.New()
	g := newGuardRig(t, rt, func(a *Agent) { a.WatermarkFile = dir + "/watermark.json" })
	rt.HoldLocal("vol-gone", "vol-there", "vol-never", "vol-older", "vol-uncached")
	// In the store at the first look (a host records only what the store has placed on it);
	// vol-uncached is also missing from a cache behind.
	for _, v := range []*v1.StorageVolume{
		localVol("vol-gone", "dev", "a", "hv1", nil),
		localVol("vol-there", "dev", "b", "hv1", nil),
		localVol("vol-older", "dev", "d", "hv1", nil),
		localVol("vol-uncached", "dev", "e", "hv1", nil),
	} {
		v.Spec.ClaimRef = nil
		st := v.Status
		if err := g.c.Create(g.ctx, v); err != nil {
			t.Fatal(err)
		}
		v.Status = st // placed on hv1
		if err := g.c.UpdateStatus(g.ctx, v); err != nil {
			t.Fatal(err)
		}
	}
	seedVolumes(g,
		localVol("vol-gone", "dev", "a", "hv1", nil),
		localVol("vol-there", "dev", "b", "hv1", nil),
		localVol("vol-older", "dev", "d", "hv1", nil),
		localVol("vol-uncached", "dev", "e", "hv1", nil),
	)
	g.a.wipeGoneVolumes(g.ctx) // learns what it holds for this host: nothing is gone yet
	if held, _ := rt.ListLocalVolumes(g.ctx); len(held) != 5 {
		t.Fatalf("held %v after a first look", held)
	}
	b, err := os.ReadFile(dir + "/" + KnownLocalVolumesFile)
	if err != nil || !strings.Contains(string(b), "vol-gone") || strings.Contains(string(b), "vol-never") {
		t.Fatalf("%s: %s %v", KnownLocalVolumesFile, b, err)
	}
	// Later: a restart (the file is read again), vol-older was seen under another history, and the
	// store no longer has vol-gone, vol-never or vol-older (never made in the API here).
	g.a.knownLocal = knownLocal{}
	g.a.knownLocal.mu.Lock()
	g.a.knownLocal.loadLocked(g.a)
	g.a.knownLocal.entries["vol-older"] = "cluster/an-older-history"
	g.a.knownLocal.mu.Unlock()
	for _, name := range []string{"vol-gone", "vol-older"} {
		if err := g.c.Delete(g.ctx, "Volume", "", name); err != nil {
			t.Fatal(err)
		}
	}
	seedVolumes(g, localVol("vol-there", "dev", "b", "hv1", nil))
	g.a.wipeGoneVolumes(g.ctx)
	held, _ := rt.ListLocalVolumes(g.ctx)
	if want := []string{"vol-never", "vol-older", "vol-there", "vol-uncached"}; !slices.Equal(held, want) {
		t.Fatalf("held %v, want %v (only the gone Volume's data wiped)", held, want)
	}
}

// Right after a deliberate restore, the cache can still list a Volume made after the backup (it
// is relisted after the switch): the host doesn't take that for the store having it under the
// restored history, so once the cache drops it its data is kept, as the restore says, not wiped as
// a Volume deleted under that history.
func TestARestoreKeepsTheDataOfAVolumeOnlyAStaleCacheListed(t *testing.T) {
	dir := t.TempDir()
	rt := fake.New()
	g := newGuardRig(t, rt, func(a *Agent) { a.WatermarkFile = dir + "/watermark.json" })
	rt.HoldLocal("vol-late")
	g.a.knownLocal.mu.Lock()
	g.a.knownLocal.loadLocked(g.a)
	g.a.knownLocal.entries["vol-late"] = "cluster/before-the-restore"
	g.a.knownLocal.mu.Unlock()
	seedVolumes(g, localVol("vol-late", "ha-f", "late-data", "hv1", nil)) // the cache, not yet relisted
	g.a.wipeGoneVolumes(g.ctx)
	seedVolumes(g) // relisted: the restored store never had it
	g.a.wipeGoneVolumes(g.ctx)
	g.a.wipeGoneVolumes(g.ctx)
	if held, _ := rt.ListLocalVolumes(g.ctx); !slices.Equal(held, []string{"vol-late"}) {
		t.Fatalf("held %v: the data of a Volume the restored store never had was wiped", held)
	}
}

// A local Volume on this host whose spec.size went past its capacity (its claim grew) is grown by
// the runtime holding it, and the size its silo can use is listed on the Host; another host's, or
// one not asked to grow, is left alone.
func TestALocalVolumeIsGrownByItsHost(t *testing.T) {
	rt := fake.New()
	g := newGuardRig(t, rt, nil)
	if err := g.c.Create(g.ctx, &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: "hv1"},
		Spec: v1.HostSpec{InternalIP: "10.0.0.1", Components: v1.HostComponents{Worker: &v1.WorkerSpec{}}}}); err != nil {
		t.Fatal(err)
	}
	rt.HoldLocal("vol-grow", "vol-same", "vol-there")
	grown := func(v *v1.StorageVolume) { v.Spec.Size, v.Status.Capacity = "3Gi", "1Gi" }
	seedVolumes(g,
		localVol("vol-grow", "dev", "a", "hv1", grown),
		localVol("vol-same", "dev", "b", "hv1", nil),
		localVol("vol-there", "dev", "c", "hv2", grown),
	)
	rt.Calls = nil
	g.a.growLocalVolumes(g.ctx)
	if want := []string{"grow-volume vol-grow 3221225472"}; !slices.Equal(rt.Calls, want) {
		t.Fatalf("calls %v, want %v", rt.Calls, want)
	}
	g.a.reportLocalVolumes(g.ctx, "\x00")
	var h v1.Host
	if err := g.c.Get(g.ctx, "Host", "", "hv1", &h); err != nil {
		t.Fatal(err)
	}
	if r := h.Status.LocalVolumes; r == nil || len(r.Sizes) != 1 || r.Sizes["vol-grow"] != "3221225472" {
		t.Fatalf("Host status: %+v", r)
	}
}
