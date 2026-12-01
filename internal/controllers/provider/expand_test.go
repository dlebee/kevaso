package provider_test

import (
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/provider"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/sdk/drivertest"
)

// A claim grown on a class that allows it: its Volume's spec.size follows, the claim says it is
// resizing, its provider grows the data (KSI ExpandVolume). On the block class the filesystem is
// Kevaso's: the Volume waits for the host that has it mounted to say it grew it, then has its new
// capacity, and so does the claim. On the share class the provider's grow is all.
func TestAGrownClaimsVolumeIsGrownAtItsProvider(t *testing.T) {
	x := newK037(t)
	for _, n := range []string{drivertest.ClassBlock, drivertest.ClassShare} {
		x.must(x.c.Create(x.ctx, &v1.StorageClass{TypeMeta: tm037("StorageClass"), ObjectMeta: meta.ObjectMeta{Name: n},
			Spec: v1.StorageClassSpec{Provider: "fake", Driver: n, ReclaimPolicy: v1.ReclaimDelete, AllowVolumeExpansion: true}}))
	}
	s := x.silo("db", "w1") // its claim db-data on the block class, attached
	handle := s.Status.Volumes[0].Handle
	share := x.claim("shared", drivertest.ClassShare)
	grow := func(name string) {
		t.Helper()
		cl := x.claimNamed(name)
		cl.Spec.Size = "3Gi"
		x.must(x.c.Update(x.ctx, cl))
		x.reconcileClaim(name)
	}
	vd := func() *provider.VolumeData {
		return &provider.VolumeData{Client: x.c, Plugins: x.reg, Silos: x.frozen("Silo"), Volumes: x.frozen("Volume")}
	}
	volume := func(name string) v1.StorageVolume {
		t.Helper()
		var v v1.StorageVolume
		x.must(x.c.Get(x.ctx, "Volume", "", name, &v))
		return v
	}
	reconcile := func(name string) {
		t.Helper()
		if _, err := vd().Reconcile(x.ctx, engine.Key{Kind: "Volume", Name: name}); err != nil {
			t.Fatal(err)
		}
	}

	grow("db-data")
	blockVol := x.claimNamed("db-data").Status.Volume
	if v := volume(blockVol); v.Spec.Size != "3Gi" || v.Status.Capacity != "1Gi" {
		t.Fatalf("the Volume after its claim grew: %+v %+v", v.Spec, v.Status)
	}
	if cl := x.claimNamed("db-data"); cl.Status.Phase != v1.ClaimBound || cl.Status.Capacity != "1Gi" || cl.Status.Resizing != "3Gi" {
		t.Fatalf("the claim while it grows: %+v", cl.Status)
	}
	mark := len(x.fake.CallLog())
	reconcile(blockVol)
	if calls := x.callsOn(mark, handle); len(calls) == 0 || !strings.HasPrefix(calls[0], "expand-volume ") {
		t.Fatalf("calls %v, want expand-volume", calls)
	}
	if v := volume(blockVol); v.Status.NodeExpansion != "3Gi" || v.Status.Capacity != "1Gi" {
		t.Fatalf("grown at the provider, its filesystem not yet: %+v", v.Status)
	}
	reconcile(blockVol) // nothing said yet where it is mounted: still growing
	if v := volume(blockVol); v.Status.NodeExpansion != "3Gi" || v1.VolumeCapacity(&v) != "1Gi" {
		t.Fatalf("before the host where it is mounted grew its filesystem: %+v", v.Status)
	}
	// The agent where it is mounted grew the filesystem, and says so on the silo.
	cur := x.get("db")
	cur.Status.Volumes[0].FilesystemSize = "3Gi"
	x.must(x.c.UpdateStatus(x.ctx, cur))
	reconcile(blockVol)
	if v := volume(blockVol); v.Status.NodeExpansion != "" || v1.VolumeCapacity(&v) != "3Gi" {
		t.Fatalf("its filesystem grown: %+v", v.Status)
	}
	x.reconcileClaim("db-data")
	if cl := x.claimNamed("db-data"); cl.Status.Capacity != "3Gi" || cl.Status.Resizing != "" {
		t.Fatalf("the claim once grown: %+v", cl.Status)
	}

	// The share class: no data made yet is made at the new size; made, the provider's grow is all.
	grow("shared")
	reconcile(share.Status.Volume)
	if v := volume(share.Status.Volume); v1.VolumeCapacity(&v) != "3Gi" || v.Status.NodeExpansion != "" {
		t.Fatalf("the share class's Volume: %+v", v.Status)
	}
}

// A grown local claim: its Volume (data placed on w1) is grown once w1 lists it at the new size;
// one with no data placed yet is made at the new size.
func TestAGrownLocalClaimsVolumeIsGrownByItsHost(t *testing.T) {
	x := newK037(t)
	x.must(x.c.Create(x.ctx, &v1.StorageClass{TypeMeta: tm037("StorageClass"), ObjectMeta: meta.ObjectMeta{Name: v1.VolumeLocal},
		Spec: v1.StorageClassSpec{AllowVolumeExpansion: true}}))
	placed, fresh := x.claim("placed", v1.VolumeLocal), x.claim("fresh", v1.VolumeLocal)
	x.must(provider.SetVolumeStatus(x.ctx, x.c, placed.Status.Volume, func(st *v1.StorageVolumeStatus) { st.Host = "w1" }))
	for _, n := range []string{"placed", "fresh"} {
		cl := x.claimNamed(n)
		cl.Spec.Size = "3Gi"
		x.must(x.c.Update(x.ctx, cl))
		x.reconcileClaim(n)
	}
	vd := &provider.VolumeData{Client: x.c, Plugins: x.reg, Silos: x.frozen("Silo"), Volumes: x.frozen("Volume")}
	reconcile := func(name string) v1.StorageVolume {
		t.Helper()
		if _, err := vd.Reconcile(x.ctx, engine.Key{Kind: "Volume", Name: name}); err != nil {
			t.Fatal(err)
		}
		var v v1.StorageVolume
		x.must(x.c.Get(x.ctx, "Volume", "", name, &v))
		return v
	}
	if v := reconcile(fresh.Status.Volume); v1.VolumeCapacity(&v) != "3Gi" {
		t.Fatalf("no data placed yet: %+v", v.Status)
	}
	if v := reconcile(placed.Status.Volume); v1.VolumeCapacity(&v) != "1Gi" || !strings.Contains(v.Status.Message, "w1") {
		t.Fatalf("before w1 grew it: %+v", v.Status)
	}
	list := func(size string, onRestart ...string) {
		t.Helper()
		var h v1.Host
		x.must(x.c.Get(x.ctx, "Host", "", "w1", &h))
		h.Status.LocalVolumes = &v1.HostLocalVolumes{Held: []string{placed.Status.Volume}, Sizes: map[string]string{placed.Status.Volume: size}, OnRestart: onRestart}
		x.must(x.c.UpdateStatus(x.ctx, &h))
	}
	list("1073741824", placed.Status.Volume) // grown, but usable only from its silo's next boot (a microVM)
	if v := reconcile(placed.Status.Volume); v1.VolumeCapacity(&v) != "1Gi" || v.Status.ResizeNote != provider.ApplyOnRestart {
		t.Fatalf("while w1 lists it at its old size, on restart: %+v", v.Status)
	}
	x.reconcileClaim("placed")
	if cl := x.claimNamed("placed"); cl.Status.Resizing != "3Gi" || cl.Status.ResizeNote != provider.ApplyOnRestart {
		t.Fatalf("the claim while its grow applies on restart: %+v", cl.Status)
	}
	list("3221225472")
	if v := reconcile(placed.Status.Volume); v1.VolumeCapacity(&v) != "3Gi" {
		t.Fatalf("once w1 lists it at 3Gi: %+v", v.Status)
	}
	x.reconcileClaim("placed")
	if cl := x.claimNamed("placed"); cl.Status.Capacity != "3Gi" || cl.Status.Resizing != "" || cl.Status.ResizeNote != "" {
		t.Fatalf("the claim once grown: %+v", cl.Status)
	}
}
