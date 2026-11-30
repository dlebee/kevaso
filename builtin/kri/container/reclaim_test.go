package container

import (
	"context"
	"slices"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// A local Volume's engine volume is named after the Volume (kvl-VOLUME), made on first use, and
// outlives the silo: Delete removes the containers (the silo's own files) and never the volume.
// DeleteLocalVolume removes it, refused while a silo still has it.
func TestLocalVolumesOutliveTheSilo(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := runtime(t, f)
	spec := kri.Spec{ID: silo, Image: "ubuntu-24.04", CPUMilli: 1000, Memory: 256 << 20, Volumes: []kri.Volume{{Name: "data", MountPath: "/data", ID: "vol-a"}}}
	if err := r.Create(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if !f.volumes["kvl-vol-a"] {
		t.Fatalf("no engine volume kvl-vol-a: %v", f.volumes)
	}
	if ids, err := r.ListLocalVolumes(ctx); err != nil || !slices.Equal(ids, []string{"vol-a"}) {
		t.Fatalf("ListLocalVolumes = %v %v", ids, err)
	}
	if err := r.DeleteLocalVolume(ctx, "vol-a"); err == nil {
		t.Fatal("a local Volume a silo still has was deleted")
	}
	if err := r.Delete(ctx, silo); err != nil {
		t.Fatal(err)
	}
	if len(f.containers) != 0 {
		t.Fatalf("containers left: %v", f.containers)
	}
	if !f.volumes["kvl-vol-a"] || f.last("docker volume rm") != "" {
		t.Fatal("deleting the silo removed its local Volume's data")
	}
	if err := r.DeleteLocalVolume(ctx, "vol-a"); err != nil {
		t.Fatal(err)
	}
	if f.volumes["kvl-vol-a"] {
		t.Fatal("DeleteLocalVolume left the engine volume")
	}
	if err := r.DeleteLocalVolume(ctx, "vol-a"); err != nil {
		t.Fatalf("deleting it again: %v", err)
	}
}

// A volume with no local Volume named for it is refused, never made under the silo's name.
func TestALocalVolumeNeedsItsVolume(t *testing.T) {
	f := newFake()
	r := runtime(t, f)
	spec := kri.Spec{ID: silo, Image: "ubuntu-24.04", CPUMilli: 1000, Memory: 256 << 20, Volumes: []kri.Volume{{Name: "data", MountPath: "/data"}}}
	if err := r.Create(context.Background(), spec); err == nil {
		t.Fatal("a local volume with no Volume was made")
	}
	if err := r.DeleteLocalVolume(context.Background(), "../x"); err == nil {
		t.Fatal("a bad Volume name was taken")
	}
}
