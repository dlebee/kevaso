package cloudhypervisor

import (
	"context"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// A local Volume's LV grows to the size asked (rounded up to MiB), never shrinks; with no VM running
// on it, all of it is usable (the next guest to mount it grows its filesystem first: the mount
// script runs resize2fs on every local disk).
func TestALocalVolumesLVGrows(t *testing.T) {
	ctx := context.Background()
	h := newFakeHost()
	r := newRuntime(t, h)
	sp := spec("db")
	sp.Volumes = []kri.Volume{{Name: "data", MountPath: "/data", SizeBytes: 1 << 30, ID: "vol-db"}}
	if err := r.Create(ctx, sp); err != nil {
		t.Fatal(err)
	}
	lv := LocalVolumeLV("vol-db")
	if h.lvSizes[lv] != 1<<30 {
		t.Fatalf("made at %d", h.lvSizes[lv])
	}
	usable, err := r.GrowLocalVolume(ctx, "vol-db", 3<<30)
	if err != nil || usable != 3<<30 || h.lvSizes[lv] != 3<<30 {
		t.Fatalf("grown: usable %d %v, LV %d", usable, err, h.lvSizes[lv])
	}
	if usable, err := r.GrowLocalVolume(ctx, "vol-db", 2<<30); err != nil || usable != 3<<30 || h.lvSizes[lv] != 3<<30 {
		t.Fatalf("asked for less: usable %d %v, LV %d (never shrunk)", usable, err, h.lvSizes[lv])
	}
	if _, err := r.GrowLocalVolume(ctx, "vol-nope", 3<<30); err == nil {
		t.Fatal("a Volume this host doesn't hold was grown")
	}
	if script := GuestMountScript(LayoutFor(NamesFor(sp.ID), sp.Volumes, "")); !strings.Contains(script, "resize2fs '/dev/disk/by-id/virtio-kv") {
		t.Fatalf("the guest doesn't grow its local volumes' filesystems:\n%s", script)
	}
}
