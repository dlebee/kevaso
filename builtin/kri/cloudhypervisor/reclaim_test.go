package cloudhypervisor

import (
	"context"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// Delete removes the root LV, the silo's own disk (ephemeral), and leaves its local Volumes' LVs:
// they are the Volumes', deleted only with them (DeleteLocalVolume).
func TestDeleteRemovesTheRootAndLeavesTheLocalVolumes(t *testing.T) {
	ctx := context.Background()
	h := newFakeHost()
	r := newRuntime(t, h)
	sp := spec("db")
	sp.Volumes = []kri.Volume{{Name: "data", MountPath: "/data", SizeBytes: 1 << 30, ID: "vol-db"}}
	if err := r.Create(ctx, sp); err != nil {
		t.Fatal(err)
	}
	n := NamesFor(sp.ID)
	lv := LocalVolumeLV("vol-db")
	if !h.lvs[n.LV] || !h.lvs[lv] {
		t.Fatalf("root %v, volume %v: not made", h.lvs[n.LV], h.lvs[lv])
	}
	if err := r.Delete(ctx, sp.ID); err != nil {
		t.Fatal(err)
	}
	removed := func(name string) bool {
		for _, c := range h.commands() {
			if strings.Contains(c, "lvremove") && strings.HasSuffix(strings.TrimSpace(c), VG+"/"+name) {
				return true
			}
		}
		return false
	}
	if !removed(n.LV) {
		t.Fatal("the root LV, the silo's own disk, was left")
	}
	if removed(lv) {
		t.Fatal("the local Volume's LV was removed with the silo")
	}
	if st, _ := r.Status(ctx, sp.ID); st.State != kri.Absent {
		t.Fatalf("the silo is still there: %v", st.State)
	}
}

// A volume with no local Volume named for it is refused, never made under the silo's name.
func TestALocalVolumeNeedsItsVolume(t *testing.T) {
	h := newFakeHost()
	r := newRuntime(t, h)
	sp := spec("db")
	sp.Volumes = []kri.Volume{{Name: "data", MountPath: "/data", SizeBytes: 1 << 30}}
	if err := r.Create(context.Background(), sp); err == nil {
		t.Fatal("a local volume with no Volume was made")
	}
	if err := r.DeleteLocalVolume(context.Background(), "x/../y"); err == nil {
		t.Fatal("a bad Volume name was taken")
	}
}
