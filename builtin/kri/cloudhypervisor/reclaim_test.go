package cloudhypervisor

import (
	"context"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// The local class's reclaimPolicy: Retain keeps a deleted silo's local volume LVs on the host
// (DeleteKeepingVolumes); its root LV, the silo's own disk, goes either way. Delete removes both.
func TestDeleteKeepingVolumesLeavesTheVolumeLVsAndRemovesTheRoot(t *testing.T) {
	for _, keep := range []bool{true, false} {
		ctx := context.Background()
		h := newFakeHost()
		r := newRuntime(t, h)
		sp := spec("db")
		sp.Volumes = []kri.Volume{{Name: "data", MountPath: "/data", SizeBytes: 1 << 30}}
		if err := r.Create(ctx, sp); err != nil {
			t.Fatal(err)
		}
		n := NamesFor(sp.ID)
		lv := LayoutFor(n, sp.Volumes, "").Disks[0].LV
		if !h.lvs[n.LV] || !h.lvs[lv] {
			t.Fatalf("root %v, volume %v: not made", h.lvs[n.LV], h.lvs[lv])
		}
		del := r.Delete
		if keep {
			del = r.DeleteKeepingVolumes
		}
		if err := del(ctx, sp.ID); err != nil {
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
			t.Fatalf("keep=%v: the root LV, the silo's own disk, was left", keep)
		}
		if removed(lv) == keep {
			t.Fatalf("keep=%v: the volume LV removed=%v", keep, removed(lv))
		}
		if st, _ := r.Status(ctx, sp.ID); st.State != kri.Absent {
			t.Fatalf("keep=%v: the silo is still there: %v", keep, st.State)
		}
	}
}
