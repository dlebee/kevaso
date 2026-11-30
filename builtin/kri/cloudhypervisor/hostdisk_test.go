package cloudhypervisor

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// A local Volume's LV is named after the Volume (kvl-VOLUME), made on first use, and is not the
// copy's: HasHostStorage leaves it out, Delete never removes it, a volume taken out of the spec
// keeps it, and only DeleteLocalVolume (refused while a silo has it) removes it.
func TestLocalVolumeLVsOutliveTheSilo(t *testing.T) {
	ctx := context.Background()
	dir := "/var/lib/kevaso/volumes/uid-web/disk.root"
	h := newFakeHost()
	if err := h.WriteFile(dir+"/"+RootImage, []byte("disk-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newRuntime(t, h)
	sp := spec("web")
	sp.DiskHostPath = dir
	sp.Volumes = []kri.Volume{{Name: "data", MountPath: "/data", SizeBytes: 1 << 30, ID: "vol-a"}}
	if err := r.Create(ctx, sp); err != nil {
		t.Fatal(err)
	}
	n := NamesFor(sp.ID)
	lv := LocalVolumeLV("vol-a")
	if got := LayoutFor(n, sp.Volumes, sp.DiskHostPath).Disks[0].LV; got != lv {
		t.Fatalf("the volume's LV is %s, want %s", got, lv)
	}
	if h.lvs[n.LV] || !h.lvs[lv] {
		t.Fatalf("LVs %v: want only %s (the root travels)", h.lvs, lv)
	}
	if own, err := r.HasHostStorage(ctx, sp.ID); err != nil || own {
		t.Fatalf("HasHostStorage %v %v: a local Volume's LV is not the copy's", own, err)
	}
	if ids, err := r.ListLocalVolumes(ctx); err != nil || !slices.Equal(ids, []string{"vol-a"}) {
		t.Fatalf("ListLocalVolumes = %v %v", ids, err)
	}
	if err := r.DeleteLocalVolume(ctx, "vol-a"); err == nil {
		t.Fatal("a local Volume a silo still has was deleted")
	}
	if _, err := r.SetVolumes(ctx, sp.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(ctx, sp.ID); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.commands() {
		if strings.Contains(c, "lvremove") && strings.Contains(c, lv) {
			t.Fatal("deleting the silo removed its local Volume's LV")
		}
	}
	if err := r.DeleteLocalVolume(ctx, "vol-a"); err != nil {
		t.Fatal(err)
	}
	removed := false
	for _, c := range h.commands() {
		removed = removed || (strings.Contains(c, "lvremove") && strings.Contains(c, lv))
	}
	if !removed {
		t.Fatal("DeleteLocalVolume didn't lvremove it")
	}
}

// The root LV is this copy's own disk.
func TestHasHostStorageIsTheRootDisk(t *testing.T) {
	ctx := context.Background()
	h := newFakeHost()
	r := newRuntime(t, h)
	sp := spec("web")
	if err := r.Create(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if stored, err := r.HasHostStorage(ctx, sp.ID); err != nil || !stored {
		t.Fatalf("HasHostStorage %v %v, want the root LV", stored, err)
	}
}

func TestHasHostStorageDoesNotTreatAFailedListAsNoDisk(t *testing.T) {
	h := newFakeHost()
	h.answer = func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "lvs ") {
			return "", errors.New("lvs failed")
		}
		return "", nil
	}
	r := newRuntime(t, h)
	own, err := r.HasHostStorage(context.Background(), id("web"))
	if err == nil || own {
		t.Fatalf("a failed lvs was taken as no disk: %v %v", own, err)
	}
}
