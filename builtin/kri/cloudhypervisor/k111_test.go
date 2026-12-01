package cloudhypervisor

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// K-111, with local Volumes: a local Volume's LV already there is its data (an earlier silo's): a
// Create uses it as it is, and the clean-up of one that fails never removes it. The root on a
// mount class's folder or on an LV alike.
func TestACreateNeverRemovesALocalVolumeItDidNotMake(t *testing.T) {
	for _, rootOnMount := range []bool{false, true} {
		h := newFakeHost()
		r := newRuntime(t, h)
		sp := spec("db")
		sp.Volumes = []kri.Volume{{Name: "data", MountPath: "/data", SizeBytes: 1 << 30, ID: "vol-db"}}
		if rootOnMount {
			sp.DiskHostPath = "/var/lib/kevaso/volumes/uid-db/root"
		}
		dataLV := LocalVolumeLV("vol-db")
		h.lvs[dataLV] = true // the Volume's data, from an earlier silo
		h.answer = func(cmd string) (string, error) {
			if strings.HasPrefix(cmd, "cloud-localds") {
				return "", errors.New("cut") // a step of the Create fails: its clean-up runs
			}
			if strings.HasPrefix(cmd, "systemctl is-active") {
				return "inactive", errors.New("exit 3")
			}
			f := strings.Fields(cmd)
			out, err := h.lv(f[0], f[1:])
			return string(out), err
		}
		err := r.Create(context.Background(), sp)
		if err == nil {
			t.Fatalf("root on a mount class %v: the failing step didn't fail the Create", rootOnMount)
		}
		if !h.lvs[dataLV] {
			t.Fatalf("root on a mount class %v: the local Volume's data %s was removed (Create: %v)", rootOnMount, dataLV, err)
		}
		for _, c := range h.commands() {
			if strings.HasPrefix(hostCmd(c), "lvremove") && strings.Contains(c, dataLV) {
				t.Fatalf("root on a mount class %v: %s", rootOnMount, c)
			}
			if strings.HasPrefix(hostCmd(c), "lvcreate") && strings.Contains(c, dataLV) {
				t.Fatalf("root on a mount class %v: made over the Volume's data: %s", rootOnMount, c)
			}
		}
	}
}

// Listing the volume group's logical volumes is what tells a new silo from an earlier copy's
// disks. When that list fails, the silo is not made.
func TestACreateRefusesWhenLogicalVolumesCannotBeListed(t *testing.T) {
	h := newFakeHost()
	r := newRuntime(t, h)
	sp := spec("db")
	sp.Volumes = []kri.Volume{{Name: "data", MountPath: "/data", SizeBytes: 1 << 30, ID: "vol-db"}}
	h.answer = func(cmd string) (string, error) {
		if cmd == "lvs --noheadings -o lv_name "+VG {
			return "", errors.New("lvs: failed")
		}
		if strings.HasPrefix(cmd, "systemctl is-active") {
			return "inactive", errors.New("exit 3")
		}
		f := strings.Fields(cmd)
		out, err := h.lv(f[0], f[1:])
		return string(out), err
	}
	err := r.Create(context.Background(), sp)
	if err == nil {
		t.Fatal("Create went ahead when logical volumes could not be listed")
	}
	for _, c := range h.commands() {
		if strings.HasPrefix(hostCmd(c), "lvcreate") {
			t.Fatalf("a volume was made: %s", c)
		}
	}
}
