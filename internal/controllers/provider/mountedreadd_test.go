package provider_test

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// blockVolume is the silo's data volume again, its claim (db-data, made by x.silo) named.
func blockVolume() v1.Volume {
	return v1.Volume{Name: "data", Claim: "db-data", MountPath: "/data"}
}

func detachesSince(log []string, mark int) bool {
	for _, c := range log[mark:] {
		if strings.HasPrefix(c, "detach ") {
			return true
		}
	}
	return false
}

// A volume that is still mounted, taken out of the spec and put back, stays attached.
// Detach has not started, and detaching would take the block device out from under the filesystem.
func TestAMountedVolumePutBackStaysAttached(t *testing.T) {
	x := newK037(t)
	s := x.silo("db", "w1")
	device := s.Status.Volumes[0].Device
	if device == "" || s.Status.Volumes[0].AttachedTo != "w1" {
		t.Fatalf("not attached: %+v", s.Status.Volumes[0])
	}
	s.Status.Volumes[0].Mounted = true
	x.must(x.c.UpdateStatus(x.ctx, s))
	s = x.get("db")
	s.Spec.Volumes = nil
	x.must(x.c.Update(x.ctx, s))
	x.reconcile("db")
	mid := x.get("db").Status.Volumes
	if len(mid) != 1 || !mid[0].Mounted || mid[0].AttachedTo != "w1" || mid[0].Device != device {
		t.Fatalf("dropped while mounted: %+v", mid)
	}
	if strings.HasPrefix(mid[0].Message, "detaching from ") {
		t.Fatalf("detach started while the volume is mounted: %+v", mid[0])
	}

	back := x.get("db")
	back.Spec.Volumes = []v1.Volume{blockVolume()}
	x.must(x.c.Update(x.ctx, back))
	mark := len(x.fake.CallLog())
	x.reconcile("db")
	got := x.get("db").Status.Volumes
	if len(got) != 1 || got[0].AttachedTo != "w1" || got[0].Device != device || !got[0].Mounted {
		t.Fatalf("put back while mounted: %+v", got)
	}
	if detachesSince(x.fake.CallLog(), mark) {
		t.Fatalf("detached a mounted volume that was put back: %v", x.fake.CallLog()[mark:])
	}
}

// Taken out while mounted, then unmounted, and put back before any detach started: it keeps its
// device (a detach that hasn't started is not finished).
func TestAKeptVolumePutBackBeforeDetachStaysAttached(t *testing.T) {
	x := newK037(t)
	s := x.silo("db", "w1")
	device := s.Status.Volumes[0].Device
	s.Status.Volumes[0].Mounted = true
	x.must(x.c.UpdateStatus(x.ctx, s))
	s = x.get("db")
	s.Spec.Volumes = nil
	x.must(x.c.Update(x.ctx, s))
	x.reconcile("db")
	mid := x.get("db")
	mid.Status.Volumes[0].Mounted = false
	x.must(x.c.UpdateStatus(x.ctx, mid))
	back := x.get("db")
	if back.Status.Volumes[0].Mounted || back.Status.Volumes[0].Device != device ||
		strings.HasPrefix(back.Status.Volumes[0].Message, "detaching from ") {
		t.Fatalf("before it is put back: %+v", back.Status.Volumes[0])
	}
	back.Spec.Volumes = []v1.Volume{blockVolume()}
	x.must(x.c.Update(x.ctx, back))
	mark := len(x.fake.CallLog())
	x.reconcile("db")
	got := x.get("db").Status.Volumes
	if len(got) != 1 || got[0].AttachedTo != "w1" || got[0].Device != device {
		t.Fatalf("put back before detach: %+v", got)
	}
	if detachesSince(x.fake.CallLog(), mark) {
		t.Fatalf("detached a volume whose detach had not started: %v", x.fake.CallLog()[mark:])
	}
}

// Taken out unmounted, its detach under way (slow): put back meanwhile, it waits for that detach
// to finish, then attaches again, the same handle (its claim's Volume): never attached while a
// detach of it is still running.
func TestAVolumePutBackDuringItsDetachWaitsAndAttachesTheSameHandle(t *testing.T) {
	x := newK037(t)
	s := x.silo("db", "w1")
	handle := s.Status.Volumes[0].Handle
	x.fake.DetachSlow = 2
	s.Spec.Volumes = nil
	x.must(x.c.Update(x.ctx, s))
	x.reconcile("db")
	x.reconcile("db") // the removal, from its record: the detach starts (slow)
	back := x.get("db")
	back.Spec.Volumes = []v1.Volume{blockVolume()}
	x.must(x.c.Update(x.ctx, back))
	mark := len(x.fake.CallLog())
	for range 6 {
		x.reconcile("db")
	}
	log := x.fake.CallLog()[mark:]
	lastDetach, firstAttach := -1, -1
	for i, c := range log {
		if strings.HasPrefix(c, "detach ") {
			lastDetach = i
		}
		if strings.HasPrefix(c, "attach ") && firstAttach < 0 {
			firstAttach = i
		}
		if strings.HasPrefix(c, "delete-volume ") || strings.HasPrefix(c, "ensure-volume ") {
			t.Fatalf("the data was deleted or made again: %v", log)
		}
	}
	if firstAttach < 0 || firstAttach < lastDetach {
		t.Fatalf("attached before its detach finished: %v", log)
	}
	got := x.get("db").Status.Volumes
	if len(got) != 1 || got[0].Handle != handle || got[0].AttachedTo != "w1" || got[0].Device == "" {
		t.Fatalf("not attached again, the same handle: %+v", got)
	}
}
