package provider_test

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// placeOn puts silo name on host, as the scheduler would.
func placeOn(x *k037, name, host string) {
	x.t.Helper()
	s := x.get(name)
	s.Status.Host = host
	x.must(x.c.UpdateStatus(x.ctx, s))
}

// startSlowDetachFromW1 makes silo db with its data volume attached to w1, unmounted, moves the
// silo to w2, and starts the detach from w1, which the provider keeps in progress for a while.
// Status then says "detaching from w1" and still names w1 and its device.
func startSlowDetachFromW1(t *testing.T, x *k037) v1.VolumeStatus {
	t.Helper()
	x.silo("db", "w1")
	x.fake.DetachSlow = 3
	placeOn(x, "db", "w2")
	x.reconcile("db")
	got := x.get("db").Status.Volumes
	if len(got) != 1 || got[0].AttachedTo != "w1" || got[0].Device == "" || got[0].Message != "detaching from w1" {
		t.Fatalf("the detach from w1 did not start: %+v", got)
	}
	return got[0]
}

func detachAttach(log []string) []string {
	var out []string
	for _, c := range log {
		if strings.HasPrefix(c, "detach ") || strings.HasPrefix(c, "attach ") {
			out = append(out, c)
		}
	}
	return out
}

// A silo sent back to the host its volume is being detached from: the detach under way is carried
// to the end before the volume is attached again. The device status still names is not taken as
// attached: the provider is taking it away.
func TestAVolumeBackOnTheHostItIsDetachingFromIsDetachedThenAttached(t *testing.T) {
	x := newK037(t)
	startSlowDetachFromW1(t, x)
	placeOn(x, "db", "w1")
	mark := len(x.fake.CallLog())
	for range 6 {
		x.reconcile("db")
	}
	calls := detachAttach(x.fake.CallLog()[mark:])
	if len(calls) == 0 || !strings.HasPrefix(calls[0], "detach ") {
		t.Fatalf("taken as attached while its detach was under way: %v", calls)
	}
	last := calls[len(calls)-1]
	if !strings.HasPrefix(last, "attach ") {
		t.Fatalf("not attached again after the detach: %v", calls)
	}
	got := x.get("db").Status.Volumes
	if len(got) != 1 || got[0].AttachedTo != "w1" || got[0].Device == "" {
		t.Fatalf("not attached again: %+v", got)
	}
	if v := x.fake.Volumes[got[0].Handle]; v == nil || v.AttachedTo != "1" {
		t.Fatalf("the provider does not have it attached to w1: %+v", v)
	}
}

// The same, but w1 says the volume is mounted again: it is not detached, the device is the
// guest's filesystem.
func TestAMountedVolumeBackOnTheHostItIsDetachingFromIsNotDetached(t *testing.T) {
	x := newK037(t)
	vs := startSlowDetachFromW1(t, x)
	s := x.get("db")
	s.Status.Volumes[0].Mounted = true
	x.must(x.c.UpdateStatus(x.ctx, s))
	placeOn(x, "db", "w1")
	mark := len(x.fake.CallLog())
	x.reconcile("db")
	if detachesSince(x.fake.CallLog(), mark) {
		t.Fatalf("detached a mounted volume: %v", x.fake.CallLog()[mark:])
	}
	got := x.get("db").Status.Volumes
	if len(got) != 1 || got[0].AttachedTo != "w1" || got[0].Device != vs.Device || !got[0].Mounted {
		t.Fatalf("a mounted volume let go: %+v", got)
	}
}
