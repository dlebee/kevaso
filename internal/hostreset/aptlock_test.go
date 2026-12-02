package hostreset

import (
	"strings"
	"testing"

	"kevaso.com/core/builtin/kri/hostpkg"
)

// On a lab worker, apt-daily held the dpkg lock while kvoadm reset purged: apt-get failed at once
// and the reset ended "not clean" with qemu-utils, virtiofsd and the rest still installed. The
// purge (and, with a record, the recorded orphans' purge) waits for the lock the way the runtimes'
// install does. No step ever runs a blanket autoremove: it took the host's own orphans
// (pollinate on an OVH host).
func TestPurgeWaitsForTheDpkgLock(t *testing.T) {
	steps := Plan(PlanInput{Purge: []string{"qemu-utils", "virtiofsd"}, IPForward: "0"})
	s := steps[stepIndex(t, steps, "purge")].Script
	if want := "apt-get -o " + hostpkg.LockTimeout + " purge -y -qq qemu-utils virtiofsd"; !strings.Contains(s, want) {
		t.Errorf("purge step lacks %q: %q", want, s)
	}
	steps = Plan(PlanInput{Purge: []string{"qemu-utils"}, PurgeRecorded: true, IPForward: "0"})
	s = steps[stepIndex(t, steps, "purge")].Script
	if want := "apt-get -o " + hostpkg.LockTimeout + " purge -y -qq $q"; !strings.Contains(s, want) {
		t.Errorf("the recorded orphans' purge doesn't wait for the lock: %q", s)
	}
	for _, in := range []PlanInput{{Purge: []string{"qemu-utils"}}, {Purge: []string{"qemu-utils"}, PurgeRecorded: true}, {PurgeRecorded: true}} {
		for _, st := range Plan(in) {
			if strings.Contains(st.Script, "autoremove --purge") || strings.Contains(st.Script, "apt-get -o "+hostpkg.LockTimeout+" autoremove") {
				t.Errorf("%+v: step %q runs an autoremove: %q", in, st.Name, st.Script)
			}
		}
	}
}
