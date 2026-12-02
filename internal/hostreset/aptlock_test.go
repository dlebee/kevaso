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
	for _, rec := range []bool{false, true} {
		steps := Plan(PlanInput{Purge: []string{"qemu-utils", "virtiofsd"}, PurgeRecorded: rec, IPForward: "0"})
		s := steps[stepIndex(t, steps, "purge")].Script
		for _, want := range []string{"apt-get -o " + hostpkg.LockTimeout + " purge -y -qq $p", "apt-get -o " + hostpkg.LockTimeout + " purge -y -qq $n"} {
			if !strings.Contains(s, want) {
				t.Errorf("record %v: purge step lacks %q: %q", rec, want, s)
			}
		}
	}
	for _, in := range []PlanInput{{Purge: []string{"qemu-utils"}}, {Purge: []string{"qemu-utils"}, PurgeRecorded: true}, {PurgeRecorded: true}} {
		for _, st := range Plan(in) {
			if strings.Contains(st.Script, "autoremove --purge") || strings.Contains(st.Script, "apt-get -o "+hostpkg.LockTimeout+" autoremove") {
				t.Errorf("%+v: step %q runs an autoremove: %q", in, st.Name, st.Script)
			}
		}
	}
}
