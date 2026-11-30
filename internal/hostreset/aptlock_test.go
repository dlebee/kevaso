package hostreset

import (
	"strings"
	"testing"

	"kevaso.com/core/builtin/kri/hostpkg"
)

// On a lab worker, apt-daily held the dpkg lock while kvoadm reset purged: apt-get failed at once
// and the reset ended "not clean" with qemu-utils, virtiofsd and the rest still installed. The
// purge (and the autoremove after it) waits for the lock the way the runtimes' install does.
func TestPurgeWaitsForTheDpkgLock(t *testing.T) {
	steps := Plan(PlanInput{Purge: []string{"qemu-utils", "virtiofsd"}, IPForward: "0"})
	s := steps[stepIndex(t, steps, "purge")].Script
	for _, cmd := range []string{"purge -y -qq qemu-utils virtiofsd", "autoremove --purge -y -qq"} {
		want := "apt-get -o " + hostpkg.LockTimeout + " " + cmd
		if !strings.Contains(s, want) {
			t.Errorf("purge step lacks %q: %q", want, s)
		}
	}
}
