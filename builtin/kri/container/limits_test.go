package container

import (
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// A container's limits are what the engine holds it to (as Kubernetes): a CPU quota of the
// limit's CPUs, fractions included, and a memory maximum with no swap past it (seen on the Intel:
// with --memory alone a 256Mi container took a 400M buffer, swapping the rest). With no limit (a request alone, or best
// effort) there is no cap at all.
func TestAContainerIsCappedAtItsLimits(t *testing.T) {
	r := runtime(t, newFake())
	id := kri.ID{Namespace: "shop", Name: "web", UID: "0123456789abcdef"}
	for _, c := range []struct {
		milli, mem int64
		want, not  []string
	}{
		{500, 256 << 20, []string{"--cpus 0.5", "--memory 268435456 --memory-swap 268435456"}, nil},
		{2250, 0, []string{"--cpus 2.25"}, []string{"--memory"}},
		{0, 0, nil, []string{"--cpus", "--memory"}},
	} {
		args, err := r.runArgs(state{ID: id, Image: "nginx", CPUMilli: c.milli, Memory: c.mem}, "main")
		if err != nil {
			t.Fatal(err)
		}
		line := strings.Join(args, " ")
		for _, w := range c.want {
			if !strings.Contains(line, w) {
				t.Errorf("limit %dm %d: no %q in %s", c.milli, c.mem, w, line)
			}
		}
		for _, n := range c.not {
			if strings.Contains(line, n) {
				t.Errorf("limit %dm %d: %q in %s", c.milli, c.mem, n, line)
			}
		}
	}
	if got := CPUs(1000); got != "1" {
		t.Errorf("CPUs(1000) = %q", got)
	}
}
