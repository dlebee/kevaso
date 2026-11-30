package openshell

import (
	"context"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// openshell-container follows the container rules (the owner): its limits are its sandbox's
// size, CPU rounded up to whole CPUs (OpenShell's --cpu takes no fraction); with no limit it is
// made with no --cpu and no --memory: uncapped, as a Kubernetes container with no limit.
func TestOpenShellContainerIsSizedToItsLimits(t *testing.T) {
	for _, c := range []struct {
		milli, mem int64
		want, not  []string
	}{
		{1500, 1 << 30, []string{"--cpu 2", "--memory 1024Mi"}, nil},
		{500, 0, []string{"--cpu 1"}, []string{"--memory"}},
		{0, 0, nil, []string{"--cpu", "--memory"}},
	} {
		f := newFake()
		r := newRuntime(f, "")
		r.Name, r.Driver = "openshell-container", DriverDocker
		if err := r.Create(context.Background(), kri.Spec{ID: silo, Image: "ubuntu-24.04", CPUMilli: c.milli, Memory: c.mem}); err != nil {
			t.Fatal(err)
		}
		if err := r.Start(context.Background(), silo); err != nil {
			t.Fatal(err)
		}
		create := ""
		for _, cmd := range f.cmds {
			if strings.Contains(cmd, "sandbox create") {
				create = cmd
			}
		}
		for _, w := range c.want {
			if !strings.Contains(create, w) {
				t.Errorf("limit %dm %d: no %q in %s", c.milli, c.mem, w, create)
			}
		}
		for _, n := range c.not {
			if strings.Contains(create, n+" ") {
				t.Errorf("limit %dm %d: %q in %s", c.milli, c.mem, n, create)
			}
		}
	}
}
