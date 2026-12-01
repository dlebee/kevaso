package kvo

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// describe says what the resources come to on the silo's runtime.
func TestResourcesLine(t *testing.T) {
	for _, c := range []struct {
		rt   string
		r    v1.Resources
		want string
	}{
		{"cloud-hypervisor", v1.Resources{Requests: v1.ResourceList{CPU: "1500m", Memory: "2Gi"}}, "requests cpu 1500m, memory 2Gi (a VM of 2 vCPU, 2Gi)"},
		{"docker", v1.Resources{}, "none (best effort: nothing reserved, no cap)"},
		{"docker", v1.Resources{Limits: v1.ResourceList{CPU: "500m", Memory: "256Mi"}}, "requests cpu -, memory -; limits cpu 500m, memory 256Mi"},
		{"openshell-container", v1.Resources{Limits: v1.ResourceList{CPU: "1500m"}}, "(openshell-container gives whole CPUs: its CPU limit rounds up to 2)"},
	} {
		if got := resourcesLine(c.rt, c.r); !strings.Contains(got, c.want) {
			t.Errorf("%s %+v: %q, want %q", c.rt, c.r, got, c.want)
		}
	}
	if got := resourcesLine("openshell-container", v1.Resources{Limits: v1.ResourceList{CPU: "2"}}); strings.Contains(got, "rounds up") {
		t.Errorf("a whole limit: %q", got)
	}
}
