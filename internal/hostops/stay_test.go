package hostops

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// Drain says why a silo stays: a docker silo with no volumes and no onHostLoss isn't held by a
// local disk, only by the default policy; a VM's disk is local.
func TestStayReasonNamesWhatPinsIt(t *testing.T) {
	docker := &v1.Silo{Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "nginx"}}}
	vm := &v1.Silo{Spec: v1.SiloSpec{Runtime: "cloud-hypervisor", Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}, VM: &v1.VMSource{Image: "ubuntu-24.04"}, Availability: v1.Availability{OnHostLoss: "Wait"}}}
	for _, c := range []struct {
		s         *v1.Silo
		want, not string
	}{
		{docker, "onHostLoss isn't set, and its default, Wait, pins it to sys", "disk"},
		{vm, "onHostLoss Wait pins it to sys (its disk is local)", "default"},
	} {
		got := StayReason(c.s, "sys")
		if !strings.Contains(got, c.want) || strings.Contains(got, c.not) {
			t.Errorf("StayReason(%s) = %q, want %q and no %q", c.s.Spec.Runtime, got, c.want, c.not)
		}
	}
}
