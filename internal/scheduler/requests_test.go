package scheduler

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// runtimes makes the host's worker run each of these, Ready.
func runtimes(names ...string) hostOpt {
	return func(h *v1.Host) {
		h.Spec.Components.Worker.Runtimes, h.Status.Runtimes = nil, map[string]v1.RuntimeStatus{}
		for _, n := range names {
			h.Spec.Components.Worker.Runtimes = append(h.Spec.Components.Worker.Runtimes, v1.RuntimeSpec{Name: n})
			h.Status.Runtimes[n] = v1.RuntimeStatus{State: "Ready"}
		}
	}
}

func res(req, lim v1.ResourceList) siloOpt {
	return func(s *v1.Silo) { s.Spec.Resources = v1.Resources{Requests: req, Limits: lim} }
}

// The scheduler reserves requests, as Kubernetes does: a limit alone counts as its request, a
// request alone is what it is, fractions of a CPU add up, and a best-effort container (neither)
// reserves nothing. A host's 8 CPU and 16Gi (host()).
func TestTheSchedulerReservesRequests(t *testing.T) {
	ctr := withRuntime("docker")
	for _, c := range []struct {
		name   string
		placed []*v1.Silo
		silo   *v1.Silo
		full   string // "" fits; else the reason's start
	}{
		{"fractions add up to a whole host", []*v1.Silo{silo("p1", on("hv1"), ctr, res(v1.ResourceList{CPU: "7500m", Memory: "1Gi"}, v1.ResourceList{}))},
			silo("a", ctr, res(v1.ResourceList{CPU: "500m"}, v1.ResourceList{})), ""},
		{"one more thousandth doesn't fit", []*v1.Silo{silo("p1", on("hv1"), ctr, res(v1.ResourceList{CPU: "7500m", Memory: "1Gi"}, v1.ResourceList{}))},
			silo("a", ctr, res(v1.ResourceList{CPU: "501m"}, v1.ResourceList{})), "not enough CPU (needs 501m; 500m of 8 free)"},
		{"a limit alone is its request", []*v1.Silo{silo("p1", on("hv1"), ctr, res(v1.ResourceList{}, v1.ResourceList{CPU: "8", Memory: "1Gi"}))},
			silo("a", ctr, res(v1.ResourceList{CPU: "100m"}, v1.ResourceList{})), "not enough CPU"},
		{"a limit above its request reserves the request", []*v1.Silo{silo("p1", on("hv1"), ctr, res(v1.ResourceList{CPU: "1", Memory: "1Gi"}, v1.ResourceList{CPU: "8", Memory: "16Gi"}))},
			silo("a", ctr, res(v1.ResourceList{CPU: "7", Memory: "15Gi"}, v1.ResourceList{})), ""},
		{"best effort reserves nothing", []*v1.Silo{silo("p1", on("hv1"), ctr, res(v1.ResourceList{CPU: "8", Memory: "16Gi"}, v1.ResourceList{}))},
			silo("a", ctr, res(v1.ResourceList{}, v1.ResourceList{})), ""},
		{"a VM's request is its size", []*v1.Silo{silo("p1", on("hv1"), res(v1.ResourceList{CPU: "6", Memory: "12Gi"}, v1.ResourceList{}))},
			silo("a", res(v1.ResourceList{CPU: "3", Memory: "1Gi"}, v1.ResourceList{})), "not enough CPU (needs 3; 2 of 8 free)"},
	} {
		d, err := Schedule(c.silo, hosts(host("hv1", runtimes("cloud-hypervisor", "docker"))), c.placed)
		switch {
		case c.full == "" && (err != nil || d.Host != "hv1"):
			t.Errorf("%s: %+v %v, want hv1", c.name, d, err)
		case c.full != "" && (err != nil || d.Host != "" || !strings.Contains(d.Excluded["hv1"], c.full)):
			t.Errorf("%s: %+v %v, want refused: %s", c.name, d, err, c.full)
		}
	}
}
