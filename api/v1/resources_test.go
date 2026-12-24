package v1

import (
	"strings"
	"testing"
)

func TestParseCPU(t *testing.T) {
	for in, want := range map[string]int64{"": 0, "500m": 500, "1": 1000, "2.5": 2500, "0.1": 100, ".25": 250, "250m": 250, "4": 4000, "0.001": 1} {
		if got, err := ParseCPU(in); err != nil || got != want {
			t.Errorf("ParseCPU(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if got, err := ParseCPU("  2 "); err != nil || got != 2000 { // spaces around it are dropped
		t.Errorf("ParseCPU with spaces = %d, %v", got, err)
	}
	for _, in := range []string{"-1", "1.0005", "abc", "1.", "m", "-500m", "1.5m", "2 cpus"} {
		if _, err := ParseCPU(in); err == nil {
			t.Errorf("ParseCPU(%q): no error", in)
		}
	}
	for milli, want := range map[int64]string{500: "500m", 1000: "1", 2500: "2500m", 0: "0"} {
		if got := FormatCPU(milli); got != want {
			t.Errorf("FormatCPU(%d) = %q, want %q", milli, got, want)
		}
	}
}

// Requested is what the scheduler reserves: a limit alone is also the request; a request alone
// reserves it; neither reserves nothing. Limited is the cap.
func TestRequestedAndLimited(t *testing.T) {
	for _, c := range []struct {
		r        Resources
		req, lim Amounts
	}{
		{Resources{}, Amounts{}, Amounts{}},
		{Resources{Limits: ResourceList{CPU: "500m", Memory: "256Mi"}}, Amounts{500, 256 << 20}, Amounts{500, 256 << 20}},
		{Resources{Requests: ResourceList{CPU: "2", Memory: "1Gi"}}, Amounts{2000, 1 << 30}, Amounts{}},
		{Resources{Requests: ResourceList{CPU: "250m"}, Limits: ResourceList{CPU: "1", Memory: "512Mi"}}, Amounts{250, 512 << 20}, Amounts{1000, 512 << 20}},
	} {
		if got := c.r.Requested(); got != c.req {
			t.Errorf("%+v: Requested %+v, want %+v", c.r, got, c.req)
		}
		if got := c.r.Limited(); got != c.lim {
			t.Errorf("%+v: Limited %+v, want %+v", c.r, got, c.lim)
		}
	}
}

func TestResourceProblems(t *testing.T) {
	ok := []struct {
		rt string
		r  Resources
	}{
		{"docker", Resources{}},
		{"podman", Resources{Limits: ResourceList{CPU: "500m"}}},
		{"docker", Resources{Requests: ResourceList{CPU: "1", Memory: "1Gi"}, Limits: ResourceList{CPU: "1", Memory: "2Gi"}}},
		{"cloud-hypervisor", Resources{Requests: ResourceList{CPU: "1.5", Memory: "2Gi"}}},
		{"tart", Resources{Requests: ResourceList{CPU: "4", Memory: "8Gi"}}},
		// Dynamic memory (E071): a cloud-hypervisor VM may grow to its memory limit.
		{"cloud-hypervisor", Resources{Requests: ResourceList{CPU: "2", Memory: "2Gi"}, Limits: ResourceList{Memory: "8Gi"}}},
		{"cloud-hypervisor", Resources{Requests: ResourceList{CPU: "2", Memory: "2Gi"}, Limits: ResourceList{Memory: "8Gi"}, OverRequestTTL: "1h"}},
	}
	for _, c := range ok {
		if p := c.r.Problems(c.rt, "resources"); len(p) > 0 {
			t.Errorf("%s %+v: %v", c.rt, c.r, p)
		}
	}
	bad := []struct {
		rt   string
		r    Resources
		want string
	}{
		{"cloud-hypervisor", Resources{Requests: ResourceList{CPU: "2", Memory: "4Gi"}, Limits: ResourceList{CPU: "2"}}, "set resources.requests.cpu only"},
		{"cloud-hypervisor", Resources{Requests: ResourceList{CPU: "2", Memory: "4Gi"}, Limits: ResourceList{Memory: "2Gi"}}, "limits.memory 2Gi is under its request 4Gi"},
		{"openshell", Resources{Requests: ResourceList{CPU: "2", Memory: "4Gi"}, Limits: ResourceList{Memory: "8Gi"}}, "set resources.requests only (no limits)"},
		{"tart", Resources{Requests: ResourceList{CPU: "2", Memory: "4Gi"}, Limits: ResourceList{Memory: "8Gi"}}, "set resources.requests only (no limits)"},
		{"cloud-hypervisor", Resources{Requests: ResourceList{CPU: "2", Memory: "4Gi"}, OverRequestTTL: "1h"}, "set resources.limits.memory above its request too"},
		{"cloud-hypervisor", Resources{Requests: ResourceList{CPU: "2", Memory: "2Gi"}, Limits: ResourceList{Memory: "8Gi"}, OverRequestTTL: "soon"}, "want a duration"},
		{"cloud-hypervisor", Resources{Requests: ResourceList{CPU: "2", Memory: "2Gi"}, Limits: ResourceList{Memory: "8Gi"}, OverRequestTTL: "1m"}, "at least 5m0s"},
		{"tart", Resources{Requests: ResourceList{CPU: "2", Memory: "4Gi"}, OverRequestTTL: "1h"}, "can't grow a VM's memory"},
		{"docker", Resources{Limits: ResourceList{Memory: "1Gi"}, OverRequestTTL: "1h"}, "it is for a cloud-hypervisor VM"},
		{"openshell", Resources{}, "needs a size: set both cpu and memory"},
		{"tart", Resources{Requests: ResourceList{CPU: "4"}}, "needs a size"},
		{"docker", Resources{Requests: ResourceList{CPU: "2"}, Limits: ResourceList{CPU: "1"}}, "resources.limits.cpu 1 is under its request 2"},
		{"docker", Resources{Requests: ResourceList{Memory: "2Gi"}, Limits: ResourceList{Memory: "1Gi"}}, "limits.memory 1Gi is under its request 2Gi"},
		{"docker", Resources{Requests: ResourceList{CPU: "lots"}}, "resources.requests.cpu \"lots\""},
		{"docker", Resources{Limits: ResourceList{Memory: "4 gigs"}}, "resources.limits.memory"},
	}
	for _, c := range bad {
		p := strings.Join(c.r.Problems(c.rt, "resources"), "; ")
		if !strings.Contains(p, c.want) {
			t.Errorf("%s %+v: %q, want %q", c.rt, c.r, p, c.want)
		}
	}
}

// cpu: 2 in YAML is a number; cpu: 500m a string: both are read, as Kubernetes does.
func TestQuantityTakesNumbersAndText(t *testing.T) {
	obj, _, err := Decode([]byte(`{"apiVersion":"kevaso/v1","kind":"Silo","metadata":{"name":"a","namespace":"b"},"spec":{"runtime":"docker",` +
		`"resources":{"requests":{"cpu":2.5,"memory":"1Gi"},"limits":{"cpu":"3500m","memory":2147483648}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	r := obj.(*Silo).Spec.Resources
	if r.Requests.CPU != "2.5" || r.Limits.CPU != "3500m" || r.Limits.Memory != "2147483648" {
		t.Fatalf("read %+v", r)
	}
	if got := r.Requested(); got != (Amounts{2500, 1 << 30}) {
		t.Fatalf("requested %+v", got)
	}
}

func TestFormatBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0", 4 << 30: "4Gi", 512 << 20: "512Mi", 1536 << 10: "1536Ki", 1000: "1000"} {
		if got := FormatBytes(n); got != want {
			t.Errorf("FormatBytes(%d) = %q, want %q", n, got, want)
		}
	}
}

// MemoryMax: a cloud-hypervisor VM grows to its limit; any other VM stays its size; a container has none.
func TestMemoryMax(t *testing.T) {
	r := Resources{Requests: ResourceList{CPU: "2", Memory: "2Gi"}, Limits: ResourceList{Memory: "8Gi"}, OverRequestTTL: "90m"}
	if got := r.MemoryMax("cloud-hypervisor"); got != 8<<30 {
		t.Errorf("cloud-hypervisor: %d", got)
	}
	if got := r.MemoryMax("tart"); got != 2<<30 {
		t.Errorf("tart: %d", got)
	}
	if got := r.MemoryMax("docker"); got != 0 {
		t.Errorf("docker: %d", got)
	}
	if got := (Resources{Requests: ResourceList{CPU: "1", Memory: "1Gi"}}).MemoryMax("cloud-hypervisor"); got != 1<<30 {
		t.Errorf("no limit: %d", got)
	}
	if got := r.OverRequestAfter(); got.Minutes() != 90 {
		t.Errorf("OverRequestAfter %v", got)
	}
	if got := (Resources{}).OverRequestAfter(); got != 0 {
		t.Errorf("unset: %v", got)
	}
	if got := r.Size("cloud-hypervisor"); got.Memory != 2<<30 {
		t.Errorf("boots at its request: %d", got.Memory)
	}
}
