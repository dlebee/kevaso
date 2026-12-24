package v1

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// Quantity is an amount as it was written: text (500m, 4Gi) or a bare number (2, 2.5, as YAML
// gives cpu: 2), kept as its text.
type Quantity string

// UnmarshalJSON takes a string or a number.
func (q *Quantity) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case bytes.Equal(b, []byte("null")):
		*q = ""
	case len(b) > 0 && b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*q = Quantity(s)
	default:
		var n json.Number
		if err := json.Unmarshal(b, &n); err != nil {
			return fmt.Errorf("want an amount (2, 500m, 4Gi), got %s", b)
		}
		*q = Quantity(n.String())
	}
	return nil
}

// VMRuntime reports whether a runtime runs each silo as a virtual machine: made to a size, so it
// takes resource requests only (Resources).
func VMRuntime(rt string) bool {
	return rt == "cloud-hypervisor" || rt == "openshell" || rt == RuntimeTart
}

// WholeCPUs reports whether a runtime can only give a silo whole CPUs: a VM's vCPUs, and
// openshell-container's sandbox (OpenShell's --cpu takes no fraction). Its CPU is rounded up.
func WholeCPUs(rt string) bool { return VMRuntime(rt) || rt == "openshell-container" }

// Amounts is resources read: CPU in thousandths of a CPU, memory in bytes. 0: none.
type Amounts struct {
	CPU    int64
	Memory int64
}

// Read reads a ResourceList.
func (l ResourceList) Read() (Amounts, error) {
	cpu, err := ParseCPU(string(l.CPU))
	if err != nil {
		return Amounts{}, err
	}
	mem, err := ParseBytes(string(l.Memory))
	if err != nil {
		return Amounts{}, fmt.Errorf("memory: %w", err)
	}
	return Amounts{CPU: cpu, Memory: mem}, nil
}

// Requested is what the scheduler reserves for the silo: each resource's request, or, with a limit
// and no request, its limit (as Kubernetes). A value that can't be read counts as 0 (it was
// refused when the silo was written).
func (r Resources) Requested() Amounts {
	req, _ := r.Requests.Read()
	lim, _ := r.Limits.Read()
	if r.Requests.CPU == "" {
		req.CPU = lim.CPU
	}
	if r.Requests.Memory == "" {
		req.Memory = lim.Memory
	}
	return req
}

// Limited is what a container's runtime holds it to: its limits (0: no cap).
func (r Resources) Limited() Amounts {
	lim, _ := r.Limits.Read()
	return lim
}

// GrowsMemory reports whether a runtime can grow and shrink a running VM's memory (virtio-mem),
// so a VM on it may set limits.memory above its request.
func GrowsMemory(rt string) bool { return rt == "cloud-hypervisor" }

// MemoryMax is the most memory a VM silo may grow to: its memory limit on a runtime that grows
// memory (GrowsMemory), else its size. 0 for a container.
func (r Resources) MemoryMax(rt string) int64 {
	if !VMRuntime(rt) {
		return 0
	}
	if GrowsMemory(rt) {
		if lim, _ := r.Limits.Read(); lim.Memory > 0 {
			return lim.Memory
		}
	}
	return r.Requested().Memory
}

// MinOverRequestTTL is the shortest overRequestTTL taken: a guest's memory use moves within a
// minute (free page reporting, E057), so anything shorter restarts it for a passing peak.
const MinOverRequestTTL = 5 * time.Minute

// OverRequestAfter is how long a VM may use more than its memory request before it is restarted
// (overRequestTTL); 0: never.
func (r Resources) OverRequestAfter() time.Duration {
	d, err := time.ParseDuration(r.OverRequestTTL)
	if err != nil || r.OverRequestTTL == "" {
		return 0
	}
	return d
}

// Size is what the runtime is told the silo's size is (kri.Spec): a VM's requests (it is made that
// size), a container's limits (its caps; none when unset).
func (r Resources) Size(rt string) Amounts {
	if VMRuntime(rt) {
		return r.Requested()
	}
	return r.Limited()
}

// Problems are what is wrong with a silo's resources on runtime rt (the field paths start at
// prefix, e.g. "resources" or "template.resources").
func (r Resources) Problems(rt, prefix string) []string {
	var out []string
	req, err := r.Requests.Read()
	if err != nil {
		out = append(out, prefix+".requests."+err.Error())
	}
	lim, err2 := r.Limits.Read()
	if err2 != nil {
		out = append(out, prefix+".limits."+err2.Error())
	}
	if err != nil || err2 != nil {
		return out
	}
	if VMRuntime(rt) {
		switch {
		case !GrowsMemory(rt) && r.Limits != (ResourceList{}):
			out = append(out, fmt.Sprintf("%s.limits: runtime %s runs a virtual machine, made the size it requests and using all of it: set %s.requests only (no limits)", prefix, rt, prefix))
		case r.Limits.CPU != "":
			out = append(out, fmt.Sprintf("%s.limits.cpu: runtime %s runs a virtual machine with the vCPUs it requests: set %s.requests.cpu only (a memory limit is taken: the most its memory may grow to)", prefix, rt, prefix))
		case r.Limits.Memory != "" && r.Requests.Memory != "" && lim.Memory < req.Memory:
			out = append(out, fmt.Sprintf("%s.limits.memory %s is under its request %s", prefix, r.Limits.Memory, r.Requests.Memory))
		}
		if req.CPU == 0 || req.Memory == 0 {
			out = append(out, fmt.Sprintf("%s.requests: runtime %s runs a virtual machine, which needs a size: set both cpu and memory (e.g. requests: { cpu: 2, memory: 4Gi })", prefix, rt))
		}
		return append(out, r.ttlProblems(rt, prefix, req, lim)...)
	}
	if r.OverRequestTTL != "" {
		out = append(out, fmt.Sprintf("%s.overRequestTTL: runtime %s runs containers, held to their limits: it is for a cloud-hypervisor VM with limits.memory", prefix, rt))
	}
	if r.Requests.CPU != "" && r.Limits.CPU != "" && lim.CPU < req.CPU {
		out = append(out, fmt.Sprintf("%s.limits.cpu %s is under its request %s", prefix, r.Limits.CPU, r.Requests.CPU))
	}
	if r.Requests.Memory != "" && r.Limits.Memory != "" && lim.Memory < req.Memory {
		out = append(out, fmt.Sprintf("%s.limits.memory %s is under its request %s", prefix, r.Limits.Memory, r.Requests.Memory))
	}
	return out
}

// ttlProblems are what is wrong with a VM's overRequestTTL.
func (r Resources) ttlProblems(rt, prefix string, req, lim Amounts) []string {
	if r.OverRequestTTL == "" {
		return nil
	}
	d, err := time.ParseDuration(r.OverRequestTTL)
	switch {
	case !GrowsMemory(rt):
		return []string{fmt.Sprintf("%s.overRequestTTL: runtime %s can't grow a VM's memory, so it never uses more than its request", prefix, rt)}
	case lim.Memory <= req.Memory:
		return []string{fmt.Sprintf("%s.overRequestTTL: set %s.limits.memory above its request too: without room to grow it never uses more than its request", prefix, prefix)}
	case err != nil:
		return []string{fmt.Sprintf("%s.overRequestTTL %q: want a duration (30m, 2h)", prefix, r.OverRequestTTL)}
	case d < MinOverRequestTTL:
		return []string{fmt.Sprintf("%s.overRequestTTL %s: at least %s", prefix, r.OverRequestTTL, MinOverRequestTTL)}
	}
	return nil
}
