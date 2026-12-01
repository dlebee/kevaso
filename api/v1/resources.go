package v1

import (
	"bytes"
	"encoding/json"
	"fmt"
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
		if r.Limits != (ResourceList{}) {
			out = append(out, fmt.Sprintf("%s.limits: runtime %s runs a virtual machine, made the size it requests and using all of it: set %s.requests only (no limits)", prefix, rt, prefix))
		}
		if req.CPU == 0 || req.Memory == 0 {
			out = append(out, fmt.Sprintf("%s.requests: runtime %s runs a virtual machine, which needs a size: set both cpu and memory (e.g. requests: { cpu: 2, memory: 4Gi })", prefix, rt))
		}
		return out
	}
	if r.Requests.CPU != "" && r.Limits.CPU != "" && lim.CPU < req.CPU {
		out = append(out, fmt.Sprintf("%s.limits.cpu %s is under its request %s", prefix, r.Limits.CPU, r.Requests.CPU))
	}
	if r.Requests.Memory != "" && r.Limits.Memory != "" && lim.Memory < req.Memory {
		out = append(out, fmt.Sprintf("%s.limits.memory %s is under its request %s", prefix, r.Limits.Memory, r.Requests.Memory))
	}
	return out
}
