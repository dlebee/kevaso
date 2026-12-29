package apiserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/sdk/kri"
)

// Usage (`kvo top`, idealization usage-metrics.md): what silos and hosts use now, read-only and
// never stored. Each host's agent keeps its latest readings in memory (agent/usage.go); the API
// server asks the hosts concerned over their tunnels, in parallel, and joins the answers with
// what the store says (where each silo is, what it asked for).
//
//	GET /apis/kevaso/v1/namespaces/NS/silos/NAME/usage   get silos/usage
//	GET /apis/kevaso/v1/namespaces/NS/silos/-/usage      list silos/usage (every silo of NS)
//	GET /apis/kevaso/v1/silos/-/usage                    list silos/usage, cluster-wide
//	GET /apis/kevaso/v1/hosts/NAME/usage                 get hosts/usage
//	GET /apis/kevaso/v1/hosts/-/usage                    list hosts/usage
//
// ?format=prometheus answers in the Prometheus text format instead, for a scraper.

// usageAsk is how long a host has to answer: one that doesn't shows "unknown", the rest still do.
const usageAsk = 2 * time.Second

func (s *Server) usage(w http.ResponseWriter, r *http.Request, t target) {
	if r.Method != http.MethodGet {
		writeErr(w, errf(http.StatusMethodNotAllowed, "MethodNotAllowed", "usage is read-only: GET"))
		return
	}
	ctx := r.Context()
	prom := r.URL.Query().Get("format") == "prometheus"
	if t.kind.Kind == "Host" {
		hosts, err := s.hostUsages(ctx, t.name)
		if err != nil {
			writeErr(w, err)
			return
		}
		switch {
		case prom:
			writeProm(w, nil, hosts)
		case t.name == v1.UsageAll:
			writeJSON(w, http.StatusOK, v1.HostUsageList{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "HostUsageList"}, Items: hosts})
		default:
			writeJSON(w, http.StatusOK, hosts[0])
		}
		return
	}
	silos, err := s.siloUsages(ctx, t.namespace, t.name)
	if err != nil {
		writeErr(w, err)
		return
	}
	switch {
	case prom:
		writeProm(w, silos, nil)
	case t.name == v1.UsageAll:
		writeJSON(w, http.StatusOK, v1.SiloUsageList{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "SiloUsageList"}, Items: silos})
	default:
		writeJSON(w, http.StatusOK, silos[0])
	}
}

// siloUsages is one silo's usage, or every silo's of ns (name "-"; ns "": the cluster's).
func (s *Server) siloUsages(ctx context.Context, ns, name string) ([]v1.SiloUsage, error) {
	silos, err := s.silosNamed(ctx, ns, name)
	if err != nil {
		return nil, err
	}
	out := make([]v1.SiloUsage, len(silos))
	byHost := map[string][]int{}
	for i, si := range silos {
		out[i] = v1.SiloUsage{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "SiloUsage"},
			ObjectMeta: meta.ObjectMeta{Namespace: si.Namespace, Name: si.Name, UID: si.UID},
			Host:       si.Status.Host, Runtime: si.Spec.Runtime, CPULimit: cpuCap(si)}
		if si.Status.Host == "" {
			out[i].Unknown = "not on a host yet"
			continue
		}
		byHost[si.Status.Host] = append(byHost[si.Status.Host], i)
	}
	answers := s.askHosts(ctx, byHost, silos, nil)
	for host, idx := range byHost {
		a := answers[host]
		for j, i := range idx {
			if a.err != nil {
				out[i].Unknown = a.err.Error()
				continue
			}
			fill(&out[i], a.ans.Silos[j])
		}
	}
	return out, nil
}

// fill copies an agent's numbers onto u, which keeps what the store said.
func fill(u *v1.SiloUsage, a v1.SiloUsage) {
	u.CPU, u.Memory, u.MemoryLimit, u.MemoryNote, u.OOMKills = a.CPU, a.Memory, a.MemoryLimit, a.MemoryNote, a.OOMKills
	u.SampledAt, u.Window, u.Unknown = a.SampledAt, a.Window, a.Unknown
}

// silosNamed is the silo ns/name, or every silo of ns (name "-"; ns "": every namespace),
// sorted by namespace and name.
func (s *Server) silosNamed(ctx context.Context, ns, name string) ([]*v1.Silo, error) {
	var objs []store.Object
	if name != v1.UsageAll {
		o, err := s.store.Get(ctx, store.Key{Kind: "Silo", Namespace: ns, Name: name})
		if err != nil {
			return nil, err
		}
		objs = []store.Object{o}
	} else {
		var err error
		if objs, _, err = s.store.List(ctx, store.Selector{Kind: "Silo", Namespace: ns}); err != nil {
			return nil, err
		}
	}
	var out []*v1.Silo
	for _, o := range objs {
		obj, _, err := v1.Decode(o.Data)
		if err != nil {
			return nil, err
		}
		if si, ok := obj.(*v1.Silo); ok {
			out = append(out, si)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// hostUsages is one host's usage, or every host's (name "-"), sorted by name.
func (s *Server) hostUsages(ctx context.Context, name string) ([]v1.HostUsage, error) {
	var hosts []*v1.Host
	objs, _, err := s.store.List(ctx, store.Selector{Kind: "Host"})
	if err != nil {
		return nil, err
	}
	for _, o := range objs {
		obj, _, err := v1.Decode(o.Data)
		if err != nil {
			return nil, err
		}
		if h, ok := obj.(*v1.Host); ok && (name == v1.UsageAll || h.Name == name) {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 && name != v1.UsageAll {
		return nil, fmt.Errorf("host %s: %w", name, store.ErrNotFound)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
	silos, err := s.silosNamed(ctx, "", v1.UsageAll)
	if err != nil {
		return nil, err
	}
	wanted := map[string]bool{}
	for _, h := range hosts {
		wanted[h.Name] = true
	}
	byHost := map[string][]int{}
	for i, si := range silos {
		if wanted[si.Status.Host] {
			byHost[si.Status.Host] = append(byHost[si.Status.Host], i)
		}
	}
	for _, h := range hosts {
		if _, ok := byHost[h.Name]; !ok {
			byHost[h.Name] = nil // asked for its own numbers, with no silo
		}
	}
	answers := s.askHosts(ctx, byHost, silos, wanted)
	out := make([]v1.HostUsage, len(hosts))
	for i, h := range hosts {
		u := v1.HostUsage{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "HostUsage"},
			ObjectMeta: meta.ObjectMeta{Name: h.Name, UID: h.UID}, Allocatable: h.Status.Allocatable}
		idx := byHost[h.Name]
		u.Silos = len(idx)
		for _, j := range idx {
			r := silos[j].Spec.Resources.Requested() // what scheduling reserved
			u.Requested.CPU += float64(r.CPU) / 1000
			u.Requested.Memory += r.Memory
		}
		a := answers[h.Name]
		if errors.Is(a.err, errNotConnected) && h.Spec.Components.Worker == nil && h.Spec.Components.ControlPlane != nil {
			a = s.controlPlaneHost(h.Name)
		}
		switch {
		case a.err != nil:
			u.Unknown = a.err.Error()
		case a.ans.Host == nil:
			u.Unknown = "its agent didn't say"
		default:
			hu := *a.ans.Host
			u.CPU, u.CPUCapacity, u.Memory, u.MemoryCapacity = hu.CPU, hu.CPUCapacity, hu.Memory, hu.MemoryCapacity
			u.SampledAt, u.Window, u.Unknown = hu.SampledAt, hu.Window, hu.Unknown
			for _, su := range a.ans.Silos {
				if su.CPU != nil {
					u.SilosUsing.CPU += *su.CPU
				}
				if su.Memory != nil {
					u.SilosUsing.Memory += *su.Memory
				}
			}
		}
		out[i] = u
	}
	return out, nil
}

// errNotConnected: no agent of the host has a tunnel to this API server.
var errNotConnected = errors.New("isn't connected")

// SetOwnHost names the host this API server runs on and how to read its numbers, for when it
// runs no worker: a control plane alone has no agent to ask.
func (s *Server) SetOwnHost(name string, usage func() v1.HostUsage) {
	s.ownHost, s.ownUsage = name, usage
}

// controlPlaneHost answers for a host with a control plane and no worker: this API server reads
// its own; another's only its own API server reads.
func (s *Server) controlPlaneHost(host string) hostAnswer {
	if host == s.ownHost && s.ownUsage != nil {
		u := s.ownUsage()
		return hostAnswer{ans: client.UsageAnswer{Host: &u}}
	}
	if s.ownHost != "" {
		return hostAnswer{err: fmt.Errorf("a control plane with no worker: only its own API server reads its numbers (this answer is from %s's)", s.ownHost)}
	}
	return hostAnswer{err: errors.New("a control plane with no worker: only its own API server reads its numbers")}
}

type hostAnswer struct {
	ans client.UsageAnswer
	err error
}

// askHosts asks each host, in parallel, about its silos (indexes into silos), and for its own
// numbers when withHost names it.
func (s *Server) askHosts(ctx context.Context, byHost map[string][]int, silos []*v1.Silo, withHost map[string]bool) map[string]hostAnswer {
	out := make(map[string]hostAnswer, len(byHost))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for host, idx := range byHost {
		q := client.UsageQuery{Host: withHost[host]}
		for _, i := range idx {
			si := silos[i]
			q.Silos = append(q.Silos, client.UsageSilo{Namespace: si.Namespace, Name: si.Name, UID: si.UID, Runtime: si.Spec.Runtime})
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := s.askHost(ctx, host, q)
			mu.Lock()
			out[host] = hostAnswer{a, err}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// askHost asks one host's agent over its tunnel, within usageAsk.
func (s *Server) askHost(ctx context.Context, host string, q client.UsageQuery) (client.UsageAnswer, error) {
	var ans client.UsageAnswer
	sess := s.tunnels.get(host)
	if sess == nil {
		return ans, fmt.Errorf("host %s %w", host, errNotConnected)
	}
	stream, err := sess.Open()
	if err != nil {
		return ans, fmt.Errorf("host %s: %v", host, err)
	}
	defer func() { _ = stream.Close() }()
	deadline := time.Now().Add(usageAsk)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = stream.SetDeadline(deadline)
	hdr, _ := json.Marshal(client.ExecHeader{Op: client.OpUsage, Usage: &q})
	if _, err := stream.Write(append(hdr, '\n')); err != nil {
		return ans, fmt.Errorf("host %s: %v", host, err)
	}
	line, err := bufio.NewReader(stream).ReadBytes('\n')
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timeout") {
			return ans, fmt.Errorf("host %s didn't answer in %v", host, usageAsk)
		}
		return ans, fmt.Errorf("host %s: %v (its agent may be older than usage)", host, err)
	}
	if err := json.Unmarshal(line, &ans); err != nil || len(ans.Silos) != len(q.Silos) {
		return client.UsageAnswer{}, fmt.Errorf("host %s answered something else (its agent may be older than usage)", host)
	}
	return ans, nil
}

// writeProm writes usage in the Prometheus text format (version 0.0.4). A silo or host with no
// number has no line for it.
func writeProm(w http.ResponseWriter, silos []v1.SiloUsage, hosts []v1.HostUsage) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	var b strings.Builder
	type metric struct {
		name, help, typ string
		lines           []string
	}
	ms := []*metric{}
	add := func(name, help, typ, labels string, v float64) {
		for _, m := range ms {
			if m.name == name {
				m.lines = append(m.lines, name+"{"+labels+"} "+strconv.FormatFloat(v, 'g', -1, 64))
				return
			}
		}
		ms = append(ms, &metric{name, help, typ, []string{name + "{" + labels + "} " + strconv.FormatFloat(v, 'g', -1, 64)}})
	}
	for _, u := range silos {
		l := fmt.Sprintf(`namespace=%s,name=%s,host=%s,runtime=%s`, promQ(u.Namespace), promQ(u.Name), promQ(u.Host), promQ(u.Runtime))
		if u.CPU != nil {
			add("kevaso_silo_cpu_cores", "Cores a silo used over its last sample window.", "gauge", l, *u.CPU)
		}
		if u.Memory != nil {
			add("kevaso_silo_memory_bytes", "Memory a silo holds on its host (working set).", "gauge", l, float64(*u.Memory))
			add("kevaso_silo_oom_kills_total", "Out-of-memory kills inside a silo since it started.", "counter", l, float64(u.OOMKills))
		}
		if u.MemoryLimit > 0 {
			add("kevaso_silo_memory_limit_bytes", "The memory a silo is held to.", "gauge", l, float64(u.MemoryLimit))
		}
	}
	for _, u := range hosts {
		l := "host=" + promQ(u.Name)
		if u.CPU != nil {
			add("kevaso_host_cpu_cores", "Cores in use on a host.", "gauge", l, *u.CPU)
		}
		if u.CPUCapacity > 0 {
			add("kevaso_host_cpu_capacity_cores", "Cores a host has.", "gauge", l, float64(u.CPUCapacity))
		}
		if u.Memory != nil {
			add("kevaso_host_memory_bytes", "Memory in use on a host (total less available).", "gauge", l, float64(*u.Memory))
		}
		if u.MemoryCapacity > 0 {
			add("kevaso_host_memory_capacity_bytes", "Memory a host has.", "gauge", l, float64(u.MemoryCapacity))
		}
	}
	for _, m := range ms {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", m.name, m.help, m.name, m.typ)
		for _, l := range m.lines {
			b.WriteString(l + "\n")
		}
	}
	_, _ = w.Write([]byte(b.String()))
}

// promQ is a Prometheus label value, quoted and escaped.
func promQ(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v) + `"`
}

// cpuCap is the cores a silo may use: a VM's vCPUs (its request, rounded up), a container's limit;
// 0 for none.
func cpuCap(s *v1.Silo) float64 {
	milli := s.Spec.Resources.Size(s.Spec.Runtime).CPU
	if v1.WholeCPUs(s.Spec.Runtime) { // a VM's vCPUs, openshell-container's whole CPUs
		return float64(kri.VCPUs(milli))
	}
	return float64(milli) / 1000
}
