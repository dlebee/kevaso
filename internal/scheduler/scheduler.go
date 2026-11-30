// Package scheduler places silos on hosts (design §3.3): the cluster chooses, workers offer and can
// repel with taints, silos pick. Schedule is a pure function: hosts and existing silos in, one host
// (or the reason for each host it couldn't use) out.
//
// In order, a host must:
//  1. have the worker component, and be Ready;
//  2. have the silo's runtime installed and Ready;
//  3. carry every label in the silo's hostSelector (exact match);
//  4. have no NoSchedule taint the silo doesn't tolerate;
//  5. have room: allocatable CPU and memory minus what silos already placed there ask for;
//  6. for its worker host ports: the address (internal or external) with the numbers free;
//  7. be where its addresses can be (address.go: placement follows the address): a Host IP's
//     host, a Provider IP's or a balancer's provider reach, an IPSet member's by its type, all
//     of them at once;
//  8. for a plugin's storage class: be one of that plugin's machines, in the region the silo's
//     volumes already are.
//  9. for a local claim's Volume whose data is made: be the host it is on (it never moves).
//
// Some reasons hold for every host and clear by themselves (an IP not held yet, no free IPSet
// member, a Provider IP without its address yet, no worker with the address a host port asks
// for): the decision then carries that one Reason.
//
// Among the hosts left, it prefers ones without an untolerated PreferNoSchedule taint, then (for a
// silo with placement.spread, like a SiloSet's instances) the host whose domain has the fewest of
// the silos it spreads from, then the one with the most free memory (spreading silos out), then the name (so it's deterministic).
package scheduler

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// Decision is where a silo goes, or why it can't go anywhere yet.
type Decision struct {
	Host     string            // empty: nowhere fits
	Excluded map[string]string // host → the first rule it failed
	// Reason: why no host can take it, the same for all of them (it goes ahead by itself once
	// that changes).
	Reason string
}

// Message summarises an unschedulable decision for the silo's condition.
func (d Decision) Message() string {
	if d.Host != "" {
		return "scheduled on " + d.Host
	}
	if d.Reason != "" {
		return d.Reason
	}
	if len(d.Excluded) == 0 {
		return "no hosts with a worker component"
	}
	names := make([]string, 0, len(d.Excluded))
	for h := range d.Excluded {
		names = append(names, h)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, h := range names {
		parts = append(parts, h+": "+d.Excluded[h])
	}
	return "no host fits (" + strings.Join(parts, "; ") + ")"
}

// usage is what the silos placed on a host request (v1.Resources.Requested): CPU in thousandths.
type usage struct {
	cpu int64
	mem int64
}

// Class is what the scheduler needs about a plugin's class.
type Class struct {
	Plugin       string // the plugin serving it
	OwnHostsOnly bool   // only the plugin's own machines can use it
	NodePorts    bool   // load balancers: the host gets node ports
	Reserve      bool   // load balancers: it holds an address apart from a load balancer
	Follows      string // load balancers: where an address goes with its silo (host | region | global)
	SendsFrom    bool   // load balancers: the address is on the silo's host, so it can send from it
	Topology     string // storage: host (default) | zone | region | global
	Mount        bool   // storage: the provider's node side mounts it, so only hosts running that can take it
	Driver       string // storage: PROVIDER/DRIVER, as hosts list it in status.mountDrivers
}

// Env is the rest of the cluster a decision depends on.
type Env struct {
	// IPs are the IP objects; Hosts every host, for their named extra addresses (default: the
	// hosts scheduled onto).
	IPs   []*v1.IP
	Hosts []*v1.Host
	// Classes are the plugins' load-balancer and storage classes, by name.
	Classes map[string]Class
	// Images are the VMImage objects, for resolving silos' vm.image.
	Images []*v1.VMImage
	// Suffix is the cluster's names' last label ("": kevaso).
	Suffix string
	// Claimed are, by host, values the store says other silos hold there, which the cache may
	// not show yet (K-029): such a node port isn't handed out, and a host where a host port the
	// silo asks for is held isn't a fit.
	Claimed map[string]Claimed
	// Silence is how long the control plane itself has heard nothing from a host, on its own
	// clock (controllers/host.Contacts; K-014). Nil: unknown, never long enough to act on.
	Silence func(host string) time.Duration
	// StartClaimAge is how long ago the control plane itself first saw the start claim the silo
	// carries now (controllers/host.Contacts; K-015), on its own clock: 0 for one not seen yet.
	// Nil: unknown, so a start claim of the silo's host always stands.
	StartClaimAge func(s *v1.Silo) time.Duration
	// Networking says where each provider's IPs and balancers reach (plugins.Registry). Nil: only
	// the provider's own machines, in the region.
	Networking Reacher
	// IPSets and SiloSets are for own (a SiloSet instance's IPSet member, by ordinal).
	IPSets   []*v1.IPSet
	SiloSets []*v1.SiloSet
	// LocalVolume says where the data of a local claim's Volume is (namespace, claim): host is
	// "" while none is made yet; wait says why the silo can't be placed yet (the claim isn't
	// bound). Nil: no local claims are looked up (tests).
	LocalVolume func(namespace, claim string) (host, wait string)
}

// localPin is the host a silo's local claims' data is on ("": none made yet), or why it can't be
// placed yet: a local Volume's data never moves, so every silo using it runs where it is.
func localPin(silo *v1.Silo, env Env) (pin, wait string) {
	if env.LocalVolume == nil {
		return "", ""
	}
	pinnedBy := ""
	for _, v := range silo.Spec.Volumes {
		if v.Class != v1.VolumeLocal {
			continue
		}
		host, why := env.LocalVolume(silo.Namespace, v.Claim)
		if why != "" {
			return "", "volume " + v.Name + ": " + why
		}
		if host == "" {
			continue
		}
		if pin != "" && host != pin {
			return "", fmt.Sprintf("its local volumes' data is on two hosts (volume %s on %s, volume %s on %s): a silo runs on one", pinnedBy, pin, v.Name, host)
		}
		pin, pinnedBy = host, v.Name
	}
	return pin, ""
}

// Claimed are values held on one host.
type Claimed struct {
	NodePorts map[int]bool
	HostPorts map[HostPort]bool
}

// Schedule picks a host for silo. placed are all silos already assigned (status.host set); ips,
// the IP objects (for silos whose addresses are IPs).
func Schedule(silo *v1.Silo, hosts []*v1.Host, placed []*v1.Silo, ips ...*v1.IP) (Decision, error) {
	return ScheduleIn(silo, hosts, placed, Env{IPs: ips})
}

// ScheduleIn is Schedule with plugins' classes.
func ScheduleIn(silo *v1.Silo, hosts []*v1.Host, placed []*v1.Silo, env Env) (Decision, error) {
	if env.Hosts == nil {
		env.Hosts = hosts
	}
	if _, err := silo.Spec.Resources.Requests.Read(); err != nil {
		return Decision{}, err
	}
	if _, err := silo.Spec.Resources.Limits.Read(); err != nil {
		return Decision{}, err
	}
	need := silo.Spec.Resources.Requested() // requests are what is reserved (a limit alone is one)
	needMem := need.Memory
	used := map[string]usage{}
	runtimeCount := map[string]int{} // host\x00runtime → silos placed there
	for _, s := range placed {
		if s.Status.Host == "" || (s.Namespace == silo.Namespace && s.Name == silo.Name) {
			continue
		}
		r := s.Spec.Resources.Requested() // already admitted: a bad value counts as 0, never blocks
		runtimeCount[s.Status.Host+"\x00"+s.Spec.Runtime]++
		u := used[s.Status.Host]
		u.cpu += r.CPU
		u.mem += r.Memory
		used[s.Status.Host] = u
	}

	type candidate struct {
		name     string
		prefer   bool // no untolerated PreferNoSchedule taint
		siblings int  // silos it's spread from already in the host's domain
		freeMem  int64
	}
	spread := spreadCounts(silo, hosts, placed)
	d := Decision{Excluded: map[string]string{}}
	pin, wait := localPin(silo, env)
	if wait != "" {
		d.Reason = wait
		return d, nil
	}
	if pin != "" && !slices.ContainsFunc(hosts, func(h *v1.Host) bool { return h.Name == pin }) {
		d.Reason = "its local volumes' data is on " + pin + ", which isn't a host now: it runs only there (if " + pin + " joins again, it starts there)"
		return d, nil
	}
	limits, wait := addressLimits(silo, env)
	if wait != "" {
		d.Reason = wait
		return d, nil
	}
	if a := intersect(limits, env.Hosts); a.Conflict != "" {
		d.Reason = "its ways in can't meet: " + a.Conflict
		return d, nil
	}
	var noAddress []HostPort // per host the address it lacks, when that was the only reason
	var fits []candidate
	for _, h := range hosts {
		w := h.Spec.Components.Worker
		if w == nil {
			continue // not a worker: not even a candidate
		}
		reason := filter(silo, h, w, used[h.Name], needMem, runtimeCount[h.Name+"\x00"+silo.Spec.Runtime])
		if pin != "" && h.Name != pin {
			reason = "its local volumes' data is on " + pin
		}
		if reason == "" {
			reason = netFilter(silo, h, placed, env)
			if w, ok := missingAddress(silo, h); ok && reason != "" {
				noAddress = append(noAddress, w)
			}
		}
		if reason == "" {
			reason = excludedBy(limits, h)
		}
		if reason == "" {
			reason = classFilter(silo, h, env.Classes)
		}
		if reason != "" {
			d.Excluded[h.Name] = reason
			continue
		}
		allocMem, _ := v1.ParseBytes(h.Status.Allocatable.Memory)
		fits = append(fits, candidate{
			name:     h.Name,
			prefer:   !untoleratedTaint(silo, w.Taints, v1.PreferNoSchedule),
			siblings: spread(h),
			freeMem:  allocMem - used[h.Name].mem - needMem,
		})
	}
	if len(fits) == 0 {
		d.Reason = noWorkerWith(silo, noAddress, len(d.Excluded))
		if d.Reason == "" {
			d.Reason = noWorkerLabelled(silo, d.Excluded)
		}
		return d, nil
	}
	sort.Slice(fits, func(i, j int) bool {
		a, b := fits[i], fits[j]
		if a.prefer != b.prefer {
			return a.prefer
		}
		if a.siblings != b.siblings {
			return a.siblings < b.siblings
		}
		if a.freeMem != b.freeMem {
			return a.freeMem > b.freeMem
		}
		return a.name < b.name
	})
	d.Host = fits[0].name
	return d, nil
}

func filter(silo *v1.Silo, h *v1.Host, w *v1.WorkerSpec, u usage, needMem int64, ofRuntime int) string {
	if !meta.IsTrue(h.Status.Conditions, "Ready") {
		return "host not Ready"
	}
	if rs, ok := h.Status.Runtimes[silo.Spec.Runtime]; !ok || rs.State != "Ready" {
		installed := false
		for _, r := range w.Runtimes {
			installed = installed || r.Name == silo.Spec.Runtime
		}
		if !installed {
			return "runtime " + silo.Spec.Runtime + " not installed"
		}
		return "runtime " + silo.Spec.Runtime + " not Ready"
	}
	if h.Spec.Unschedulable {
		return "host is cordoned (draining)"
	}
	if max := h.Status.Runtimes[silo.Spec.Runtime].MaxSilos; max > 0 && ofRuntime >= max {
		return fmt.Sprintf("runtime %s runs at most %d silos on a host (%d placed here)", silo.Spec.Runtime, max, ofRuntime)
	}
	if r := silo.Spec.Placement.Region; r != "" && h.Spec.Region != r {
		return fmt.Sprintf("in region %s, not %s", dashed(h.Spec.Region), r)
	}
	if z := silo.Spec.Placement.Zone; z != "" && h.Spec.Zone != z {
		return fmt.Sprintf("in zone %s, not %s", dashed(h.Spec.Zone), z)
	}
	if miss, _ := selectorMiss(silo.Spec.Placement.HostSelector, v1.HostLabels(h)); miss != "" {
		return selectorPrefix + miss
	}
	if untoleratedTaint(silo, w.Taints, v1.NoSchedule) {
		return "taint not tolerated"
	}
	allocMem, err := v1.ParseBytes(h.Status.Allocatable.Memory)
	if err != nil {
		return "allocatable memory unreadable"
	}
	needCPU, allocCPU := silo.Spec.Resources.Requested().CPU, int64(h.Status.Allocatable.CPU)*1000
	if allocCPU > 0 && u.cpu+needCPU > allocCPU {
		return fmt.Sprintf("not enough CPU (needs %s; %s of %s free)", v1.FormatCPU(needCPU), v1.FormatCPU(max(allocCPU-u.cpu, 0)), v1.FormatCPU(allocCPU))
	}
	if allocMem > 0 && u.mem+needMem > allocMem {
		return fmt.Sprintf("not enough memory (needs %s; %s of %s free)", v1.FormatBytes(needMem), v1.FormatBytes(max(allocMem-u.mem, 0)), v1.FormatBytes(allocMem))
	}
	return ""
}

// selectorPrefix starts a host's reason when its labels don't match the silo's hostSelector.
const selectorPrefix = "hostSelector: "

// selectorMiss is what of a hostSelector a worker's labels don't have ("" when they match), and
// the labels that would make it match (sorted, K=V):
//
//	lacks gpu=true and has disk=hdd, not ssd
func selectorMiss(selector, labels map[string]string) (miss string, fix []string) {
	keys := make([]string, 0, len(selector))
	for k := range selector {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		want := selector[k]
		got, ok := labels[k]
		switch {
		case !ok:
			parts = append(parts, "lacks "+k+"="+want)
		case got != want:
			parts = append(parts, "has "+k+"="+got+", not "+want)
		default:
			continue
		}
		fix = append(fix, k+"="+want)
	}
	return strings.Join(parts, " and "), fix
}

// SelectorLabels is a hostSelector as people read it: its labels, sorted (gpu=true, site=lan).
func SelectorLabels(selector map[string]string) string {
	_, all := selectorMiss(selector, nil)
	return strings.Join(all, ", ")
}

// noWorkerLabelled is the reason when the hostSelector alone ruled out every worker ("" otherwise):
// the silo waits for a worker with the labels, and the message says how to give one them.
func noWorkerLabelled(silo *v1.Silo, excluded map[string]string) string {
	if len(excluded) == 0 {
		return ""
	}
	names := make([]string, 0, len(excluded))
	for h, why := range excluded {
		if !strings.HasPrefix(why, selectorPrefix) {
			return ""
		}
		names = append(names, h)
	}
	sort.Strings(names)
	each := make([]string, 0, len(names))
	for _, h := range names {
		each = append(each, h+" "+strings.TrimPrefix(excluded[h], selectorPrefix))
	}
	sel := silo.Spec.Placement.HostSelector
	_, all := selectorMiss(sel, nil)
	return fmt.Sprintf("no worker has the labels its hostSelector asks for (%s): %s. %s or change spec.placement.hostSelector: it goes ahead once one matches",
		SelectorLabels(sel), strings.Join(each, "; "), LabelFix("HOST", all, "Label a worker"))
}

// LabelFix says how a worker gets the labels fix (KEY=VALUE each): kvo label for people's
// labels; a kevaso.com/ one follows the host itself (its region or zone, set by kvoadm), so it
// says that instead. verb starts the kvo label part ("Label a worker", "label it").
func LabelFix(host string, fix []string, verb string) string {
	var own, system []string
	for _, kv := range fix {
		if v1.IsSystemLabel(kv) {
			system = append(system, kv)
		} else {
			own = append(own, kv)
		}
	}
	var parts []string
	if len(own) > 0 {
		parts = append(parts, fmt.Sprintf("%s (kvo label host %s %s)", verb, host, strings.Join(own, " ")))
	}
	if len(system) > 0 {
		parts = append(parts, fmt.Sprintf("%s follow the host itself (kvoadm sets its region and zone: kvoadm worker install --region, --zone)", strings.Join(system, ", ")))
	}
	return strings.Join(parts, "; ")
}

// noWorkerWith is the reason when every one of the excluded hosts lacked the address a host port
// asks for (the same one), "" otherwise: no worker has it, and the silo waits for one that does.
func noWorkerWith(silo *v1.Silo, missing []HostPort, excluded int) string {
	if excluded == 0 || len(missing) != excluded {
		return ""
	}
	w := missing[0]
	for _, m := range missing {
		if m.Network != w.Network {
			return ""
		}
	}
	what := "worker"
	if silo.Spec.Runtime == v1.RuntimeTart {
		what = "Mac"
		if w.Network == v1.NetworkExternal {
			return fmt.Sprintf("no Mac with a public IP, which port %d/%s asks for (worker: external): it goes ahead once one has one", w.Port, w.Proto)
		}
	}
	return fmt.Sprintf("no %s with an %s IP, which port %d/%s asks for (worker: %s): it goes ahead once one has one", what, w.Network, w.Port, w.Proto, w.Network)
}

// classFilter: a plugin's class needs one of the plugin's machines, and volumes that already exist
// keep the silo in their region.
func classFilter(silo *v1.Silo, h *v1.Host, classes map[string]Class) string {
	var used []string
	for _, v := range v1.PluginVolumes(silo) {
		used = append(used, v.Class)
	}
	for _, name := range used {
		c, ok := classes[name]
		if !ok {
			return "class " + name + ": no provider serves it (is there a StorageClass of that name, and has its Provider registered? kvo get provider)"
		}
		if c.OwnHostsOnly && (h.Status.Provider == nil || h.Status.Provider.Name != c.Plugin) {
			return "class " + name + " needs a " + c.Plugin + " machine"
		}
		if c.Mount && !slices.Contains(h.Status.MountDrivers, c.Driver) {
			return "class " + name + " needs the " + c.Plugin + " provider's node side on the host"
		}
	}
	for _, v := range silo.Status.Volumes {
		if v.Region != "" && (h.Status.Provider == nil || h.Status.Provider.Region != v.Region) {
			return fmt.Sprintf("volume %s is in region %s", v.Name, v.Region)
		}
	}
	return ""
}

// spreadCounts returns, per host, how many of the silos the silo is spread from (placement.spread:
// same namespace, selected by its labels) are already in that host's domain (the host, its zone or
// its region).
func spreadCounts(silo *v1.Silo, hosts []*v1.Host, placed []*v1.Silo) func(*v1.Host) int {
	sp := silo.Spec.Placement.Spread
	if sp == nil {
		return func(*v1.Host) int { return 0 }
	}
	domain := func(h *v1.Host) string {
		switch sp.By {
		case "zone":
			return h.Spec.Region + "/" + h.Spec.Zone
		case "region":
			return h.Spec.Region
		}
		return h.Name
	}
	byName := map[string]*v1.Host{}
	for _, h := range hosts {
		byName[h.Name] = h
	}
	counts := map[string]int{}
	for _, s := range placed {
		if s.Namespace != silo.Namespace || s.Name == silo.Name || s.Status.Host == "" || s.DeletionTimestamp != nil || !v1.Selects(sp.Selector, s.Labels) {
			continue
		}
		if h, ok := byName[s.Status.Host]; ok {
			counts[domain(h)]++
		}
	}
	return func(h *v1.Host) int { return counts[domain(h)] }
}

func untoleratedTaint(silo *v1.Silo, taints []v1.Taint, effect v1.TaintEffect) bool {
	for _, t := range taints {
		if t.Effect != effect {
			continue
		}
		tolerated := false
		for _, tol := range silo.Spec.Tolerations {
			if tol.Tolerates(t) {
				tolerated = true
				break
			}
		}
		if !tolerated {
			return true
		}
	}
	return false
}

func dashed(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
