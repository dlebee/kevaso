package v1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"kevaso.com/core/api/meta"
)

// VMImages, what silos start from, sets and standalone services (design §0.2, §0.4, §7.1).

// ── VMImage ──────────────────────────────────────────────────────────────────

// VMImage is a named bootable disk for virtual-machine silos (cloud-hypervisor) with immutable
// versions: `vm: { image: geth-node:v1 }`. Each version is a disk image, a URL and its SHA-256,
// which hosts check when they fetch it. A version never changes once added, so an instance on v1
// always boots the same disk; a new release is a new version. It's never required (vm.disk states
// a disk inline); it's for named versions, so a set rolls by changing one word. Container silos
// don't use it: their container.image is a registry reference (design §0.2). Namespaced.
type VMImage struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            VMImageSpec `json:"spec"`
}

// VMImageSpec lists the versions, oldest first: a reference without a version gets the last.
type VMImageSpec struct {
	Versions []VMImageVersion `json:"versions"`
}

// VMImageVersion is one immutable version: a bootable disk.
type VMImageVersion struct {
	Name string  `json:"name"`           // e.g. v1
	Disk *VMDisk `json:"disk,omitempty"` // required
}

// VMDisk is a bootable disk image, checked against its hash when a host fetches it.
type VMDisk struct {
	URL    string `json:"url"` // https://
	SHA256 string `json:"sha256"`
}

// DiskRef is how a disk image reaches the runtime: its URL with the hash it must have.
func DiskRef(d VMDisk) string { return d.URL + "#sha256=" + strings.ToLower(d.SHA256) }

// ContainerSource is a container silo's start: an OCI image from a registry, how it's pulled,
// and its main process.
type ContainerSource struct {
	// Image is a registry reference, used as it is (pin it by digest: a tag can move), or a
	// built-in OS image (ubuntu-24.04: a machine to exec into).
	Image string `json:"image"`
	// Pull says how it's pulled (a private registry's credential).
	Pull *ImagePull `json:"pull,omitempty"`
	// Command is the main process (default: the image's own; for ubuntu-24.04, which has none
	// that stays up, a process that sleeps).
	Command []string `json:"command,omitempty"`
}

// VMSource is a virtual-machine silo's start: a VMImage (NAME[:VERSION], or a built-in OS image),
// or a disk stated inline. Exactly one.
type VMSource struct {
	Image string  `json:"image,omitempty"`
	Disk  *VMDisk `json:"disk,omitempty"`
}

// From is what the silo starts from, as one string: its container image, its VM image name, or
// its inline disk (URL#sha256=…). status.image.from records it; "" when it says nothing.
func (s SiloSpec) From() string {
	switch {
	case s.Container != nil:
		return s.Container.Image
	case s.VM != nil && s.VM.Disk != nil:
		return DiskRef(*s.VM.Disk)
	case s.VM != nil:
		return s.VM.Image
	}
	return ""
}

// Pull is the container's pull settings (nil for none, or for a VM).
func (s SiloSpec) Pull() *ImagePull {
	if s.Container == nil {
		return nil
	}
	return s.Container.Pull
}

// Command is the container's main process (nil for a VM, or the image's own).
func (s SiloSpec) Command() []string {
	if s.Container == nil {
		return nil
	}
	return s.Container.Command
}

// SplitImage splits NAME[:VERSION]. A registry reference with a port ("host:5000/x") has a slash
// after the colon, so it's never split.
func SplitImage(ref string) (name, version string) {
	i := strings.LastIndex(ref, ":")
	if i < 0 || strings.Contains(ref[i:], "/") {
		return ref, ""
	}
	return ref[:i], ref[i+1:]
}

// ResolveImage turns what a silo starts from into what its runtime gets: a container image as it
// is; an inline disk as its URL and hash (fetched and checked like a VMImage version's); a VM
// image's version (or its newest) from the namespace's VMImages, or a built-in OS image.
func ResolveImage(spec SiloSpec, images []*VMImage) (string, error) {
	if spec.VM == nil || spec.VM.Disk != nil || spec.VM.Image == "" || BuiltinImage(spec.VM.Image) {
		return spec.From(), nil
	}
	name, version := SplitImage(spec.VM.Image)
	var img *VMImage
	for _, i := range images {
		if i.Name == name {
			img = i
		}
	}
	if img == nil {
		return "", fmt.Errorf("no VMImage %s in the namespace (vm.image is a VMImage name or a built-in OS image: %s; or say vm.disk inline)",
			name, strings.Join(BuiltinImages, ", "))
	}
	if len(img.Spec.Versions) == 0 {
		return "", fmt.Errorf("VMImage %s has no versions", name)
	}
	v := img.Spec.Versions[len(img.Spec.Versions)-1]
	if version != "" {
		found := false
		for _, x := range img.Spec.Versions {
			if x.Name == version {
				v, found = x, true
			}
		}
		if !found {
			return "", fmt.Errorf("VMImage %s has no version %s", name, version)
		}
	}
	if v.Disk == nil {
		return "", fmt.Errorf("VMImage %s:%s has no disk", name, v.Name)
	}
	return DiskRef(*v.Disk), nil
}

// ── SiloSet ──────────────────────────────────────────────────────────────────

// SiloSet is a VMSS-style set of stateful silos from one image (design §0.2): instances with
// stable names (NAME-0, NAME-1, …), each its own Silo, kept until scaled in or deleted. Nothing is
// killed to "heal": an instance is restarted in place on its disk; you decide when to reset it.
// Namespaced.
type SiloSet struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            SiloSetSpec   `json:"spec"`
	Status          SiloSetStatus `json:"status,omitempty"`
}

// SiloSetSpec is the set's shape.
type SiloSetSpec struct {
	// What every instance starts from is the template's container: or vm: block: a rollout is
	// a change there (container.image, vm.image, or vm.disk).
	Instances int `json:"instances"`
	// Standby: extra instances booted and kept idle, ready to hand out (warm pools for runs).
	// They carry kevaso.com/standby=true, so no Service selects them.
	Standby int `json:"standby,omitempty"`
	// Spread: keep instances on different hosts (zones, regions) where possible.
	Spread   string       `json:"spread,omitempty"` // host | zone | region
	Template SiloTemplate `json:"template"`
	// UpgradePolicy: Manual (default: a new image or template reaches new instances, and existing
	// ones when you reset them) or Rolling (instances are reset onto it, a few at a time).
	UpgradePolicy string        `json:"upgradePolicy,omitempty"`
	Update        SiloSetUpdate `json:"update,omitempty"`
	// ScaleInPolicy: NewestFirst (default) or OldestFirst. Protected instances are never removed.
	ScaleInPolicy string `json:"scaleInPolicy,omitempty"`
	// Reset, when it changes, resets every instance onto the current image, rolling
	// (`kvo reset siloset --rolling`), whatever the upgrade policy.
	Reset string `json:"reset,omitempty"`
	// Restart, when it changes, restarts every instance where it is, one at a time under the
	// set's limits (`kvo restart siloset --rolling`): each instance's spec.restart is set to it in
	// turn. It is not part of the revision: nothing is made afresh.
	Restart string `json:"restart,omitempty"`
	// IPs names the IPSet whose members the instances take by ordinal (instance N, member N),
	// where the template says own (hostPort: { own: true }, egress.source: { own: true }). Only
	// when the template uses own.
	IPs string `json:"ips,omitempty"`
	// VolumeClaimTemplates make one VolumeClaim per instance (Kubernetes' volumeClaimTemplates):
	// template NAME gives instance SILO the claim NAME-SILO, made before it starts, and a template
	// volume whose claim is NAME uses it. Claims stay when instances or the set go.
	VolumeClaimTemplates []VolumeClaimTemplate `json:"volumeClaimTemplates,omitempty"`
}

// VolumeClaimTemplate is a claim each instance gets its own copy of.
type VolumeClaimTemplate struct {
	Name string          `json:"name"`
	Spec VolumeClaimSpec `json:"spec"`
}

// InstanceClaim is the claim template name gives instance silo: NAME-SILO.
func InstanceClaim(template, silo string) string { return template + "-" + silo }

// SiloTemplate is each instance's Silo spec, plus its labels.
type SiloTemplate struct {
	Labels   map[string]string `json:"labels,omitempty"`
	SiloSpec                   // inline
}

// SiloSetUpdate is how a rollout goes. With exclusive instances it's always one at a time,
// stop-first (maxSurge 0): never two copies.
type SiloSetUpdate struct {
	// Strategy: StopFirst (default: take instances down to update them, maxUnavailable at a time)
	// or StartFirst (start maxSurge extra instances on the new image first, so the set never has
	// fewer ready instances than it asks for).
	Strategy       string `json:"strategy,omitempty"`
	MaxUnavailable *int   `json:"maxUnavailable,omitempty"` // default 1
	MaxSurge       *int   `json:"maxSurge,omitempty"`       // default 0 (StartFirst: 1)
}

// Upgrade and scale-in policies.
const (
	UpgradeManual  = "Manual"
	UpgradeRolling = "Rolling"
	NewestFirst    = "NewestFirst"
	OldestFirst    = "OldestFirst"
)

// Labels a set puts on its instances.
const (
	LabelSiloSet  = "kevaso.com/siloset"
	LabelRevision = "kevaso.com/revision"
	LabelStandby  = "kevaso.com/standby"
)

// SiloSetStatus is the set as its controller sees it.
type SiloSetStatus struct {
	ObservedGeneration int64            `json:"observedGeneration,omitempty"`
	Revision           string           `json:"revision,omitempty"` // of the current template and image
	Instances          int              `json:"instances"`          // that exist (standby included)
	Ready              int              `json:"ready"`
	Updated            int              `json:"updated"` // on the current revision
	Standby            int              `json:"standby,omitempty"`
	Conditions         []meta.Condition `json:"conditions,omitempty"`
}

// Limits returns the rollout's maxUnavailable and maxSurge, with their defaults.
func (s *SiloSet) Limits() (unavailable, surge int) {
	unavailable, surge = 1, 0
	if s.Spec.Update.Strategy == StartFirst {
		surge = 1
	}
	if p := s.Spec.Update.MaxUnavailable; p != nil {
		unavailable = *p
	}
	if p := s.Spec.Update.MaxSurge; p != nil {
		surge = *p
	}
	if s.Spec.Template.Exclusive {
		surge = 0
		if unavailable > 1 {
			unavailable = 1
		}
	}
	if unavailable < 1 && surge < 1 {
		unavailable = 1 // a rollout must be able to move
	}
	return unavailable, surge
}

// InstanceName is the name of the set's instance number i.
func InstanceName(set string, i int) string { return set + "-" + strconv.Itoa(i) }

// InstanceIndex is the number of one of set's instances (-1 if it isn't one).
func InstanceIndex(set, silo string) int {
	rest, ok := strings.CutPrefix(silo, set+"-")
	if !ok {
		return -1
	}
	i, err := strconv.Atoi(rest)
	if err != nil || i < 0 || strconv.Itoa(i) != rest {
		return -1
	}
	return i
}

// ── Service (standalone) ─────────────────────────────────────────────────────

// Service covers a group of silos (typically a SiloSet's instances) behind one virtual IP and
// name, NAME.NAMESPACE.kevaso (design §7.1). Its endpoints are the Ready silos its selector picks;
// every worker sends the virtual IP's ports to them (like kube-proxy). type LoadBalancer also puts
// a provider's balancer in front. HostPort is a single silo's (it arrives at the worker running
// it), so a Service never is one. Its metadata.annotations tune the balancer (the provider's,
// checked at apply). Single silos carry their own spec.services. Namespaced.
type Service struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            ServiceSpec   `json:"spec"`
	Status          ServiceStatus `json:"status,omitempty"`
}

// ServiceSpec is what the service selects and serves.
type ServiceSpec struct {
	// Silo is set on the Service Kevaso makes for one of a silo's services (spec.services): that
	// silo's name. Such a Service is the silo's, read-only to people, made, changed and deleted
	// with the silo; routing still comes from the silo itself, so nothing routes by it (the
	// service controller, workers, balancers and DNS skip it). It selects nothing. Empty: a
	// standalone Service.
	Silo     string            `json:"silo,omitempty"`
	Selector map[string]string `json:"selector,omitempty"`
	Ports    []ServicePortSpec `json:"ports"`
	Type     string            `json:"type,omitempty"` // Internal (default) | LoadBalancer; HostPort on a silo's
	// HostPort is where a silo's HostPort service arrives (as on the silo). Only on a silo's.
	HostPort *HostPortSource `json:"hostPort,omitempty"`
	// LoadBalancer is the provider whose balancer fronts it: required with type LoadBalancer,
	// refused otherwise.
	LoadBalancer *LoadBalancerSpec `json:"loadBalancer,omitempty"`
	// RouteWhen: ready (an endpoint only while its readiness probe passes) or running (as soon as
	// it runs). Required when it selects silos with a readiness probe (design §0.6).
	RouteWhen string `json:"routeWhen,omitempty"`
}

// ServicePortSpec is one port: Port on the cluster IP goes to the declared port TargetPort of
// each endpoint (spec.ports; default: the port named Name). Its protocol is TCP unless said; an
// endpoint whose declared port has the other one isn't sent this port.
type ServicePortSpec struct {
	Name       string `json:"name"`
	Port       int    `json:"port"`
	TargetPort string `json:"targetPort,omitempty"`
	Protocol   string `json:"protocol,omitempty"` // TCP (default) | UDP
}

// ServiceStatus is where the service is and who serves it.
type ServiceStatus struct {
	ClusterIP string `json:"clusterIP,omitempty"`
	Name      string `json:"name,omitempty"` // NAME.NAMESPACE.kevaso
	// Endpoints are the silos it sends to now (routed); Held the ones it selects but holds back,
	// each with why and since when (routeWhen: ready and not ready, say).
	Endpoints []ServiceEndpoint `json:"endpoints,omitempty"`
	Held      []ServiceEndpoint `json:"held,omitempty"`
	// For type LoadBalancer: its load-balancer address, the node port each port arrives on at the
	// endpoints' hosts, and where the load balancer's traffic comes from.
	LoadBalancerIP string `json:"loadBalancerIP,omitempty"`
	IP             string `json:"ip,omitempty"` // the kept IP LoadBalancerIP is (loadBalancer.ip)
	// LoadBalancerIPv6 is the balancer's IPv6 address, when it answers on IPv6 too.
	LoadBalancerIPv6 string           `json:"loadBalancerIPv6,omitempty"`
	NodePorts        []NodePort       `json:"nodePorts,omitempty"`
	SourceRanges     []string         `json:"sourceRanges,omitempty"`
	Conditions       []meta.Condition `json:"conditions,omitempty"`
}

// ServiceEndpoint is one silo behind a service, with each service port's target there.
type ServiceEndpoint struct {
	Silo   string     `json:"silo"`
	Host   string     `json:"host"`
	SiloIP string     `json:"siloIP"`
	Ports  []NodePort `json:"ports"` // Name: the service port, Port: the service's, NodePort: the silo's target
	// Reason and Since: why a held endpoint is held, and since when.
	Reason string     `json:"reason,omitempty"`
	Since  *time.Time `json:"since,omitempty"`
}

// TypeOrDefault is the service's type, Internal when it says none.
func (s ServiceSpec) TypeOrDefault() string {
	if s.Type == "" {
		return ServiceInternal
	}
	return s.Type
}

// LoadBalancerIP is the kept IP its balancer answers on ("" if it names none).
func (s ServiceSpec) LoadBalancerIP() string {
	if s.LoadBalancer == nil {
		return ""
	}
	return s.LoadBalancer.IP
}

// Selects reports whether a selector picks these labels (an empty selector picks nothing).
func Selects(selector, labels map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// TargetPort resolves a service port on one silo: the number of its declared port TargetPort
// (default: the port's own name), when its protocol matches (0 if it has none).
func TargetPort(p ServicePortSpec, s *Silo) int {
	t := p.TargetPort
	if t == "" {
		t = p.Name
	}
	d, ok := s.Spec.Declared(t)
	if !ok || d.Proto() != (SiloPort{Protocol: p.Protocol}).Proto() {
		return 0
	}
	return d.Port
}

// SortEndpoints orders endpoints by silo name (deterministic rules).
func SortEndpoints(eps []ServiceEndpoint) {
	sort.Slice(eps, func(i, j int) bool { return eps[i].Silo < eps[j].Silo })
}

// ServiceCIDR is where services' virtual IPs come from.
const ServiceCIDR = "10.65.0.0/16"

// Node ports: silos' own load balancers take theirs per host from NodePortMin…NodePortSiloMax;
// services take theirs cluster-wide above it, so the two never collide.
const NodePortSiloMax = 31999

// InstanceSpec is the Silo spec of each of the set's instances: the template, its spread, and its
// reset.
func (s *SiloSet) InstanceSpec() SiloSpec {
	spec := s.Spec.Template.SiloSpec
	// Its own copies of what it starts from: an instance never shares them with the template.
	if c := spec.Container; c != nil {
		cc := *c
		cc.Command = append([]string(nil), c.Command...)
		if c.Pull != nil {
			p := *c.Pull
			p.Secrets = append([]string(nil), c.Pull.Secrets...)
			cc.Pull = &p
		}
		spec.Container = &cc
	}
	if v := spec.VM; v != nil {
		vv := *v
		if v.Disk != nil {
			d := *v.Disk
			vv.Disk = &d
		}
		spec.VM = &vv
	}
	if s.Spec.Spread != "" {
		spec.Placement.Spread = &Spread{By: s.Spec.Spread, Selector: map[string]string{LabelSiloSet: s.Name}}
	}
	if s.Spec.Reset != "" {
		spec.Reset = s.Spec.Reset
	}
	spec.Services = cloneServices(spec.Services)
	return spec
}

// cloneServices copies services so an instance never shares them with the template.
func cloneServices(in []SiloService) []SiloService {
	if in == nil {
		return nil
	}
	out := make([]SiloService, len(in))
	for i, sv := range in {
		c := sv
		c.Ports = append([]ServicePort(nil), sv.Ports...)
		if sv.HostPort != nil {
			h := *sv.HostPort
			c.HostPort = &h
		}
		if sv.LoadBalancer != nil {
			l := *sv.LoadBalancer
			c.LoadBalancer = &l
		}
		if sv.Annotations != nil {
			c.Annotations = make(map[string]string, len(sv.Annotations))
			for k, v := range sv.Annotations {
				c.Annotations[k] = v
			}
		}
		out[i] = c
	}
	return out
}

// instanceServices names an instance's services: an unnamed one is the instance's own name, a
// named one INSTANCE-NAME, so no two instances share a name.
func instanceServices(in []SiloService, instance string) []SiloService {
	for i := range in {
		if in[i].Name != "" {
			in[i].Name = instance + "-" + in[i].Name
		}
	}
	return in
}

// Revision identifies the set's current instance spec and labels: instances on another revision
// are due an update.
func (s *SiloSet) Revision() string {
	b, _ := json.Marshal(struct {
		Spec   SiloSpec          `json:"spec"`
		Labels map[string]string `json:"labels"`
	}{s.InstanceSpec(), s.Spec.Template.Labels})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:5])
}

// Instance is the set's instance number i as it should be now.
func (s *SiloSet) Instance(i int, standby bool) *Silo {
	labels := map[string]string{}
	for k, v := range s.Spec.Template.Labels {
		labels[k] = v
	}
	labels[LabelSiloSet], labels[LabelRevision] = s.Name, s.Revision()
	if standby {
		labels[LabelStandby] = "true"
	}
	return &Silo{
		TypeMeta: meta.TypeMeta{APIVersion: APIVersion, Kind: "Silo"},
		ObjectMeta: meta.ObjectMeta{Name: InstanceName(s.Name, i), Namespace: s.Namespace, Labels: labels,
			OwnerReferences: []meta.OwnerReference{{APIVersion: APIVersion, Kind: "SiloSet", Name: s.Name, UID: s.UID, Controller: true}}},
		Spec: s.withRestart(s.instanceVolumes(instanceSpec(s.InstanceSpec(), InstanceName(s.Name, i)), InstanceName(s.Name, i))),
	}
}

// withRestart gives an instance the set's restart stamp, outside the revision: one made now
// starts afresh, so it has nothing to restart.
func (s *SiloSet) withRestart(spec SiloSpec) SiloSpec {
	spec.Restart = s.Spec.Restart
	return spec
}

// instanceVolumes points instance silo's volumes made from a claim template at its own claim
// (TEMPLATE-SILO), on its own copy of the list.
func (s *SiloSet) instanceVolumes(spec SiloSpec, silo string) SiloSpec {
	if len(s.Spec.VolumeClaimTemplates) == 0 {
		return spec
	}
	tpl := map[string]bool{}
	for _, ct := range s.Spec.VolumeClaimTemplates {
		tpl[ct.Name] = true
	}
	spec.Volumes = append([]Volume(nil), spec.Volumes...)
	for i, v := range spec.Volumes {
		if tpl[v.Claim] {
			spec.Volumes[i].Claim = InstanceClaim(v.Claim, silo)
		}
	}
	return spec
}

// InstanceClaims are the claims instance silo gets from the set's templates, as they should be
// made: they belong to nobody (they stay when the instance or the set goes, as in Kubernetes).
func (s *SiloSet) InstanceClaims(silo string) []*VolumeClaim {
	var out []*VolumeClaim
	for _, ct := range s.Spec.VolumeClaimTemplates {
		out = append(out, &VolumeClaim{TypeMeta: meta.TypeMeta{APIVersion: APIVersion, Kind: "VolumeClaim"},
			ObjectMeta: meta.ObjectMeta{Name: InstanceClaim(ct.Name, silo), Namespace: s.Namespace, Labels: map[string]string{LabelSiloSet: s.Name}},
			Spec:       ct.Spec})
	}
	return out
}

func instanceSpec(spec SiloSpec, name string) SiloSpec {
	spec.Services = instanceServices(spec.Services, name)
	return spec
}
