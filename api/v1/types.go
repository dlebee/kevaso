// Package v1 holds the kevaso/v1 kinds. M1 has the first three: Namespace, Host and Silo, with only
// the fields the next milestones use; more fields and kinds arrive milestone by milestone.
package v1

import (
	"fmt"
	"regexp"
	"sort"
	"time"

	"kevaso.com/core/api/meta"
)

// APIVersion of every built-in kind.
const APIVersion = "kevaso/v1"

// Scope says whether a kind lives in a namespace.
type Scope string

const (
	Namespaced Scope = "Namespaced"
	Cluster    Scope = "Cluster"
)

// ── Namespace ────────────────────────────────────────────────────────────────

// Namespace is the boundary for secrets, network, quotas and access. Cluster-scoped.
type Namespace struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Status          NamespaceStatus `json:"status,omitempty"`
}

// NamespaceStatus says whether the namespace is being deleted.
type NamespaceStatus struct {
	Phase string `json:"phase,omitempty"` // Active | Terminating
}

// ── Host ─────────────────────────────────────────────────────────────────────

// Host is a machine you brought and the components installed on it. Cluster-scoped.
type Host struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            HostSpec   `json:"spec"`
	Status          HostStatus `json:"status,omitempty"`
}

// HostSpec is what the operator declares.
type HostSpec struct {
	// InternalIP is the machine's address on its own network; ExternalIP its address reachable
	// from outside that network (design §7.0). The operator says which is which: at least one.
	// With no internalIP, a provider's private address (status.provider.privateAddress) is its
	// internal IP.
	InternalIP string `json:"internalIP,omitempty"`
	ExternalIP string `json:"externalIP,omitempty"`
	// ExternalIPv6 is its global IPv6 address, if it has one (detected like externalIP, or set):
	// IPv6 at the edge only, the mesh stays IPv4. Without it the host is IPv4 only (not an error).
	ExternalIPv6 string         `json:"externalIPv6,omitempty"`
	Components   HostComponents `json:"components"`
	// Region and Zone say where the machine is (design §3.4): shown everywhere, used for placement.
	Region string `json:"region,omitempty"`
	Zone   string `json:"zone,omitempty"`
	// Unschedulable: no new silos land here (kvoadm host drain sets it; silos already here stay
	// unless drain moves them).
	Unschedulable bool `json:"unschedulable,omitempty"`
	// Network: how the mesh reaches this machine.
	Network HostNetwork `json:"network,omitempty"`
	// Addresses are the machine's named extra addresses (besides externalIP and internalIP, its
	// main ones): an IP of type Host reserves one by name. Names are unique in the cluster; who
	// may reserve them is a permission (roles). kvoadm host addresses HOST add NAME ADDRESS.
	Addresses []HostAddress `json:"addresses,omitempty"`
	// Firewall is Kevaso's host firewall on this host (ADR 0015): on when absent; ports and
	// interfaces it lets in (allow, trust). Off is possible, never recommended (HostFirewall).
	Firewall *HostFirewall `json:"firewall,omitempty"`
}

// HostAddress is one of a host's named extra addresses.
type HostAddress struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`    // external | internal
	Address string `json:"address"` // one address, IPv4 or IPv6
}

// Family is the address's family (IPv4 or IPv6; "" if it isn't an address).
func (a HostAddress) Family() string { return FamilyOf(a.Address) }

// Address is the host's extra address named name (ok false: it has none of that name).
func (h *Host) Address(name string) (HostAddress, bool) {
	for _, a := range h.Spec.Addresses {
		if a.Name == name {
			return a, true
		}
	}
	return HostAddress{}, false
}

// HostNetwork is what the mesh needs to know about a machine's reachability (design §7).
type HostNetwork struct {
	// BehindNAT: nothing unsolicited reaches this machine (a box at home). It dials out to public
	// hosts; to other NAT'd hosts it goes through a relay, end-to-end encrypted.
	BehindNAT bool `json:"behindNAT,omitempty"`
	// ListenPort is the WireGuard port on the host's reach address (Reach: default 51820), for
	// hosts not behind NAT.
	ListenPort int `json:"listenPort,omitempty"`
	// DNS: the networks (internal, external) this host also answers Kevaso's names on, at its
	// address there on port 53, besides its silos and the mesh. Off unless listed: an external
	// listener answers anyone who can reach it (external names only, nothing forwarded).
	DNS []string `json:"dns,omitempty"`
}

// HostComponents are installed explicitly; there's no hidden all-in-one mode.
type HostComponents struct {
	ControlPlane *ControlPlaneSpec `json:"controlPlane,omitempty"`
	Worker       *WorkerSpec       `json:"worker,omitempty"`
}

// ControlPlaneSpec configures the control-plane component.
type ControlPlaneSpec struct {
	StateOnly bool `json:"stateOnly,omitempty"` // a light system node: store member only
	// HoldAsLearner keeps the host's store member a learner (no vote): the member controller
	// doesn't promote it while this is true. kvoadm system install and system add set it on
	// every host they join, and clear it on one host after the other once all have joined, so a
	// cluster that grows by two hosts is at an even number of voters for as short a time as it
	// can be. A command that stops half-way leaves its hosts learners until it's run again.
	HoldAsLearner bool `json:"holdAsLearner,omitempty"`
}

// WorkerSpec is what a worker offers and what it repels. Its labels are the Host's own
// (metadata.labels).
type WorkerSpec struct {
	Runtimes []RuntimeSpec `json:"runtimes,omitempty"`
	Taints   []Taint       `json:"taints,omitempty"`
}

// RuntimeSpec is one runtime installed on a worker, with its options.
type RuntimeSpec struct {
	Name    string            `json:"name"` // cloud-hypervisor | openshell | docker | podman | openshell-container | tart
	Options map[string]string `json:"options,omitempty"`
}

// TaintEffect is what a taint does to silos that don't tolerate it. There's no NoExecute: silos are
// stateful, so a taint never evicts a running one.
type TaintEffect string

const (
	NoSchedule       TaintEffect = "NoSchedule"
	PreferNoSchedule TaintEffect = "PreferNoSchedule"
)

// Taint keeps silos away from a worker unless they tolerate it.
type Taint struct {
	Key    string      `json:"key"`
	Value  string      `json:"value,omitempty"`
	Effect TaintEffect `json:"effect"`
}

// HostStatus is what the host's agent reports.
type HostStatus struct {
	Conditions []meta.Condition `json:"conditions,omitempty"`
	// LastHeartbeat is when the host's agent last reported; host-loss detection (M5) reads it.
	LastHeartbeat *time.Time               `json:"lastHeartbeat,omitempty"`
	Runtimes      map[string]RuntimeStatus `json:"runtimes,omitempty"`
	// Allocatable is what the worker offers to silos (after what the host itself needs).
	Allocatable HostResources `json:"allocatable,omitempty"`
	// Network is the host's place on the mesh: its index and addresses (assigned by the control
	// plane) and its WireGuard public keys (published by the host; private keys never leave it).
	Network NetworkStatus `json:"network,omitempty"`
	// Provider is what a provider knows about this machine, if it's one of its own (a Linode,
	// KHI): the provider's classes (volumes, load balancers) only reach such hosts.
	Provider *HostProvider `json:"provider,omitempty"`
	// MountDrivers are the storage drivers whose provider's node side runs on this host, as
	// PROVIDER/DRIVER (reach mount, e.g. juicefs/juicefs): only such hosts can take a silo with a
	// volume of a StorageClass that names one.
	MountDrivers []string `json:"mountDrivers,omitempty"`
	// Version is the kevasod version reporting (kvoadm upgrade reads it; ADR 0006 has the skew rule).
	Version string `json:"version,omitempty"`
	// OS and Arch are the host's system and CPU as its kevasod reports them (GOOS / GOARCH, e.g.
	// linux / amd64): a Provider's controller side is placed only on a host it has a binary for.
	OS   string `json:"os,omitempty"`
	Arch string `json:"arch,omitempty"`
	// ControlPlane is what a system node reports about its control-plane component.
	ControlPlane *ControlPlaneStatus `json:"controlPlane,omitempty"`
	// Copies is this host's inventory of the silos it holds, for the history it names. The
	// control plane settles a restored history only from inventories that name that history.
	Copies *HostCopies `json:"copies,omitempty"`
	// LocalVolumes are the local Volumes whose data this host holds, as its agent last said (nil:
	// not said yet): a Volume being deleted goes once its host no longer lists it, and a restored
	// one is confirmed, or found lost, by its host's list in the restored history.
	LocalVolumes *HostLocalVolumes `json:"localVolumes,omitempty"`
}

// ControlPlaneStatus is a system node's control-plane component as it reports itself (APIURL,
// Store, PeerURL) and as the controllers' leader sees it (Member, Leader).
type ControlPlaneStatus struct {
	APIURL  string `json:"apiURL,omitempty"`  // where its API serves; empty on a light (state-only) node
	Store   string `json:"store,omitempty"`   // sqlite | etcd
	PeerURL string `json:"peerURL,omitempty"` // its etcd member's peer URL; empty: no peer listener
	Member  string `json:"member,omitempty"`  // voter | learner | "" (not a store member)
	Leader  bool   `json:"leader,omitempty"`  // runs the controllers and the scheduler now
	// DNSSuffix is the cluster's names' last label (kevasod control-plane --dns-suffix; empty:
	// kevaso). Every host answers names with the one its system nodes say.
	DNSSuffix string `json:"dnsSuffix,omitempty"`
}

// ClusterSuffix is the names' suffix the cluster's system nodes publish (the default if none does).
func ClusterSuffix(hosts []*Host) string {
	for _, h := range hosts {
		if cp := h.Status.ControlPlane; cp != nil && cp.DNSSuffix != "" {
			return cp.DNSSuffix
		}
	}
	return DefaultSuffix
}

// Internal is the host's internal IP: spec.internalIP, or else its provider's private address.
func (h *Host) Internal() string {
	if h.Spec.InternalIP != "" {
		return h.Spec.InternalIP
	}
	if h.Status.Provider != nil {
		return h.Status.Provider.PrivateAddress
	}
	return ""
}

// External is the host's external IP ("" if it has none).
func (h *Host) External() string { return h.Spec.ExternalIP }

// ExternalIPv6 is the host's global IPv6 address ("" if it has none: IPv4 only):
// spec.externalIPv6 when it is set, else the one its worker found (status.network.externalIPv6).
func (h *Host) ExternalIPv6() string {
	if h.Spec.ExternalIPv6 != "" {
		return h.Spec.ExternalIPv6
	}
	return h.Status.Network.ExternalIPv6
}

// Reach is where other hosts reach this one (the mesh's WireGuard endpoint, the API and store
// peer URLs): its external IP if it has one, else its internal IP (ADR 0010).
func (h *Host) Reach() string {
	if h.Spec.ExternalIP != "" {
		return h.Spec.ExternalIP
	}
	return h.Internal()
}

// IPOn is the host's address on a network: internal or external ("" if it has none there).
func (h *Host) IPOn(network string) string {
	switch network {
	case NetworkInternal:
		return h.Internal()
	case NetworkExternal:
		return h.External()
	}
	return ""
}

// HostProvider is a machine as its provider sees it.
type HostProvider struct {
	Name           string `json:"name"`                     // the plugin, e.g. linode
	ID             string `json:"id"`                       // the provider's ID for the machine
	Region         string `json:"region"`                   // the provider's region, e.g. ca-central
	PrivateAddress string `json:"privateAddress,omitempty"` // its private address in the region
}

// NetworkStatus is a host's mesh identity.
type NetworkStatus struct {
	Index      int    `json:"index,omitempty"`      // 1…255, assigned once
	MeshIP     string `json:"meshIP,omitempty"`     // on kevaso0, e.g. 10.63.0.3
	SiloSubnet string `json:"siloSubnet,omitempty"` // its silos, e.g. 10.64.3.0/24
	// SiloSubnetIPv6 is its silos' private IPv6 /64, from the cluster's ULA /48 by the index
	// (e.g. fd12:3456:789a:3::/64). Not routed over the mesh: silos go out by NAT66.
	SiloSubnetIPv6 string `json:"siloSubnetIPv6,omitempty"`
	// ExternalIPv6 is the global IPv6 address the worker found on the host ("" when it has
	// none): the host's externalIPv6 while spec.externalIPv6 is empty. The worker's own report.
	ExternalIPv6   string `json:"externalIPv6,omitempty"`
	PublicKey      string `json:"publicKey,omitempty"`      // kevaso0's WireGuard key
	InnerIP        string `json:"innerIP,omitempty"`        // behind NAT: on the end-to-end tunnel kevaso1
	InnerPublicKey string `json:"innerPublicKey,omitempty"` // kevaso1's key
}

// RuntimeStatus is one installed runtime's state on a worker.
type RuntimeStatus struct {
	State   string `json:"state"` // Installing | Ready | Failed
	Version string `json:"version,omitempty"`
	Message string `json:"message,omitempty"` // the install step while Installing, the error if Failed
	// EnvOutsideEngine: env secrets reach this runtime's silos without the engine keeping their
	// values (containers through Kevaso's OCI runtime, ADR 0009 addendum).
	EnvOutsideEngine bool `json:"envOutsideEngine,omitempty"`
	// MaxSilos is how many silos of this runtime the host can run at once (0: no limit): a Mac
	// runs two macOS guests (Apple's licence). The scheduler places no more than that here.
	MaxSilos int `json:"maxSilos,omitempty"`
}

// ── Silo ─────────────────────────────────────────────────────────────────────

// Silo is one isolated, stateful machine. Namespaced.
type Silo struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            SiloSpec   `json:"spec"`
	Status          SiloStatus `json:"status,omitempty"`
}

// SiloSpec is what the user declares.
type SiloSpec struct {
	Runtime string `json:"runtime"`
	// What the silo starts from (design §0.2), in a block named for what the image is: Container
	// for docker, podman and both OpenShell runtimes (an OCI image), VM for cloud-hypervisor (a
	// virtual machine's disk). Exactly the one its runtime takes.
	Container   *ContainerSource `json:"container,omitempty"`
	VM          *VMSource        `json:"vm,omitempty"`
	Resources   Resources        `json:"resources,omitempty"`
	Disk        Disk             `json:"disk,omitempty"`
	Placement   Placement        `json:"placement,omitempty"`
	Tolerations []Toleration     `json:"tolerations,omitempty"`
	Init        *Init            `json:"init,omitempty"`
	// Daemons and Upkeep keep the inside in its desired state after init (design §0.5).
	Daemons []Daemon `json:"daemons,omitempty"`
	Upkeep  []Upkeep `json:"upkeep,omitempty"`
	// Panes lets the silo report its UX status to clients that ask (design §10.1). Off by default.
	Panes *PaneConfig `json:"panes,omitempty"`
	// Availability says what happens when the silo's host is lost (design §0.3).
	Availability Availability `json:"availability,omitempty"`
	// Ports are what the silo declares (design §7.0); Services are what make some of them
	// reachable, each one way in (Internal, HostPort, LoadBalancer). Without a service nothing is
	// reachable and the silo has no name.
	Ports    []SiloPort    `json:"ports,omitempty"`
	Services []SiloService `json:"services,omitempty"`
	Network  SiloNetwork   `json:"network,omitempty"`
	// Env, EnvFrom and Secrets are the secrets the silo uses and how each reaches it (design §8.5,
	// silosecrets.go): a variable from one key, a variable per key, or a file, a file read once,
	// the local endpoint (broker) or signatures (sign). Each needs a ServiceAccount with use on
	// the secret. What the silo may reach outside is EgressPolicy's (egresspolicy.go).
	Env     []EnvVar        `json:"env,omitempty"`
	EnvFrom []EnvFromSource `json:"envFrom,omitempty"`
	Secrets []SiloSecret    `json:"secrets,omitempty"`
	// Protected: a SiloSet's scale-in never removes this instance (kvo protect silo NAME).
	Protected bool `json:"protected,omitempty"`
	// ServiceAccount is the ServiceAccount (in this namespace) the silo runs as: its identity,
	// and its imagePullSecrets. None named: none (there is no implicit default).
	ServiceAccount string `json:"serviceAccount,omitempty"`
	// OpenShellPolicies are the OpenShellPolicy objects (in this namespace) added to an openshell
	// or openshell-container silo's policy, in order. Any other runtime naming one is refused.
	OpenShellPolicies []string `json:"openshellPolicies,omitempty"`
	// Volumes are extra storage, kept across stops and restarts; on containers they're what
	// persists (design §6).
	Volumes []Volume `json:"volumes,omitempty"`
	// Exclusive: at most one copy of this silo may ever run (validators, single-writer things,
	// design §0.4). It forces StopFirst updates and forbids automatic failover (onHostLoss: Wait).
	Exclusive bool `json:"exclusive,omitempty"`
	// Update says how a change that needs a fresh copy (a new image, a reset) is applied.
	Update *UpdatePolicy `json:"update,omitempty"`
	// Probes say what started, ready and alive mean beyond running (design §0.6). None: the silo
	// is Ready as soon as it runs. Until readiness passes it isn't Ready, so a rolling update
	// waits, and a service with routeWhen: ready gets no traffic.
	Probes *Probes `json:"probes,omitempty"`
	// Reset, set to a new value, puts the silo back onto its image (`kvo reset silo`): a fresh disk
	// (or container) from the image, the same name, address and volumes. kvo sets the time, so
	// each kvo reset is a new request. A value the silo already had applied (one of its last
	// ResetsKept, status.image.reset and resets) asks for nothing: an old manifest applied again,
	// or the field put back after its reset ran, wipes nothing. "" never resets.
	Reset string `json:"reset,omitempty"`
	// Restart, when it changes, restarts the silo where it is (`kvo restart silo`): the same disk
	// or container and its volumes, stopped and started through its host's start path (its
	// guest's volumes mounted again, a grown local claim finished). Any new value will do; kvo
	// sets the time. A fresh copy (its first start, a reset, landing after a move) counts as one.
	Restart string `json:"restart,omitempty"`
}

// Update strategies (design §0.4).
const (
	StopFirst  = "StopFirst"  // stop the old copy completely, then start the new one: never two
	StartFirst = "StartFirst" // start the new one, switch to it when ready, then stop the old one
)

// UpdatePolicy is how a silo is moved onto a new image.
type UpdatePolicy struct {
	// Strategy: StopFirst (the default). StartFirst on a single silo needs its disk cloned, which
	// comes with moves (M14); in a SiloSet it means starting extra instances first (maxSurge).
	Strategy string `json:"strategy,omitempty"`
}

// Volume is a silo's extra storage. A volume is kept data, with no flag to say otherwise (design
// §0.3): onHostLoss: Recreate (and kvo move --recreate) is refused while the silo has a host-local
// volume, since a fresh copy elsewhere would leave it behind. Disposable data (a cache, scratch
// space) lives on the silo's own disk instead; volumes on a class that travels follow the silo.
//
// Every volume is a claim's (Claim: a VolumeClaim in the silo's namespace, made first): its data
// is the claim's Volume's, and outlives the silo. The API server fills Class and Size from the
// claim on every write, so whatever reads a silo sees them.
type Volume struct {
	Name      string `json:"name"`
	Claim     string `json:"claim"`           // a VolumeClaim in the silo's namespace
	Class     string `json:"class,omitempty"` // from the claim
	Size      string `json:"size,omitempty"`  // from the claim (on container runtimes: not enforced yet)
	MountPath string `json:"mountPath"`
}

// Availability is the silo's answer to losing its host.
type Availability struct {
	// OnHostLoss: Wait (default: stay, down until the host is back), Recreate (a fresh instance from
	// the image on another host; data on host-local disks is lost, by declaration), or Move (with its
	// data; needs every disk on a movable storage class).
	OnHostLoss string `json:"onHostLoss,omitempty"`
	// OnControlPlaneLoss (design §0.7): Continue (default, also when empty: a worker that can't
	// reach the control plane changes nothing) or Stop (the worker stops this silo once it has
	// been cut off from the control plane for After). This is the ONLY thing that makes a worker
	// stop a silo on its own: not onHostLoss, not exclusive, not a storage class. With Stop, the
	// control plane never starts the silo elsewhere by itself; a person moves it (kvo move
	// --confirm-fenced, per onHostLoss). Plan for the host not coming back: a silo's own disk is lost
	// with its host, and what must survive belongs on a volume of a class that travels. If the host
	// does come back, it starts the silo there again when nobody moved it, and deletes its copy when
	// someone did.
	OnControlPlaneLoss string `json:"onControlPlaneLoss,omitempty"`
	// After is how long the worker waits (cut off) before stopping the silo: a duration, only
	// with onControlPlaneLoss: Stop; default 2m, at least 30s, at most 24h.
	After string `json:"after,omitempty"`
}

// OnControlPlaneLoss values.
const (
	OnControlPlaneLossContinue = "Continue"
	OnControlPlaneLossStop     = "Stop"
)

// Bounds of availability.after, and its default with Stop.
const (
	DefaultStopAfter = 2 * time.Minute
	MinStopAfter     = 30 * time.Second
	MaxStopAfter     = 24 * time.Hour
)

// StopsOnControlPlaneLoss reports whether the silo asks to be stopped by its worker when the
// host loses the control plane (onControlPlaneLoss: Stop), and after how long (After, or
// DefaultStopAfter). With Continue or empty: false, 0. An unparsable After (admission refuses
// it) gives the default.
func (a Availability) StopsOnControlPlaneLoss() (bool, time.Duration) {
	if a.OnControlPlaneLoss != OnControlPlaneLossStop {
		return false, 0
	}
	if d, err := time.ParseDuration(a.After); err == nil && a.After != "" {
		return true, d
	}
	return true, DefaultStopAfter
}

// StopsOnControlPlaneLoss is Availability.StopsOnControlPlaneLoss of the silo's spec.
func (s *Silo) StopsOnControlPlaneLoss() (bool, time.Duration) {
	return s.Spec.Availability.StopsOnControlPlaneLoss()
}

// ControlPlaneLossProblems lists what is wrong with the two fields (empty when fine).
func (a Availability) ControlPlaneLossProblems() []string {
	switch a.OnControlPlaneLoss {
	case "", OnControlPlaneLossContinue:
		if a.After != "" {
			return []string{"availability.after goes with onControlPlaneLoss: Stop (Continue changes nothing, so there's nothing to wait for)"}
		}
	case OnControlPlaneLossStop:
		if a.After != "" {
			d, err := time.ParseDuration(a.After)
			if err != nil || d < MinStopAfter || d > MaxStopAfter {
				return []string{fmt.Sprintf("availability.after %q: want a duration from %s to %s (e.g. 2m)", a.After, MinStopAfter, MaxStopAfter)}
			}
		}
	default:
		return []string{"availability.onControlPlaneLoss must be Continue or Stop"}
	}
	return nil
}

// OnHostLoss policies.
const (
	OnHostLossWait     = "Wait"
	OnHostLossRecreate = "Recreate"
	OnHostLossMove     = "Move"
)

// Policy returns the silo's onHostLoss policy, Wait by default.
func (s *Silo) Policy() string {
	if s.Spec.Availability.OnHostLoss == "" {
		return OnHostLossWait
	}
	return s.Spec.Availability.OnHostLoss
}

// RestartDue reports whether spec.restart asks for a restart not yet applied (status.restarted).
func (s *Silo) RestartDue() bool { return s.Spec.Restart != "" && s.Spec.Restart != s.Status.Restarted }

// Disk is the silo's own disk.
type Disk struct {
	Class string `json:"class,omitempty"` // default: local
	Size  string `json:"size,omitempty"`  // e.g. 20Gi
}

// Init is the steps that run inside a silo before it's Ready (GitHub Actions-style).
type Init struct {
	When    string     `json:"when,omitempty"`    // firstBoot (default) | everyBoot
	Timeout string     `json:"timeout,omitempty"` // e.g. 15m
	Steps   []InitStep `json:"steps"`
}

// InitStep is one step: a script run as root, by a shell or any interpreter in the image.
type InitStep struct {
	Name  string `json:"name"`
	Shell string `json:"shell,omitempty"` // default: sh
	Run   string `json:"run"`
}

// StepStatus is how one init step went.
type StepStatus struct {
	Name     string `json:"name"`
	State    string `json:"state"` // Pending | Running | Done | Failed
	ExitCode *int   `json:"exitCode,omitempty"`
	Duration string `json:"duration,omitempty"`
}

// HostResources is what a worker offers silos: whole CPUs and memory (e.g. 63858Mi).
type HostResources struct {
	CPU    int    `json:"cpu,omitempty"`
	Memory string `json:"memory,omitempty"`
}

// Resources is what a silo asks for, as Kubernetes does: requests are what the scheduler reserves
// on a host, limits what the runtime holds the silo to.
//
// On a container runtime (docker, podman, openshell-container) both are optional: a limit alone is
// also the request, a request alone sets no limit, and neither is best effort (nothing reserved,
// nothing capped). A limit is never under its request. openshell-container's sandbox is made the
// size of its limits, its CPU limit rounded up to whole CPUs (OpenShell takes no fraction).
//
// A virtual machine (cloud-hypervisor, openshell, tart) is made the size it requests (CPU rounded
// up to whole vCPUs), and a VM with no CPU or memory request is refused: a VM needs a size. A CPU
// limit is refused. A memory limit is taken on cloud-hypervisor only (dynamic memory, research
// E071): the VM boots at its request, the scheduler reserves the request, and its host grows the
// guest up to the limit while it needs more and the host has room, and takes back what it doesn't
// use. OverRequestTTL, if set, restarts a VM that has used more than its request for longer than
// that, so it comes back at its request: a clean shutdown first, forced if the guest doesn't power
// off in time. Unset (the default), it is never restarted for its memory.
type Resources struct {
	Requests ResourceList `json:"requests,omitempty"`
	Limits   ResourceList `json:"limits,omitempty"`
	// OverRequestTTL is how long a VM may use more memory than it requests before it is restarted
	// (a Go duration: 30m, 2h). Only with limits.memory on cloud-hypervisor. Empty: never.
	OverRequestTTL string `json:"overRequestTTL,omitempty"`
}

// ResourceList is an amount of each resource. CPU is in CPUs, as Kubernetes writes it: 500m (half
// a CPU), 1, 2.5. Memory is in bytes: 512Mi, 4Gi. Empty: none said.
type ResourceList struct {
	CPU    Quantity `json:"cpu,omitempty"`
	Memory Quantity `json:"memory,omitempty"`
}

// Placement narrows where a silo may run.
type Placement struct {
	// HostSelector: only workers whose Host carries every one of these labels, with these
	// values: its metadata.labels (kvo label host, kvoadm worker install --label) and the kevaso.com/
	// ones Kevaso keeps from the host (kevaso.com/hostname, region, zone, provider). A host's
	// labels changing later never moves a silo that is placed: they count the next time it is
	// placed (a move, a failover, a drain).
	HostSelector map[string]string `json:"hostSelector,omitempty"`
	// Region and Zone: only hosts in this region or zone (the Host's spec.region, spec.zone).
	// The same as hostSelector kevaso.com/region or kevaso.com/zone, kept as fields of their own.
	Region string `json:"region,omitempty"`
	Zone   string `json:"zone,omitempty"`
	// Spread prefers hosts (or zones, regions) with fewer of the silos it selects: a SiloSet's
	// instances, kept apart where possible. A preference, never a reason to stay Pending.
	Spread *Spread `json:"spread,omitempty"`
}

var hostLabelPart = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._/-]{0,61}[A-Za-z0-9])?$`)

// HostLabelProblems is what's wrong with labels (kvo label, a Host's) or a hostSelector (field says which),
// sorted by key: each key and each value is 1 to 63 letters, digits, and - _ . / between them.
func HostLabelProblems(field string, labels map[string]string) []string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	const want = "1 to 63 letters and digits, with - _ . / between them (e.g. gpu=true, site=lan-1)"
	var errs []string
	for _, k := range keys {
		switch {
		case !hostLabelPart.MatchString(k):
			errs = append(errs, fmt.Sprintf("%s: key %q: want %s", field, k, want))
		case !hostLabelPart.MatchString(labels[k]):
			errs = append(errs, fmt.Sprintf("%s: %s has the value %q: want %s", field, k, labels[k], want))
		}
	}
	return errs
}

// Spread keeps silos apart.
type Spread struct {
	By       string            `json:"by"`       // host | zone | region
	Selector map[string]string `json:"selector"` // the silos to keep apart (labels, in the namespace)
}

// Toleration lets a silo land on a worker with a matching taint. An empty Effect tolerates both effects.
type Toleration struct {
	Key    string      `json:"key"`
	Value  string      `json:"value,omitempty"`
	Effect TaintEffect `json:"effect,omitempty"`
}

// Tolerates reports whether the toleration covers the taint.
func (t Toleration) Tolerates(taint Taint) bool {
	return t.Key == taint.Key && (t.Value == "" || t.Value == taint.Value) &&
		(t.Effect == "" || t.Effect == taint.Effect)
}

// SiloStatus is what controllers report.
type SiloStatus struct {
	Phase      string           `json:"phase,omitempty"` // Pending | Scheduled | Starting | Running | Failed
	Host       string           `json:"host,omitempty"`  // where the scheduler placed it
	Conditions []meta.Condition `json:"conditions,omitempty"`
	Init       []StepStatus     `json:"init,omitempty"`
	Daemons    []DaemonStatus   `json:"daemons,omitempty"`
	Upkeep     []UpkeepStatus   `json:"upkeep,omitempty"`
	SiloIP     string           `json:"siloIP,omitempty"` // the silo's own address in the cluster
	// SiloIPv6 is its IPv6 address in its host's siloSubnetIPv6, derived like siloIP (empty: its
	// host has no IPv6 subnet, or it isn't running). Edge traffic only: the mesh is IPv4.
	SiloIPv6 string            `json:"siloIPv6,omitempty"`
	Service  SiloServiceStatus `json:"service,omitempty"`
	// Volumes are its volumes from a provider's storage class: where each is and whether it's
	// attached and mounted.
	Volumes []VolumeStatus `json:"volumes,omitempty"`
	// Image is what the silo's source (container.image, vm.image or vm.disk) resolved to, and
	// what the silo runs now.
	Image *SiloImage `json:"image,omitempty"`
	// MovingFrom is the host a move is taking the silo away from (design §0.3): until that host
	// says it has stopped it and let go of its volumes, the new host starts nothing, so two copies
	// never run. Empty when no move is under way, or when the old host was lost and fenced.
	MovingFrom string `json:"movingFrom,omitempty"`
	// Movable says whether and where the silo can move, from its storage, its ways in and its
	// hostSelector (scheduler.Movable): "yes: any worker", "yes: workers labelled K=V",
	// "yes: within PROVIDER/REGION (IP NAME)",
	// "no: pinned to HOST (why)", "not now: REASON". kvo describe silo prints it as Can move.
	Movable string `json:"movable,omitempty"`
	// Probes are its probes' states (design §0.6); Restarts what liveness onFailure: restart did.
	// StartedAt is when its workload last came up (running, init done): startup's deadline
	// counts from it, and every start begins the probes afresh.
	Probes    []ProbeStatus     `json:"probes,omitempty"`
	StartedAt *time.Time        `json:"startedAt,omitempty"`
	Restarts  *LivenessRestarts `json:"restarts,omitempty"`
	// Restarted is the spec.restart last applied here: a restart is due while they differ.
	Restarted string `json:"restarted,omitempty"`
	// Memory is a dynamic-memory VM's memory (limits.memory above its request), as its host last
	// set it. Nil for any other silo.
	Memory *SiloMemory `json:"memory,omitempty"`
	// Routing is whether its own service gets traffic now (routeWhen), and why not.
	Routing *Routing `json:"routing,omitempty"`
	// GuestHostKey is the guest SSH host key (an authorized_keys line) pinned by the host
	// that runs the silo. A disk that travels keeps that key; the next host trusts this
	// one instead of a key it saved the last time the silo was there.
	GuestHostKey string `json:"guestHostKey,omitempty"`
}

// SiloMemory is a dynamic-memory VM's memory (research E071): what its guest has now, between its
// request and its limit, and how long it has used more than its request.
type SiloMemory struct {
	// Size is the memory its guest has now (FormatBytes): its request at boot, grown while it
	// needs more and the host has room, taken back when it doesn't use it.
	Size string `json:"size,omitempty"`
	// Used is what its guest uses (MemTotal less MemAvailable, read in the guest), as last read.
	Used string `json:"used,omitempty"`
	// OverRequestSince is when it started using more than its request; nil while it uses less.
	// With overRequestTTL it is restarted once that has lasted the TTL.
	OverRequestSince *time.Time `json:"overRequestSince,omitempty"`
	// Restarts counts the restarts overRequestTTL made, the last one at LastRestart.
	Restarts    int        `json:"restarts,omitempty"`
	LastRestart *time.Time `json:"lastRestart,omitempty"`
}

// SiloImage is a silo's image: resolved by the control plane (a VMImage's version, an inline
// disk, or a registry reference as it is), run by the host's agent. Ref differing from Running
// means an update is due.
type SiloImage struct {
	From    string `json:"from"`              // what the spec said it starts from (SiloSpec.From)
	Ref     string `json:"ref"`               // what the runtime is given
	Running string `json:"running,omitempty"` // the ref the silo was created or last reset with
	Reset   string `json:"reset,omitempty"`   // the spec.reset last applied
	// Resets are the spec.reset values applied before Reset, oldest first: with Reset, at most
	// ResetsKept. A spec.reset among them is not a new request (ResetRequested).
	Resets []string `json:"resets,omitempty"`
	// Digest is what the host actually pulled for Running (registry images: sha256:…), so an
	// update shows even when a tag moved.
	Digest string `json:"digest,omitempty"`
}

// VolumeStatus is one provider volume of a silo. The control plane creates and attaches it (Handle,
// Region, AttachedTo, Device); the host's agent formats it once and mounts it (Mounted).
type VolumeStatus struct {
	Name  string `json:"name"`
	Class string `json:"class"`
	// Claim is the VolumeClaim whose Volume this is (empty: the silo's own root disk on a plugin
	// class). Its data is the Volume's: the silo only attaches and mounts it.
	Claim      string `json:"claim,omitempty"`
	Handle     string `json:"handle,omitempty"`     // the provider's ID
	Region     string `json:"region,omitempty"`     // where it is: the silo stays in this region
	AttachedTo string `json:"attachedTo,omitempty"` // the host it's attached to
	Device     string `json:"device,omitempty"`     // its path on that host
	Mounted    bool   `json:"mounted,omitempty"`
	// FilesystemSize is the size the host grew this volume's filesystem to (its claim grown, its
	// Volume's status.nodeExpansion): the agent says, once resize2fs is done.
	FilesystemSize string `json:"filesystemSize,omitempty"`
	Message        string `json:"message,omitempty"` // what's going on, or what went wrong
	// SizeBytes is the size the plugin was last given (asked again when spec's size grows).
	SizeBytes int64 `json:"sizeBytes,omitempty"`
	// SizeNotEnforced: the class can't hold the volume to its size (a folder with no quota): it can
	// fill whatever backs it.
	SizeNotEnforced bool `json:"sizeNotEnforced,omitempty"`
}
