package v1

import "kevaso.com/core/api/meta"

// Providers (tools-and-extensions, "Interfaces, drivers and providers"): a Provider is a set of
// drivers someone else ships, applied by a cluster admin. It says where each side's binary is (per
// OS and CPU, with its sha256), which drivers it brings, and its config and secret. kevasod on every
// matching host fetches the side, checks its sha256, runs it as a hardened systemd unit and
// registers what it serves (GetInfo); each host says how that went in a HostDaemon of its own. Core
// never runs provider code in its own process.

// Provider is a provider's drivers. Cluster-scoped; only cluster admins may write one.
type Provider struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            ProviderSpec   `json:"spec"`
	Status          ProviderStatus `json:"status,omitempty"`
}

// ProviderSpec is what a provider ships and where it runs.
type ProviderSpec struct {
	Version string `json:"version"`
	// Drivers are the interfaces the provider brings (khi, ksi, klbi, kai, kdi): a side that
	// serves one it didn't declare is refused.
	Drivers []string `json:"drivers"`
	// Config is handed to both sides as a file (config.json), not secret.
	Config map[string]string `json:"config,omitempty"`
	// SecretRef names a Secret in kevaso-system; only the controller side gets it, as systemd
	// credentials (one file per key), and is restarted when it changes.
	SecretRef *ClassSecretRef `json:"secretRef,omitempty"`
	// DevicePrefixes are where the provider's attached devices appear, under /dev/disk/by-id/: a
	// device its KSI driver names elsewhere is refused (K-038).
	DevicePrefixes []string      `json:"devicePrefixes,omitempty"`
	NodeSide       *ProviderSide `json:"nodeSide,omitempty"`
	ControllerSide *ProviderSide `json:"controllerSide,omitempty"`
}

// ProviderSide is one side's binary, where it runs and what it may do.
type ProviderSide struct {
	// Runtime is what the side runs in, required: process (a hardened systemd unit) or openshell
	// (an OpenShell sandbox on the host, so what it does is audited).
	Runtime string `json:"runtime"`
	// HostSelector picks the hosts by label; empty: every host (node side), or the placement's.
	HostSelector map[string]string `json:"hostSelector,omitempty"`
	Sources      []ProviderSource  `json:"sources"`
	// Needs are what the side's unit is granted beyond its hardened default: a cluster admin
	// applying the Provider grants them.
	Needs ProviderNeeds `json:"needs,omitempty"`
	// Placement is where a controller side runs (controller side only).
	Placement *ProviderPlacement `json:"placement,omitempty"`
}

// ProviderSource is a side's binary for one OS and CPU. kevasod refuses one whose sha256 differs,
// and says so in the Provider's status.
type ProviderSource struct {
	OS     string `json:"os"`   // linux | darwin
	Arch   string `json:"arch"` // amd64 | arm64
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// ProviderPlacement is where a controller side runs: on workers (the default; the leader reaches
// it through the worker's tunnel) or on the system nodes (the leader uses its own copy).
type ProviderPlacement struct {
	On           string            `json:"on,omitempty"` // workers | systemNodes
	HostSelector map[string]string `json:"hostSelector,omitempty"`
	Copies       int               `json:"copies,omitempty"` // default 1 (workers), every system node (systemNodes)
}

// Where a controller side runs.
const (
	PlacementWorkers     = "workers"
	PlacementSystemNodes = "systemNodes"
)

// ProviderNeeds is what a side's unit needs beyond the default: by default it runs as its own
// dynamic user with no capabilities, no devices, a read-only system and a mount namespace of its own.
type ProviderNeeds struct {
	// Root: it runs as root (uid 0) instead of a dynamic user, e.g. to mount file systems.
	Root bool `json:"root,omitempty"`
	// Capabilities it keeps (everything else is dropped), e.g. CAP_SYS_ADMIN to mount.
	Capabilities []string `json:"capabilities,omitempty"`
	// Devices it opens (read-write), e.g. /dev/fuse; no other device is reachable.
	Devices []string `json:"devices,omitempty"`
	// HostMounts: the mounts it makes are the host's (kevasod, container runtimes and virtiofsd see
	// them), so it gets no mount namespace of its own, and none of the hardening that needs one.
	// Needs root.
	HostMounts bool `json:"hostMounts,omitempty"`
	// WritePaths are folders it writes; the rest of the system is read-only to it. Only the
	// provider's own folders (ProviderWritePaths): /var/lib, /var/cache or /var/log's
	// kevaso-provider-NAME, or /srv/NAME.
	WritePaths []string `json:"writePaths,omitempty"`
}

// ProviderStatus is how each host's sides are doing.
type ProviderStatus struct {
	// The summary the control plane keeps from the Provider's HostDaemons (one per side per host,
	// where the details are): how many of each side run, and the host whose controller side the
	// leader uses.
	Nodes       ProviderSideCount `json:"nodes,omitempty"`
	Controllers ProviderSideCount `json:"controllers,omitempty"`
	ActiveHost  string            `json:"activeHost,omitempty"`
	// DNS are the DNS provider names its registered controller side serves (KDI), as an
	// IngressClass's spec.dns.provider names them. The control plane writes it; a Provider an
	// IngressClass publishes through can't be deleted.
	DNS []string `json:"dns,omitempty"`
}

// ProviderSideCount is how many hosts run a side (Running), of how many should (Total).
type ProviderSideCount struct {
	Running int `json:"running"`
	Total   int `json:"total"`
}

// The sides.
const (
	SideNode       = "node"
	SideController = "controller"
)

// StorageClass is a kind of volume: it picks a provider's KSI driver and its parameters. A silo's
// volume names one (spec.volumes[].class, spec.disk.class). "local", the host's own disk, is built
// in: it needs no object, and one named local sets only its reclaimPolicy (no provider, no
// driver). Cluster-scoped.
type StorageClass struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            StorageClassSpec `json:"spec"`
}

// StorageClassSpec is the provider, its driver (a class its KSI side's GetInfo names) and the
// driver's parameters.
type StorageClassSpec struct {
	Provider string `json:"provider,omitempty"`
	Driver   string `json:"driver,omitempty"`
	// Parameters are the driver's, any JSON object it defines (nested values allowed). A secret is
	// never written in them: a value {secretRef: {name: NAME, key: KEY}}, anywhere, stands for the
	// key of a Secret in kevaso-system, which core puts in its place on each call to the driver.
	// Readers of the class see only the reference.
	Parameters ClassParameters `json:"parameters,omitempty"`
	// ReclaimPolicy is what happens to a volume's data when the volume is released (its silo is
	// deleted): Delete removes the data where it lives (the host's disk, the provider's volume or
	// bucket); Retain, the default, keeps it there. It is about declared volumes only: a silo's
	// own root disk is ephemeral and always goes with the silo.
	ReclaimPolicy string `json:"reclaimPolicy,omitempty"`
	// AllowVolumeExpansion lets a claim on this class ask for more: its spec.size may go up (never
	// down), and its Volume is grown (KSI ExpandVolume; a local one by its host). Default false.
	AllowVolumeExpansion bool `json:"allowVolumeExpansion,omitempty"`
}

// Reclaim policies (StorageClassSpec.ReclaimPolicy).
const (
	ReclaimDelete = "Delete"
	ReclaimRetain = "Retain"
)

// Reclaim is the class's reclaim policy: Retain unless it says Delete. A nil class (local with no
// object) is Retain.
func (c *StorageClass) Reclaim() string {
	if c != nil && c.Spec.ReclaimPolicy == ReclaimDelete {
		return ReclaimDelete
	}
	return ReclaimRetain
}

// ClassSecretRef names a Secret in kevaso-system (SystemNamespace).
type ClassSecretRef struct {
	Name string `json:"name"`
}
