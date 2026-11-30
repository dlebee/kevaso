package v1

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"kevaso.com/core/api/meta"
)

// Storage (ADR 0013): a StorageClass is a named kind of volume, applied with kvo by a cluster
// admin. A silo's volume names one (spec.volumes[].class, spec.disk.class); "local", the host's
// own disk, is built in and has no object. Each volume of a class is a Volume object, made by the
// control plane, which whoever serves the class acts on: the workers' built-in JuiceFS driver for
// a juicefs class, the provider controller named by a block class's provisioner.

// The drivers a StorageClass can name.
const (
	StorageDriverJuiceFS = "juicefs" // a folder of a JuiceFS file system, mounted on the silo's host
	StorageDriverBlock   = "block"   // a block device a provider controller attaches to the host
)

// StorageClass is a kind of volume. Cluster-scoped.
type StorageClass struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            StorageClassSpec `json:"spec"`
}

// StorageClassSpec picks the driver and its settings: exactly the block named by driver.
type StorageClassSpec struct {
	Driver  string        `json:"driver"` // juicefs | block
	JuiceFS *JuiceFSClass `json:"juicefs,omitempty"`
	Block   *BlockClass   `json:"block,omitempty"`
}

// JuiceFSClass is one JuiceFS file system. Every volume is a folder of it (volumes/UID/NAME),
// held to its size by a directory quota. The workers' JuiceFS driver formats it the first time
// (never again), and mounts a volume's folder on the silo's host.
type JuiceFSClass struct {
	// MetadataURL is the metadata engine (redis://, postgres://, mysql://, sqlite3://…), without
	// a password: that goes in the secret (meta-password).
	MetadataURL string `json:"metadataURL"`
	Storage     string `json:"storage,omitempty"` // the object store's type (juicefs --storage; default s3)
	Bucket      string `json:"bucket"`            // its URL
	FileSystem  string `json:"fileSystem,omitempty"`
	// SecretRef names a Secret in kevaso-system with the keys access-key and secret-key (the
	// object store's), and meta-password when the metadata engine has one. Only workers read it.
	SecretRef    ClassSecretRef `json:"secretRef"`
	CacheSizeMiB int            `json:"cacheSizeMiB,omitempty"`
}

// The keys a JuiceFS class's secret may hold.
const (
	JuiceFSAccessKey    = "access-key"
	JuiceFSSecretKey    = "secret-key"
	JuiceFSMetaPassword = "meta-password"
)

// DefaultJuiceFSName is a JuiceFS class's file system name when fileSystem is empty.
const DefaultJuiceFSName = "kevaso"

// ClassSecretRef names a Secret in kevaso-system (SystemNamespace).
type ClassSecretRef struct {
	Name string `json:"name"`
}

// BlockClass is a provider's block volume: the provisioner (a provider controller, in a silo)
// creates it and attaches it to the silo's host; the worker formats it once and mounts it.
type BlockClass struct {
	// Provisioner is the provider whose controller serves the class (linode). Only that
	// provider's hosts (status.provider) can take its volumes.
	Provisioner string `json:"provisioner"`
	// Topology is how far a volume can follow its silo: host | zone | region (default) | global.
	Topology string `json:"topology,omitempty"`
	// DevicePrefix is where the provider's devices appear on its hosts, under /dev/disk/by-id/:
	// a device the provisioner names elsewhere is refused (K-038).
	DevicePrefix string `json:"devicePrefix"`
}

// The topologies of a class.
const (
	TopologyHost   = "host"
	TopologyZone   = "zone"
	TopologyRegion = "region"
	TopologyGlobal = "global"
)

// Mounted reports whether the class's volumes are mounted on the host by a driver (juicefs), not
// attached as a device.
func (c *StorageClass) Mounted() bool { return c.Spec.Driver == StorageDriverJuiceFS }

// Provisioner is who acts on the class's Volume objects: "juicefs" (the workers' driver) or the
// block class's provider.
func (c *StorageClass) Provisioner() string {
	if c.Spec.Driver == StorageDriverBlock && c.Spec.Block != nil {
		return c.Spec.Block.Provisioner
	}
	return c.Spec.Driver
}

// TopologyOf is the class's topology: a JuiceFS file system is reachable from anywhere.
func (c *StorageClass) TopologyOf() string {
	switch {
	case c.Spec.Driver == StorageDriverJuiceFS:
		return TopologyGlobal
	case c.Spec.Block != nil && c.Spec.Block.Topology != "":
		return c.Spec.Block.Topology
	}
	return TopologyRegion
}

// VolumeObject (kind Volume) is one volume of a silo on a StorageClass. The control plane makes it, says how big it
// is and which host it should be on (spec), and deletes it with the silo; whoever serves its class
// creates it, attaches it and deletes it, and says so in status. Namespaced: the silo's. Its name
// is VolumeObjectName's. It carries the finalizer kevaso.com/volume until what backs it is gone.
type VolumeObject struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            VolumeObjectSpec   `json:"spec"`
	Status          VolumeObjectStatus `json:"status,omitempty"`
}

// VolumeObjectSpec is what the control plane asks for.
type VolumeObjectSpec struct {
	Class string `json:"class"`
	// ID is the volume's stable identity, SILO-UID/VOLUME: the provisioner finds what backs it by
	// this, never by a name a person can change.
	ID string `json:"id"`
	// Silo is the silo it belongs to (its UID is in ID), and Name the volume's name there.
	Silo string `json:"silo"`
	Name string `json:"name"`
	// Label is a human label for the provider's side (kvo-NAMESPACE-SILO-VOLUME-UID5).
	Label     string `json:"label,omitempty"`
	SizeBytes int64  `json:"sizeBytes,omitempty"`
	// Region is where to create it (the silo's host's region), for a class whose topology isn't global.
	Region string `json:"region,omitempty"`
	// AttachTo is the host to attach it to ("": none), for a block class. The control plane moves
	// it only once the host it was on has let go.
	AttachTo string `json:"attachTo,omitempty"`
	// AttachToID is that host's ID at the provider (its status.provider.id), so the provisioner needs
	// no other read to attach.
	AttachToID string `json:"attachToID,omitempty"`
}

// VolumeObjectStatus is what the provisioner says.
type VolumeObjectStatus struct {
	// Handle is the provider's ID for it: set once it exists.
	Handle string `json:"handle,omitempty"`
	Region string `json:"region,omitempty"`
	// SizeBytes is the size it has now; SizeEnforced, whether it can't grow past it.
	SizeBytes    int64 `json:"sizeBytes,omitempty"`
	SizeEnforced bool  `json:"sizeEnforced,omitempty"`
	// AttachedTo and Device: where it is attached, and its path there (block).
	AttachedTo string `json:"attachedTo,omitempty"`
	Device     string `json:"device,omitempty"`
	// Phase is Pending, Ready, Attaching, Detaching, Deleting, Deleted or Failed; Message says why.
	Phase   string `json:"phase,omitempty"`
	Message string `json:"message,omitempty"`
	// ObservedGeneration is the spec the provisioner last acted on: status answers that spec only.
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// The phases of a Volume.
const (
	VolumePending   = "Pending"
	VolumeReady     = "Ready"
	VolumeAttaching = "Attaching"
	VolumeDetaching = "Detaching"
	VolumeDeleting  = "Deleting"
	VolumeDeleted   = "Deleted" // what backs it is gone: the control plane lets the object go
	VolumeFailed    = "Failed"
)

// FinalizerVolume holds a Volume until its provisioner has removed what backs it.
const FinalizerVolume = "kevaso.com/volume"

// VolumeObjectName is the name of a silo's volume's Volume object: SILO-VOLUME (shortened to fit,
// a dot made a dash), then 8 hex digits of its ID, so no two silos' volumes share a name.
func VolumeObjectName(silo, volume, id string) string {
	sum := sha256.Sum256([]byte(id))
	base := strings.ReplaceAll(silo+"-"+volume, ".", "-")
	if len(base) > 54 {
		base = strings.TrimRight(base[:54], "-")
	}
	return base + "-" + hex.EncodeToString(sum[:4])
}

// Labels a Volume carries: its silo's name and its name there.
const (
	LabelVolumeSilo = "kevaso.com/silo"
	LabelVolumeName = "kevaso.com/volume"
)
