package v1

import "kevaso.com/core/api/meta"

// VolumeClaim is an app's request for storage (the owner's P2, Kubernetes' model): a class and a
// size, in a namespace. A silo names it (spec.volumes[].claim). The control plane binds it to a
// Volume, a new one provisioned at the class's provider, or a Released one the claim names
// (spec.volume: re-bound only on purpose, never by itself). Deleting the claim releases its
// Volume, which then follows its reclaimPolicy. A claim a silo uses can't be deleted.
type VolumeClaim struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            VolumeClaimSpec   `json:"spec"`
	Status          VolumeClaimStatus `json:"status,omitempty"`
}

// VolumeClaimSpec is what the claim asks for. Class and size can't change once made.
type VolumeClaimSpec struct {
	Class string `json:"class"`
	Size  string `json:"size"`
	// Volume names a Released Volume to take, its data with it (empty: a new one is provisioned).
	Volume string `json:"volume,omitempty"`
}

// VolumeClaimStatus says whether it is bound, and to which Volume.
type VolumeClaimStatus struct {
	Phase   string `json:"phase,omitempty"` // Pending | Bound | Lost
	Volume  string `json:"volume,omitempty"`
	Message string `json:"message,omitempty"`
	// Capacity is what its Volume has now (spec.size until a grow asked for more is done).
	Capacity string `json:"capacity,omitempty"`
	// Resizing is the size a grow is under way to ("": none): the claim stays Bound meanwhile.
	Resizing string `json:"resizing,omitempty"`
	// ResizeNote says what the grow waits for, when it waits on something ("applies on restart":
	// a microVM's guest grows its filesystem at its next boot).
	ResizeNote string `json:"resizeNote,omitempty"`
}

// A claim's phases.
const (
	ClaimPending = "Pending" // not bound yet: its Volume is being made, or the one it names isn't free
	ClaimBound   = "Bound"
	ClaimLost    = "Lost" // its Volume's data is gone (a restore found it missing)
)

// StorageVolume is the Volume kind: the data itself, cluster-scoped (the owner: the data objects
// aren't namespaced). Its class, size and reclaimPolicy (the class's when it was made), where the
// data lives (the provider's handle), and which claim holds it.
type StorageVolume struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            StorageVolumeSpec   `json:"spec"`
	Status          StorageVolumeStatus `json:"status,omitempty"`
}

// StorageVolumeSpec is the Volume as made.
type StorageVolumeSpec struct {
	Class         string `json:"class"`
	Size          string `json:"size"`
	ReclaimPolicy string `json:"reclaimPolicy,omitempty"` // Delete | Retain (default)
	// ClaimRef is the claim it is bound to (none: Released, or not bound yet).
	ClaimRef *ClaimRef `json:"claimRef,omitempty"`
}

// ClaimRef names one claim exactly (its UID: a claim made again under the name is another).
type ClaimRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// StorageVolumeStatus is where its data is and what state it is in.
type StorageVolumeStatus struct {
	Phase  string `json:"phase,omitempty"` // Pending | Bound | Released | Unverified | Lost | Deleting
	Handle string `json:"handle,omitempty"`
	Region string `json:"region,omitempty"`
	// Capacity is the size its data has now: spec.size once a grow (its claim asking for more)
	// is done, the size before until then. Empty: no data made yet, or made at spec.size.
	Capacity string `json:"capacity,omitempty"`
	// NodeExpansion is the size its filesystem is to be grown to where it is attached (its
	// provider grew the device, and the filesystem on it is Kevaso's): the agent of the host that
	// has it mounted grows it, now or at its next mount. "": none pending.
	NodeExpansion string `json:"nodeExpansion,omitempty"`
	// ResizeNote says what a grow waits for, when it waits on something ("applies on restart").
	ResizeNote string `json:"resizeNote,omitempty"`
	// Host is where a local Volume's data is (class local: a host's own disk), set when the first
	// silo using its claim is placed there; every later silo naming the claim is placed there too.
	Host    string `json:"host,omitempty"`
	Message string `json:"message,omitempty"`
	// Verified is the restored history in which its provider last confirmed the data exists
	// (KSI GetVolume). A Volume from before a restore is Unverified until then, and not bound,
	// attached or re-bound meanwhile.
	Verified string `json:"verified,omitempty"`
}

// VolumeCapacity is what a Volume's data has now: status.capacity once a grow was asked for,
// spec.size otherwise.
func VolumeCapacity(v *StorageVolume) string {
	if v.Status.Capacity != "" {
		return v.Status.Capacity
	}
	return v.Spec.Size
}

// A Volume's phases.
const (
	VolumePending    = "Pending"    // being made at its provider
	VolumeBound      = "Bound"      // its claim holds it
	VolumeReleased   = "Released"   // its claim was deleted and its policy is Retain: the data is kept
	VolumeUnverified = "Unverified" // from before a restore: its provider hasn't confirmed the data exists
	VolumeLost       = "Lost"       // its provider says the data is gone
	VolumeDeleting   = "Deleting"   // its data is being deleted at the provider
)

// Reclaim is the Volume's reclaim policy: Retain unless it says Delete.
func (v *StorageVolume) Reclaim() string {
	if v != nil && v.Spec.ReclaimPolicy == ReclaimDelete {
		return ReclaimDelete
	}
	return ReclaimRetain
}

// VolumeName is the Volume a claim gets when one is made for it: vol- and the claim's UID.
func VolumeName(claimUID string) string { return "vol-" + claimUID }
