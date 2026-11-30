package v1

import (
	"time"

	"kevaso.com/core/api/meta"
)

// RestoreGateName is the one cluster-scoped gate a restored history opens.
const RestoreGateName = "current"

// HostCopies is a host's report of the copies it holds in one history. Reported is set only
// after every runtime on that host answered.
type HostCopies struct {
	History  string         `json:"history,omitempty"`
	Reported bool           `json:"reported,omitempty"`
	Held     []HostHeldCopy `json:"held,omitempty"`
}

// HostLocalVolumes is a host's list of the local Volumes whose data it holds, written once every
// runtime of it answered, under the history its agent trusts (a restored store's copy of an older
// list says another history).
type HostLocalVolumes struct {
	History string   `json:"history,omitempty"`
	Held    []string `json:"held,omitempty"`
	// Sizes are the sizes their data has here (a grown one's once it is grown), by Volume.
	Sizes map[string]string `json:"sizes,omitempty"`
	// OnRestart are the Volumes grown here whose silo sees the new size only at its next boot (a
	// microVM's guest grows its filesystem then).
	OnRestart []string `json:"onRestart,omitempty"`
}

// HostHeldCopy is one silo a host's runtime has, running or kept stopped.
type HostHeldCopy struct {
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	UID       string `json:"uid,omitempty"`
	Running   bool   `json:"running,omitempty"`
}

// RestoreGate is the account of a restored history, for kvoadm restore status: Required is the
// hosts the restored store had when the history began, HostsAdded the hosts the operator says
// joined since the backup, ConfirmedOff the hosts the operator says are off or wiped. Nothing waits
// on it: the restored state is the desired state.
type RestoreGate struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            RestoreGateSpec `json:"spec"`
}

// RestoreGateSpec is that account. Exactly one of NoHostsAdded and HostsAdded is a statement.
type RestoreGateSpec struct {
	History      string    `json:"history,omitempty"`
	Started      time.Time `json:"started,omitempty"`
	NoHostsAdded bool      `json:"noHostsAdded,omitempty"`
	HostsAdded   []string  `json:"hostsAdded,omitempty"`
	Required     []string  `json:"required,omitempty"`
	ConfirmedOff []string  `json:"confirmedOff,omitempty"`
}
