package v1

import (
	"time"

	"kevaso.com/core/api/meta"
)

// HostDaemon is the record of one provider side on one host, made from its Provider the way a
// Pod comes from a DaemonSet: kevasod on the host writes it while it runs that side (a host
// process: a systemd unit, or an OpenShell sandbox), the leader marks the controller side it
// uses active, and nobody else writes it. Cluster-scoped, named PROVIDER.SIDE.HOST
// (HostDaemonName), owned by its Provider: deleting the Provider deletes it, and a host that
// stops running the side (or is removed) drops it.
type HostDaemon struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            HostDaemonSpec   `json:"spec"`
	Status          HostDaemonStatus `json:"status,omitempty"`
}

// HostDaemonSpec is what the host was told to run, from the Provider.
type HostDaemonSpec struct {
	Provider string `json:"provider"`
	Side     string `json:"side"` // node | controller
	Host     string `json:"host"`
	Runtime  string `json:"runtime"` // process | openshell (the side's spec.runtime)
	Version  string `json:"version"` // the Provider's spec.version
	SHA256   string `json:"sha256"`  // the binary's, for this host's OS and CPU ("": none)
	Source   string `json:"source"`  // where it is fetched from
}

// HostDaemonStatus is how the side is doing there.
type HostDaemonStatus struct {
	// State is Fetching, Refused, Starting, Running or Failed; Reason (one word) and Message say
	// why when it isn't Running.
	State   string `json:"state,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
	// Drivers are the interfaces that registered there, with the version picked (ksi.node: v1).
	Drivers map[string]string `json:"drivers,omitempty"`
	// Active: the controller side the leader uses (the other copies are standbys). The leader
	// writes it; the host keeps it as it reads it.
	Active bool `json:"active,omitempty"`
	// LastStart is when the host last (re)started the side.
	LastStart *time.Time `json:"lastStart,omitempty"`
	// ObservedSHA256 is the sha256 of the binary the host runs (it refuses another).
	ObservedSHA256 string `json:"observedSHA256,omitempty"`
}

// The states of a HostDaemon.
const (
	HostDaemonFetching = "Fetching"
	HostDaemonRefused  = "Refused" // its binary isn't the Provider's sha256, or there's none for this OS and CPU
	HostDaemonStarting = "Starting"
	HostDaemonRunning  = "Running" // registered: its interfaces are in status.drivers
	HostDaemonFailed   = "Failed"
)

// The runtimes a provider side runs in (ProviderSide.Runtime).
const (
	RuntimeProcess   = "process"   // a hardened systemd unit with its own dynamic user (unless needs.root)
	RuntimeOpenShell = "openshell" // an OpenShell sandbox on the host: what it does is audited
)

// The labels a HostDaemon carries, from its spec (a placement or a script selects on them).
const (
	LabelDaemonProvider = LabelProvider
	LabelDaemonSide     = "kevaso.com/side"
	LabelDaemonHost     = "kevaso.com/host"
)

// HostDaemonName is the HostDaemon of provider's side on host: PROVIDER.SIDE.HOST. A provider's
// name has no dot and the side is one word, so the name reads back unambiguously.
func HostDaemonName(provider, side, host string) string {
	return provider + "." + side + "." + host
}

// HostDaemonLabels are the kevaso.com/ labels a HostDaemon carries, from its spec.
func HostDaemonLabels(hd *HostDaemon) map[string]string {
	return map[string]string{LabelDaemonProvider: hd.Spec.Provider, LabelDaemonSide: hd.Spec.Side, LabelDaemonHost: hd.Spec.Host}
}
