package v1

import (
	"kevaso.com/core/api/meta"
)

// BGPPeering is who the workers it selects announce shared addresses to (ADR 0013): the worker's
// built-in announcer peers with spec.peers and announces, while a silo reached on a shared address
// runs on that worker, that address's /32 (the one the worker puts on its loopback). A provider
// controller writes one per place its machines can announce from (the Linode controller: one per
// region, its route servers). Cluster-scoped; a worker follows at most one (two that select it are
// a condition on its Host, and it announces nothing).
type BGPPeering struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            BGPPeeringSpec `json:"spec"`
}

// BGPPeeringSpec is the BGP side of it.
type BGPPeeringSpec struct {
	// HostSelector picks the workers (their Host's labels, kevaso.com/ ones included: e.g.
	// kevaso.com/provider: linode, kevaso.com/region: us-ord). Required: a peering selects only
	// what it names.
	HostSelector map[string]string `json:"hostSelector"`
	LocalASN     uint32            `json:"localASN"`
	RouterID     string            `json:"routerID"` // an IPv4 address, as BGP wants it
	Peers        []BGPPeer         `json:"peers"`
	// Communities are added to every announcement, as ASN:VALUE.
	Communities []string  `json:"communities,omitempty"`
	Timers      BGPTimers `json:"timers,omitempty"`
}

// BGPPeer is one neighbour.
type BGPPeer struct {
	Address  string `json:"address"`
	ASN      uint32 `json:"asn"`
	Multihop uint32 `json:"multihop,omitempty"` // eBGP multihop TTL (0: directly connected)
}

// BGPTimers are in seconds (defaults: connect retry 5, hold 9, keepalive 3).
type BGPTimers struct {
	ConnectRetry uint64 `json:"connectRetry,omitempty"`
	HoldTime     uint64 `json:"holdTime,omitempty"`
	Keepalive    uint64 `json:"keepalive,omitempty"`
}

// Selects reports whether the peering selects a Host with these labels (HostLabels).
func (p *BGPPeering) Selects(labels map[string]string) bool {
	if len(p.Spec.HostSelector) == 0 {
		return false
	}
	for k, v := range p.Spec.HostSelector {
		if labels[k] != v {
			return false
		}
	}
	return true
}
