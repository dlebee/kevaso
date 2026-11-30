package v1

import (
	"time"

	"kevaso.com/core/api/meta"
)

// LeaderLease is who leads among the copies of a controller (ADR 0013: a provider controller runs
// as two silos, one acting). Namespaced: the controller's. A copy takes it when it is free or its
// holder hasn't renewed it within leaseDurationSeconds, and keeps it by renewing it; every write is
// conditional on the resourceVersion it read, so two copies never both win
// (sdk/controller.LeaderElector).
type LeaderLease struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            LeaderLeaseSpec `json:"spec"`
}

// LeaderLeaseSpec is the lease as its holder last wrote it.
type LeaderLeaseSpec struct {
	Holder               string     `json:"holder,omitempty"` // the leading copy ("": nobody)
	LeaseDurationSeconds int        `json:"leaseDurationSeconds"`
	AcquireTime          *time.Time `json:"acquireTime,omitempty"`
	RenewTime            *time.Time `json:"renewTime,omitempty"`
	Transitions          int        `json:"transitions,omitempty"` // how many times it changed hands
}

// Expired reports whether the lease is free at now: nobody holds it, or its holder hasn't renewed
// it for leaseDurationSeconds.
func (l *LeaderLease) Expired(now time.Time) bool {
	if l.Spec.Holder == "" || l.Spec.RenewTime == nil {
		return true
	}
	return now.After(l.Spec.RenewTime.Add(time.Duration(l.Spec.LeaseDurationSeconds) * time.Second))
}
