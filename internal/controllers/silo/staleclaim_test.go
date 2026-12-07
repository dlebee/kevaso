package silo_test

import (
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/silo"
	"kevaso.com/core/internal/scheduler"
)

// A start claim stands only StartClaimFresh, counted on the control plane's clock: a handoff
// destination that went silent with a claim the control plane has seen for that long (or more)
// no longer holds the silo, which is placed elsewhere. A claim that never lapsed would keep it
// waiting on a dead destination forever.
func TestAStaleClaimOfASilentDestinationNoLongerHoldsTheSilo(t *testing.T) {
	for _, age := range []time.Duration{silo.StartClaimFresh - time.Second, silo.StartClaimFresh, 2 * silo.StartClaimFresh, time.Hour} {
		s := newSilo("one")
		s.Spec.Availability.OnHostLoss = v1.OnHostLossRecreate
		s.Status.Host, s.Status.MovingFrom, s.Status.Phase = "hv1", "hv0", "Scheduled"
		s.Status.Conditions = []meta.Condition{{Type: silo.CondStartClaim, Status: meta.ConditionTrue, Message: "starting on hv1 at " + now.Format(time.RFC3339Nano)}}
		seen := age
		env := scheduler.Env{Silence: func(string) time.Duration { return time.Hour }, StartClaimAge: func(*v1.Silo) time.Duration { return seen }}
		st, _, _, err := silo.DecideIn(s, []*v1.Host{readyHost("hv0"), lostHost("hv1", now.Add(-time.Hour)), readyHost("hv2")}, nil, now, env)
		if err != nil {
			t.Fatal(err)
		}
		if stands := age < silo.StartClaimFresh; stands != (st.Host == "hv1") {
			t.Fatalf("claim seen %v ago (fresh for %v): on %q moving from %q", age, silo.StartClaimFresh, st.Host, st.MovingFrom)
		}
	}
}
