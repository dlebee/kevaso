package silo_test

import (
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/controllers/silo"
	"kevaso.com/core/internal/scheduler"
)

// The control plane's names for the claim are the agent's (host lane): if one changes, this
// fails rather than the two halves silently missing each other.
func TestTheStartClaimIsTheAgentsCondition(t *testing.T) {
	if silo.CondStartClaim != agent.ConditionStartClaim || silo.StartClaimFresh != agent.StartClaimFresh {
		t.Fatalf("control plane %q/%v, agent %q/%v", silo.CondStartClaim, silo.StartClaimFresh, agent.ConditionStartClaim, agent.StartClaimFresh)
	}
	host, _, ok := silo.StartClaimOf(&v1.Silo{Status: v1.SiloStatus{Conditions: []meta.Condition{{Type: agent.ConditionStartClaim, Status: meta.ConditionTrue,
		Message: "starting on hv1 at " + now.Format(time.RFC3339Nano)}}}})
	if !ok || host != "hv1" {
		t.Fatalf("the agent's claim message reads as host %q (%v)", host, ok)
	}
}

// A silo handing off to hv1 (from hv0, which hasn't let go) whose destination went silent is
// placed elsewhere at once: hv1 never started it, since a host claims its start only once it may
// (moves.MayStart). Were a fresh claim of hv1 there anyway, that reasoning is wrong, and the silo
// stays.
func TestASilentDestinationWithAFreshClaimIsNotReplaced(t *testing.T) {
	for _, claimed := range []bool{false, true} {
		s := newSilo("one")
		s.Spec.Availability.OnHostLoss = v1.OnHostLossRecreate
		s.Status.Host, s.Status.MovingFrom, s.Status.Phase = "hv1", "hv0", "Scheduled"
		if claimed {
			s.Status.Conditions = []meta.Condition{{Type: silo.CondStartClaim, Status: meta.ConditionTrue, Message: "starting on hv1 at " + now.Format(time.RFC3339Nano)}}
		}
		env := scheduler.Env{Silence: func(string) time.Duration { return time.Hour }, StartClaimAge: func(*v1.Silo) time.Duration { return 5 * time.Second }}
		st, _, _, err := silo.DecideIn(s, []*v1.Host{readyHost("hv0"), lostHost("hv1", now.Add(-time.Hour)), readyHost("hv2")}, nil, now, env)
		if err != nil {
			t.Fatal(err)
		}
		if placed := st.Host != "hv1"; placed == claimed || claimed && st.MovingFrom != "hv0" {
			t.Fatalf("claimed=%v: on %q moving from %q", claimed, st.Host, st.MovingFrom)
		}
	}
}
