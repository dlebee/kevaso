package silo_test

import (
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/silo"
	"kevaso.com/core/internal/fence"
	"kevaso.com/core/internal/scheduler"
)

// stoppedBy is what host's agent writes once its fence stopped s and the runtime confirmed it:
// FenceStopped for the start claim s carries now (call it after the claim is set).
func stoppedBy(s *v1.Silo, host string) meta.Condition {
	var claim *meta.Condition
	if c := meta.FindCondition(s.Status.Conditions, silo.CondStartClaim); c != nil && c.Status == meta.ConditionTrue {
		claim = c
	}
	return fence.StoppedCondition(host, claim, s.Generation)
}

// confirmStopped adds stoppedBy(s, host) to s.
func confirmStopped(s *v1.Silo, host string) {
	meta.SetCondition(&s.Status.Conditions, stoppedBy(s, host), now)
}

// stopSiloOn is an opted-in silo (onControlPlaneLoss: Stop after 45s, onHostLoss: Recreate)
// placed on hv1, armed there, that hv1 started under a claim an hour ago.
func stopSiloOn() *v1.Silo {
	s := newSilo("one")
	s.Spec.Availability.OnHostLoss = v1.OnHostLossRecreate
	s.Spec.Availability.OnControlPlaneLoss, s.Spec.Availability.After = v1.OnControlPlaneLossStop, "45s"
	s.Status.Host, s.Status.Phase = "hv1", "Running"
	s.Status.Conditions = []meta.Condition{fence.ArmedCondition("hv1", 45*time.Second, s.Generation), claim("hv1", now.Add(-time.Hour))}
	return s
}

func decideSilent(t *testing.T, s *v1.Silo, silent time.Duration) v1.SiloStatus {
	t.Helper()
	env := scheduler.Env{Silence: func(string) time.Duration { return silent }, StartClaimAge: func(*v1.Silo) time.Duration { return time.Hour }}
	st, _, _, err := silo.DecideIn(s, []*v1.Host{lostHost("hv1", now.Add(-time.Hour)), readyHost("hv2")}, nil, now, env)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// Rule 1 and the owner's "restart if the silo hasn't moved": a silo that stops itself without the
// control plane is never started elsewhere by the control plane, with or without its host's
// report that the fence stopped it (the report can only come once the host is back, and then
// it starts there again). The condition says so, and names the person's command meanwhile.
func TestAStopSiloOnASilentHostIsNeverStartedElsewhere(t *testing.T) {
	for name, report := range map[string]bool{"no report": false, "its host reported the stop": true} {
		s := stopSiloOn()
		if report {
			confirmStopped(s, "hv1")
		}
		st := decideSilent(t, s, 1000*time.Hour)
		if st.Host != "hv1" {
			t.Fatalf("%s: restarted on %q by the control plane", name, st.Host)
		}
		u := meta.FindCondition(st.Conditions, silo.CondHostUnreachable)
		if u == nil || u.Status != meta.ConditionTrue || !strings.Contains(u.Message, "when hv1 is back it starts there again, unless it was moved meanwhile") ||
			!strings.Contains(u.Message, "kvo move silo one -n dev --to HOST --confirm-fenced --recreate") {
			t.Fatalf("%s: the condition doesn't say it starts on hv1 again, nor the person's command: %+v", name, u)
		}
	}
}
