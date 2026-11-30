package hostops

import (
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/moves"
)

// K-070 (host lane): a silo moving S → D whose source S hasn't let go. Draining D must not
// replace the handoff: DrainStatus would write movingFrom: D, the silo is placed on E, D (which
// never ran it) lets go at once, and E starts it while S still runs it. Drain must leave such a
// silo alone (and say so), and write every other silo through client.StartHandoff, which reads
// afresh and refuses a handoff under way at the version it writes.
func TestK070DrainLeavesAHandoffUnderWay(t *testing.T) {
	s := &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "d", Name: "s", Generation: 1},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "app"}, Availability: v1.Availability{OnHostLoss: v1.OnHostLossRecreate}}}
	s.Status.Host, s.Status.MovingFrom, s.Status.Phase = "D", "S", "Scheduled"
	move, _ := DrainPlan("D", []*v1.Silo{s})
	for _, m := range move {
		if err := moves.Replaces(m.Status, DrainStatus(m, "D", time.Now())); err != nil {
			t.Fatalf("drain of D rewrites the handoff S → D: %v", err)
		}
	}
}

func TestDrainPlan(t *testing.T) {
	mk := func(name, host, policy string) *v1.Silo {
		s := &v1.Silo{}
		s.Name, s.Namespace, s.Status.Host, s.Spec.Availability.OnHostLoss = name, "d", host, policy
		return s
	}
	move, stay := DrainPlan("hv1", []*v1.Silo{mk("runner", "hv1", "Recreate"), mk("db", "hv1", ""), mk("web", "hv1", "Wait"), mk("other", "hv2", "Recreate")})
	if len(move) != 1 || move[0].Name != "runner" || len(stay) != 2 {
		t.Fatalf("move %v stay %v", move, stay)
	}
}

// Found by test-gaps: drain cleared a Recreate silo's host without a handoff, so the host it
// landed on could start it while the old one still ran it.
func TestDrainHandsOff(t *testing.T) {
	s := &v1.Silo{}
	s.Status.Host, s.Status.Phase, s.Status.SiloIP = "hv1", "Running", "10.64.1.2"
	st := DrainStatus(s, "hv1", time.Now())
	if st.Host != "" || st.Phase != "Pending" || st.SiloIP != "" || st.MovingFrom != "hv1" {
		t.Fatalf("drained: %+v", st)
	}
	if s.Status.Host != "hv1" || len(s.Status.Conditions) != 0 {
		t.Error("DrainStatus changed the silo it was given")
	}
}
