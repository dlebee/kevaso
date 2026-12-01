package siloset_test

import (
	"testing"

	"kevaso.com/core/api/meta"
	"kevaso.com/core/internal/controllers/siloset"
)

// kvo restart siloset --rolling: each instance's spec.restart is set to the set's, one at a time
// under maxUnavailable (1): the next waits until the one restarting has been restarted (its
// status.restarted) and is Ready again. Nothing is created or deleted, the revision is the same,
// and an instance made afterwards is born with the stamp (nothing to restart).
func TestARollingRestartGoesOneAtATime(t *testing.T) {
	set := newSet(3)
	instances := materialize(set, siloset.Decide(set, nil), nil, true)
	rev := set.Revision()
	set.Spec.Restart = "t1"
	if set.Revision() != rev {
		t.Fatal("the restart stamp changed the revision: instances would be made afresh")
	}
	restartedOnes := map[string]bool{}
	for round := 0; round < 3; round++ {
		p := siloset.Decide(set, instances)
		if len(p.Create) > 0 || len(p.Delete) > 0 {
			t.Fatalf("round %d: created %v, deleted %v", round, names(p.Create), p.Delete)
		}
		if len(p.Update) != 1 || p.Update[0].Spec.Restart != "t1" || restartedOnes[p.Update[0].Name] {
			t.Fatalf("round %d: updates %v (want one new instance stamped t1)", round, names(p.Update))
		}
		if c := meta.FindCondition(p.Status.Conditions, "Ready"); c == nil || c.Reason != "Restarting" {
			t.Errorf("round %d: condition %+v", round, c)
		}
		name := p.Update[0].Name
		restartedOnes[name] = true
		instances = materialize(set, p, instances, true) // stamped, still Ready: not restarted yet
		if again := siloset.Decide(set, instances); len(again.Update) != 0 {
			t.Fatalf("round %d: another restart while %s's is due: %v", round, name, names(again.Update))
		}
		for _, s := range instances { // its host restarts it, and it is Ready again
			if s.Name == name {
				s.Status.Restarted = s.Spec.Restart
			}
		}
	}
	if p := siloset.Decide(set, instances); len(p.Update) != 0 {
		t.Fatalf("all restarted, yet: %v", names(p.Update))
	}
	set.Spec.Instances = 4
	p := siloset.Decide(set, instances)
	if len(p.Create) != 1 || p.Create[0].Spec.Restart != "t1" {
		t.Fatalf("a new instance: %+v", p.Create)
	}
}
