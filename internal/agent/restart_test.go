package agent_test

import (
	"slices"
	"testing"

	"kevaso.com/core/api/client"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// kvo restart: a running silo is stopped and started again where it is, the same copy (no second
// create, no reset), and its status.restarted records the stamp. A silo first created with a stamp
// already set (a fresh copy, as after a move) has nothing to restart.
func TestARestartStopsAndStartsTheSameCopy(t *testing.T) {
	e := setup(t)
	e.place(t, "web", "hv1", nil)
	e.wait(t, "web", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") })
	count := func(call string) int {
		n := 0
		for _, c := range e.rt.CallLog() {
			if c == call {
				n++
			}
		}
		return n
	}
	creates, starts, stops := count("create dev/web"), count("start dev/web"), count("stop dev/web")
	e.edit(t, "web", func(s *v1.Silo) { s.Spec.Restart = "t1" })
	s := e.wait(t, "web", func(s *v1.Silo) bool {
		return s.Status.Restarted == "t1" && meta.IsTrue(s.Status.Conditions, "Ready") && count("start dev/web") > starts
	})
	if count("stop dev/web") != stops+1 || count("create dev/web") != creates {
		t.Fatalf("a restart: stops %d→%d, creates %d→%d (want one stop, no create): %v", stops, count("stop dev/web"), creates, count("create dev/web"), e.rt.CallLog())
	}
	if s.Status.Phase != "Running" {
		t.Fatalf("after the restart: %+v", s.Status)
	}
	log := e.rt.CallLog()
	if i, j := slices.Index(log, "stop dev/web"), slices.Index(log[slices.Index(log, "stop dev/web")+1:], "start dev/web"); i < 0 || j < 0 {
		t.Fatalf("not a stop then a start: %v", log)
	}

	// Created with a stamp already (landing after a move): started once, never stopped for it.
	e.placeWith(t, "fresh", "hv1", func(s *v1.Silo) { s.Spec.Restart = "before-the-move" })
	f := e.wait(t, "fresh", func(s *v1.Silo) bool { return meta.IsTrue(s.Status.Conditions, "Ready") })
	if f.Status.Restarted != "before-the-move" || count("stop dev/fresh") != 0 {
		t.Fatalf("a fresh copy with a stamp: restarted %q, stops %d", f.Status.Restarted, count("stop dev/fresh"))
	}
}

// placeWith is place with the spec changed first (what the scheduler would write after).
func (e *env) placeWith(t *testing.T, name, host string, mut func(*v1.Silo)) {
	t.Helper()
	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "cloud-hypervisor", VM: &v1.VMSource{Image: "ubuntu-24.04"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}}}
	mut(s)
	if err := e.c.Create(e.ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Status.Host, s.Status.Phase = host, "Scheduled"
	if err := e.c.UpdateStatus(e.ctx, s); err != nil && !client.IsConflict(err) {
		t.Fatal(err)
	}
}
