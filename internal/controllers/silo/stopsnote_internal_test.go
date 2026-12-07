package silo

import (
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/fence"
)

// HostUnreachable tells a person what a silent host's fence does for a silo that asked to stop
// without the control plane. A fence its host never armed must not be described as stopping it:
// the person would wait for a stop that does not come.
func TestHostUnreachableSaysWhenTheFenceWasNeverConfirmed(t *testing.T) {
	s := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "d", Generation: 3}}
	s.Spec.Availability.OnControlPlaneLoss = v1.OnControlPlaneLossStop
	s.Spec.Availability.After = "2m"
	s.Status.Host = "hv1"

	unarmed := stopsOnLossNote(s)
	if !strings.Contains(unarmed, "hv1 never confirmed its fence stops this silo") || strings.Contains(unarmed, "fence stops it after") {
		t.Fatalf("a fence never armed: %q", unarmed)
	}

	s.Status.Conditions = []meta.Condition{fence.ArmedCondition("hv1", 2*time.Minute, 3)}
	armed := stopsOnLossNote(s)
	if !strings.Contains(armed, "hv1's fence stops it after 2m0s") || strings.Contains(armed, "never confirmed") {
		t.Fatalf("an armed fence: %q", armed)
	}

	// Armed for an older spec doesn't count.
	s.Generation = 4
	if stale := stopsOnLossNote(s); !strings.Contains(stale, "never confirmed its fence") {
		t.Fatalf("a fence armed for generation 3, silo at 4: %q", stale)
	}
}
