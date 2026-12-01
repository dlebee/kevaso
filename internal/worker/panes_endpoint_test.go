package worker

import (
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// ADR 0014: a silo with spec.panes pushes them to its host's local endpoint, so the host's
// firewall lets it reach the endpoint; a silo that needs nothing there gets no rule for it.
func TestASiloWithPanesReachesItsEndpoint(t *testing.T) {
	panes, quiet := initSilo("panes"), initSilo("quiet")
	panes.Spec.Panes = &v1.PaneConfig{}
	view := NetworkView("hv1", nil, []*v1.Silo{panes, quiet}, nil, nil)
	got := map[string]bool{}
	for _, s := range view.Local {
		got[s.Key] = s.Endpoint
	}
	if !got["dev/panes"] || got["dev/quiet"] {
		t.Fatalf("endpoint per silo: %v (want dev/panes only)", got)
	}
}
