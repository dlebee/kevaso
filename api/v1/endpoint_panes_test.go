package v1

import "testing"

// A silo with spec.panes has an endpoint (it pushes its panes there); one without has none
// unless something else needs it.
func TestNeedsEndpointForPanes(t *testing.T) {
	s := &Silo{}
	if NeedsEndpoint(s, nil) {
		t.Fatal("a silo that needs nothing has an endpoint")
	}
	s.Spec.Panes = &PaneConfig{}
	if !NeedsEndpoint(s, nil) {
		t.Fatal("a silo with spec.panes has no endpoint to push them to")
	}
}
