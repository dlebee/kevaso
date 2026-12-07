package openshell

import (
	"context"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// A gateway that came up is a new generation for the policy push: a neighbour on it whose policy
// this process pushed before is pushed once more, even when the saved hash matches. The start
// that brought the gateway up pushes only its own silo's policy, so the neighbour's next
// SetPolicy is the only push it gets.
func TestAGatewayThatCameUpPushesANeighboursPolicyOnceMore(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := newRuntime(f, "")
	started(t, r, siloA, siloB)
	p := kri.Policy{Egress: []kri.Endpoint{{Host: "api.github.com", Port: 443}}}
	if err := r.SetPolicy(ctx, siloB, p); err != nil {
		t.Fatal(err)
	}
	set := "policy set " + SandboxName(siloB)
	n := f.ran(set)
	if n != 1 {
		t.Fatalf("first push ran policy set %d times", n)
	}
	if err := r.SetPolicy(ctx, siloB, p); err != nil || f.ran(set) != n {
		t.Fatalf("steady state pushed again (%d)", f.ran(set)-n)
	}
	// The gateway goes down; a's claimed Start brings it back up.
	g := gatewayFor(DriverVM, siloA)
	f.units[g.Unit()] = "inactive"
	if err := r.Start(ctx, siloA); err != nil {
		t.Fatal(err)
	}
	if got := f.ran(set); got != n {
		t.Fatalf("a's start pushed b's policy (%d)", got-n)
	}
	if err := r.SetPolicy(ctx, siloB, p); err != nil {
		t.Fatal(err)
	}
	if got := f.ran(set); got != n+1 {
		t.Fatalf("after the gateway came up b's policy set ran %d times, want %d", got, n+1)
	}
	if err := r.SetPolicy(ctx, siloB, p); err != nil || f.ran(set) != n+1 {
		t.Fatalf("steady state after the gateway came up pushed again (%d)", f.ran(set)-(n+1))
	}
}
