package v1

import (
	"slices"
	"testing"

	"kevaso.com/core/api/meta"
)

func egressPolicy(ns, name string, sel map[string]string, to ...string) *EgressPolicy {
	p := &EgressPolicy{ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: name}, Spec: EgressPolicySpec{SiloSelector: sel}}
	for _, t := range to {
		p.Spec.Egress = append(p.Spec.Egress, EgressRule{To: t})
	}
	return p
}

// Egress is allowed by default; once one or more EgressPolicies of the silo's namespace select
// it, it reaches only the union of what they list (an empty one: nothing). A selector matches
// every label it names; an empty one, every silo of the namespace.
func TestEgressOf(t *testing.T) {
	api := &Silo{ObjectMeta: meta.ObjectMeta{Namespace: "payments", Name: "api", Labels: map[string]string{"app": "api", "tier": "web"}}}
	db := &Silo{ObjectMeta: meta.ObjectMeta{Namespace: "payments", Name: "db", Labels: map[string]string{"app": "db"}}}
	other := &Silo{ObjectMeta: meta.ObjectMeta{Namespace: "shop", Name: "api", Labels: map[string]string{"app": "api"}}}

	if eg := EgressOf(api, nil); eg.Restricted || len(eg.Rules) != 0 {
		t.Fatalf("no policy: %+v, want anything", eg)
	}
	pols := []*EgressPolicy{
		egressPolicy("payments", "github", map[string]string{"app": "api"}, "api.github.com"),
		egressPolicy("payments", "lan", map[string]string{"tier": "web"}, "10.0.0.0/8"),
		egressPolicy("payments", "both", map[string]string{"app": "api", "tier": "db"}, "evil.example.com"), // needs both labels
		egressPolicy("shop", "everything", nil, "203.0.113.0/24"),                                           // another namespace's
	}
	eg := EgressOf(api, pols)
	if !eg.Restricted || len(eg.Rules) != 2 || eg.Rules[0].To != "api.github.com" || eg.Rules[1].To != "10.0.0.0/8" ||
		len(eg.Policies) != 2 || eg.Policies[0] != "github" || eg.Policies[1] != "lan" {
		t.Fatalf("api: %+v, want the union of github and lan", eg)
	}
	if eg := EgressOf(db, pols); eg.Restricted {
		t.Fatalf("db: %+v, no policy selects it", eg)
	}
	if eg := EgressOf(other, pols); !eg.Restricted || len(eg.Rules) != 1 || eg.Rules[0].To != "203.0.113.0/24" {
		t.Fatalf("shop/api: %+v, want its namespace's empty-selector policy only", eg)
	}
	closed := append(slices.Clone(pols), egressPolicy("payments", "closed", map[string]string{"app": "db"}))
	if eg := EgressOf(db, closed); !eg.Restricted || len(eg.Rules) != 0 {
		t.Fatalf("db with an empty policy: %+v, want nothing outside", eg)
	}
}
