package apiserver_test

import (
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// K-035 (design §0.8): a claim whose provider label would be cut is refused at creation, naming
// the numbers; one that fits is admitted. The label is the claim's Volume's: kvo-NAMESPACE-CLAIM
// (provider.ClaimLabel). A SiloSet's claim templates are checked with their longest instance's
// claim name.
func TestVolumeNamesTooLongForTheProviderLabelAreRefused(t *testing.T) {
	e := setupAccess(t)
	for _, n := range []string{"production", "dev"} {
		if err := e.admin.Create(e.ctx, ns(n)); err != nil {
			t.Fatal(err)
		}
	}
	claim := func(ns, name string) error {
		return e.admin.Create(e.ctx, &v1.VolumeClaim{TypeMeta: accessTM("VolumeClaim"), ObjectMeta: meta.ObjectMeta{Name: name, Namespace: ns},
			Spec: v1.VolumeClaimSpec{Class: "linode-block", Size: "10Gi"}})
	}
	// kvo-production-payments-db-data is 31 characters: the label keeps 26. The auditor's case.
	err := claim("production", "payments-db-data")
	if code(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "kvo-production-payments-db-data is 31 characters and the label keeps 26") {
		t.Fatalf("auditor's case: %v", err)
	}
	// Exactly 26 fits, 27 doesn't. kvo-dev- is 8: a claim of 18 and one of 19 characters.
	if err := claim("dev", "abcdefghijklmnopqr"); err != nil { // 26
		t.Fatalf("26 characters: %v", err)
	}
	if err := claim("dev", "abcdefghijklmnopqrs"); code(err) != http.StatusUnprocessableEntity { // 27
		t.Fatalf("27 characters: %v", err)
	}
	// Local claims have no provider label: any name that is valid.
	for _, n := range []string{"payments-db-data", "payments-db-wal-log"} {
		if err := e.admin.Create(e.ctx, &v1.VolumeClaim{TypeMeta: accessTM("VolumeClaim"), ObjectMeta: meta.ObjectMeta{Name: n, Namespace: "production"},
			Spec: v1.VolumeClaimSpec{Class: v1.VolumeLocal, Size: "10Gi"}}); err != nil {
			t.Fatalf("a local claim %s: %v", n, err)
		}
	}
	local := &v1.Silo{TypeMeta: accessTM("Silo"), ObjectMeta: meta.ObjectMeta{Name: "payments-db", Namespace: "production"},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "nginx:1.27"},
			Volumes: []v1.Volume{{Name: "data", Claim: "payments-db-data", MountPath: "/data"}, {Name: "wal", Claim: "payments-db-wal-log", MountPath: "/wal"}}}}
	if err := e.admin.Create(e.ctx, local); err != nil {
		t.Fatalf("local volumes: %v", err)
	}
	// A SiloSet's claim templates: instance pool-12's claim abcdef-pool-12 makes kvo-dev-abcdef-pool-12 (22).
	set := func(instances int, tpl string) *v1.SiloSet {
		return &v1.SiloSet{TypeMeta: accessTM("SiloSet"), ObjectMeta: meta.ObjectMeta{Name: "pool", Namespace: "dev"},
			Spec: v1.SiloSetSpec{Instances: instances,
				Template:             v1.SiloTemplate{SiloSpec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "nginx:1.27"}, Volumes: []v1.Volume{{Name: "data", Claim: tpl, MountPath: "/data"}}}},
				VolumeClaimTemplates: []v1.VolumeClaimTemplate{{Name: tpl, Spec: v1.VolumeClaimSpec{Class: "linode-block", Size: "1Gi"}}}}}
	}
	if err := e.admin.Create(e.ctx, set(12, "abcdefghijk")); code(err) != http.StatusUnprocessableEntity { // kvo-dev-abcdefghijk-pool-12 = 27
		t.Fatalf("set: %v", err)
	}
	if err := e.admin.Create(e.ctx, set(12, "abcdef")); err != nil { // 22
		t.Fatalf("set that fits: %v", err)
	}
}
