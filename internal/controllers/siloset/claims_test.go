package siloset_test

import (
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// A SiloSet's volumeClaimTemplates (the owner's P2, Kubernetes' volumeClaimTemplates): each
// instance gets its own claim, TEMPLATE-SILO, made before it, and its volume names that claim.
// A second look changes nothing (the instance's spec is decided with its own claim).
func TestEachInstanceGetsItsOwnClaim(t *testing.T) {
	e := newSetEnv(t)
	set := &v1.SiloSet{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "SiloSet"}, ObjectMeta: meta.ObjectMeta{Name: "rpc", Namespace: "web3"},
		Spec: v1.SiloSetSpec{Instances: 2,
			Template: v1.SiloTemplate{SiloSpec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "geth:1"},
				Volumes: []v1.Volume{{Name: "chain", Claim: "chain", MountPath: "/data"}}}},
			VolumeClaimTemplates: []v1.VolumeClaimTemplate{{Name: "chain", Spec: v1.VolumeClaimSpec{Class: "linode-block", Size: "100Gi"}}}}}
	e.must(e.c.Create(e.ctx, set))
	e.reconcile(e.ctl()) // its finalizer
	e.reconcile(e.ctl()) // its instances
	silos := e.silos()
	if len(silos) != 2 {
		t.Fatalf("%d instances", len(silos))
	}
	for _, s := range silos {
		want := v1.InstanceClaim("chain", s.Name)
		if v := s.Spec.Volumes[0]; v.Claim != want || v.Class != "linode-block" || v.Size != "100Gi" {
			t.Fatalf("%s's volume: %+v, want claim %s (its class and size filled in)", s.Name, v, want)
		}
		var cl v1.VolumeClaim
		e.must(e.c.Get(e.ctx, "VolumeClaim", "web3", want, &cl))
		if cl.Spec.Class != "linode-block" || cl.Spec.Size != "100Gi" || len(cl.OwnerReferences) != 0 {
			t.Fatalf("claim %s: %+v (owners %v)", want, cl.Spec, cl.OwnerReferences)
		}
	}
	before := e.silos()
	e.reconcile(e.ctl())
	after := e.silos()
	for i := range before {
		if before[i].ResourceVersion != after[i].ResourceVersion {
			t.Fatalf("a second look changed %s", after[i].Name)
		}
	}
}
