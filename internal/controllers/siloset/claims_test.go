package siloset_test

import (
	"strings"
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

// The owner, unlike a StatefulSet: a volumeClaimTemplate's size may grow (where its class lets
// claims grow), and every existing instance's claim grows with it; a new instance's claim is made
// at the new size. It never shrinks, and its class doesn't change. The instances themselves are
// left as they are (nothing restarts for it).
func TestATemplateGrowsEveryInstancesClaim(t *testing.T) {
	e := newSetEnv(t)
	for _, sc := range []v1.StorageClass{
		{ObjectMeta: meta.ObjectMeta{Name: "grows"}, Spec: v1.StorageClassSpec{Provider: "linode", Driver: "block", AllowVolumeExpansion: true}},
		{ObjectMeta: meta.ObjectMeta{Name: "fixed"}, Spec: v1.StorageClassSpec{Provider: "linode", Driver: "block"}},
	} {
		sc.TypeMeta = meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "StorageClass"}
		e.must(e.c.Create(e.ctx, &sc))
	}
	set := &v1.SiloSet{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "SiloSet"}, ObjectMeta: meta.ObjectMeta{Name: "rpc", Namespace: "web3"},
		Spec: v1.SiloSetSpec{Instances: 2,
			Template: v1.SiloTemplate{SiloSpec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "geth:1"},
				Volumes: []v1.Volume{{Name: "chain", Claim: "chain", MountPath: "/data"}, {Name: "logs", Claim: "logs", MountPath: "/logs"}}}},
			VolumeClaimTemplates: []v1.VolumeClaimTemplate{
				{Name: "chain", Spec: v1.VolumeClaimSpec{Class: "grows", Size: "100Gi"}},
				{Name: "logs", Spec: v1.VolumeClaimSpec{Class: "fixed", Size: "1Gi"}}}}}
	e.must(e.c.Create(e.ctx, set))
	e.reconcile(e.ctl())
	e.reconcile(e.ctl())
	before := e.silos()
	cur := func() *v1.SiloSet {
		var s v1.SiloSet
		e.must(e.c.Get(e.ctx, "SiloSet", "web3", "rpc", &s))
		return &s
	}
	refused := func(why string, mutate func(*v1.SiloSet)) {
		t.Helper()
		s := cur()
		mutate(s)
		if err := e.c.Update(e.ctx, s); err == nil || !strings.Contains(err.Error(), why) {
			t.Fatalf("want a refusal saying %q, got %v", why, err)
		}
	}
	refused("can only grow", func(s *v1.SiloSet) { s.Spec.VolumeClaimTemplates[0].Spec.Size = "50Gi" })
	refused("class", func(s *v1.SiloSet) { s.Spec.VolumeClaimTemplates[0].Spec.Class = "fixed" })
	refused("class fixed doesn't allow a claim to grow", func(s *v1.SiloSet) { s.Spec.VolumeClaimTemplates[1].Spec.Size = "2Gi" })

	s := cur()
	s.Spec.VolumeClaimTemplates[0].Spec.Size = "200Gi"
	e.must(e.c.Update(e.ctx, s))
	e.reconcile(e.ctl())
	for _, inst := range before {
		var cl v1.VolumeClaim
		e.must(e.c.Get(e.ctx, "VolumeClaim", "web3", v1.InstanceClaim("chain", inst.Name), &cl))
		if cl.Spec.Size != "200Gi" {
			t.Fatalf("%s's claim: %+v, want 200Gi", inst.Name, cl.Spec)
		}
	}
	for i, after := range e.silos() {
		if after.ResourceVersion != before[i].ResourceVersion {
			t.Fatalf("%s was changed for its claim's grow: %+v", after.Name, after.Spec.Volumes)
		}
	}
	s = cur()
	s.Spec.Instances = 3
	e.must(e.c.Update(e.ctx, s))
	e.reconcile(e.ctl())
	var cl v1.VolumeClaim
	e.must(e.c.Get(e.ctx, "VolumeClaim", "web3", v1.InstanceClaim("chain", v1.InstanceName("rpc", 2)), &cl))
	if cl.Spec.Size != "200Gi" {
		t.Fatalf("a new instance's claim: %+v, want 200Gi", cl.Spec)
	}
}
