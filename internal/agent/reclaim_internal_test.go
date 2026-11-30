package agent

import (
	"context"
	"testing"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// keeperRT is a runtime that can keep a silo's local volumes past it (kri.VolumeKeeper), and
// records which delete it was asked for.
type keeperRT struct {
	*fake.Runtime
	kept, deleted int
}

func (k *keeperRT) Delete(ctx context.Context, id kri.ID) error {
	k.deleted++
	return k.Runtime.Delete(ctx, id)
}

func (k *keeperRT) DeleteKeepingVolumes(ctx context.Context, id kri.ID) error {
	k.kept++
	return k.Runtime.Delete(ctx, id)
}

// A deleted silo's local volumes follow the local class's reclaimPolicy: Retain (no object, or
// one saying Retain) keeps them on the host, Delete removes them. A copy that goes because the
// store has it elsewhere or not at all (a restore older than the silo) keeps its local volumes
// whatever the policy (the owner: a restored worker's local disk "can be saved").
func TestADeletedSilosLocalVolumesFollowTheLocalReclaimPolicy(t *testing.T) {
	for _, c := range []struct {
		name   string
		policy func() string
		fate   volumeFate
		keeps  bool
	}{
		{"deleted, no local class object (Retain)", nil, volumesByPolicy, true},
		{"deleted, local says Retain", func() string { return v1.ReclaimRetain }, volumesByPolicy, true},
		{"deleted, local says Delete", func() string { return v1.ReclaimDelete }, volumesByPolicy, false},
		{"gone or placed elsewhere: its local volumes stay whatever the policy", func() string { return v1.ReclaimDelete }, volumesStay, true},
		{"a copy that holds none of its own", nil, volumesGo, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			rt := &keeperRT{Runtime: fake.New()}
			g := newGuardRig(t, rt, func(a *Agent) { a.LocalReclaim = c.policy })
			s := g.create(guardSilo("db", func(s *v1.Silo) {
				s.Spec.Volumes = []v1.Volume{{Name: "data", Class: v1.VolumeLocal, Size: "1Gi", MountPath: "/data"}}
			}), "hv1", "")
			id := idOf(s)
			if err := rt.Create(g.ctx, kri.Spec{ID: id, Image: "ubuntu-24.04"}); err != nil {
				t.Fatal(err)
			}
			if err := g.a.forgetCopy(g.ctx, rt, id, s, c.fate); err != nil {
				t.Fatal(err)
			}
			if (rt.kept == 1) != c.keeps || rt.kept+rt.deleted != 1 {
				t.Fatalf("kept %d, deleted %d; want keeps=%v", rt.kept, rt.deleted, c.keeps)
			}
		})
	}
}
