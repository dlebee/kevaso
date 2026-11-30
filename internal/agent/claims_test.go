package agent_test

import (
	"context"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// claimVolumes makes a VolumeClaim (SILO-VOLUME) for each of s's volumes on a provider's class and
// names it in their place (the owner's P2: a silo's provider volume is a claim's; the API server
// fills its class and size back in from the claim).
func claimVolumes(t *testing.T, ctx context.Context, c *client.Client, s *v1.Silo) {
	t.Helper()
	for i := range s.Spec.Volumes {
		v := &s.Spec.Volumes[i]
		if v.Claim != "" || v.Class == "" || v.Class == v1.VolumeLocal {
			continue
		}
		name := s.Name + "-" + v.Name
		size := v.Size
		if size == "" {
			size = "1Gi"
		}
		err := c.Create(ctx, &v1.VolumeClaim{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "VolumeClaim"},
			ObjectMeta: meta.ObjectMeta{Name: name, Namespace: s.Namespace}, Spec: v1.VolumeClaimSpec{Class: v.Class, Size: size}})
		if err != nil && !client.IsAlreadyExists(err) {
			t.Fatalf("claim %s: %v", name, err)
		}
		v.Claim, v.Class, v.Size = name, "", ""
	}
}
