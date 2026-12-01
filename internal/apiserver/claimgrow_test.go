package apiserver_test

import (
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// A claim may ask for more when its class says allowVolumeExpansion (the local class too, by its
// object), never less; so may its Volume's size, never less. Nothing else of either changes.
func TestAClaimGrowsOnlyWhereItsClassAllowsIt(t *testing.T) {
	c, ctx := setup(t)
	for _, sc := range []*v1.StorageClass{
		{ObjectMeta: meta.ObjectMeta{Name: "grows"}, Spec: v1.StorageClassSpec{Provider: "juicefs", Driver: "juicefs", AllowVolumeExpansion: true}},
		{ObjectMeta: meta.ObjectMeta{Name: v1.VolumeLocal}, Spec: v1.StorageClassSpec{AllowVolumeExpansion: true}},
	} {
		sc.TypeMeta = meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "StorageClass"}
		if err := c.Create(ctx, sc); err != nil {
			t.Fatalf("StorageClass %s: %v", sc.Name, err)
		}
	}
	for _, class := range []string{"grows", v1.VolumeLocal} {
		name := "data-" + class
		makeClaim(t, c, ctx, "dev", name, class)
		var cl v1.VolumeClaim
		if err := c.Get(ctx, "VolumeClaim", "dev", name, &cl); err != nil {
			t.Fatal(err)
		}
		cl.Spec.Size = "5Gi"
		if err := c.Update(ctx, &cl); err != nil {
			t.Fatalf("%s: growing a claim its class allows to grow: %v", class, err)
		}
		if err := c.Get(ctx, "VolumeClaim", "dev", name, &cl); err != nil {
			t.Fatal(err)
		}
		cl.Spec.Size = "2Gi"
		if err := c.Update(ctx, &cl); !client.IsInvalid(err) || !strings.Contains(err.Error(), "can only grow") {
			t.Fatalf("%s: shrinking a claim: %v", class, err)
		}
	}
	vol := &v1.StorageVolume{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Volume"}, ObjectMeta: meta.ObjectMeta{Name: "vol-1"},
		Spec: v1.StorageVolumeSpec{Class: "grows", Size: "1Gi"}}
	if err := c.Create(ctx, vol); err != nil {
		t.Fatal(err)
	}
	vol.Spec.Size = "3Gi"
	if err := c.Update(ctx, vol); err != nil {
		t.Fatalf("growing a Volume: %v", err)
	}
	if err := c.Get(ctx, "Volume", "", "vol-1", vol); err != nil {
		t.Fatal(err)
	}
	vol.Spec.Size = "1Gi"
	if err := c.Update(ctx, vol); !client.IsInvalid(err) || !strings.Contains(err.Error(), "can only grow") {
		t.Fatalf("shrinking a Volume: %v", err)
	}
}
