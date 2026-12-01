package integration

import (
	"context"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/drivertest"
)

// makeClaim makes VolumeClaim ns/name on class (a silo's provider volume is a claim's, the owner's P2).
func makeClaim(ctx context.Context, t *testing.T, c *client.Client, ns, name, class, size string) {
	t.Helper()
	if err := c.Create(ctx, &v1.VolumeClaim{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "VolumeClaim"},
		ObjectMeta: meta.ObjectMeta{Name: name, Namespace: ns}, Spec: v1.VolumeClaimSpec{Class: class, Size: size}}); err != nil {
		t.Fatalf("claim %s: %v", name, err)
	}
}

// fakeStorageClasses makes a StorageClass for each of the fake provider's storage drivers, named
// like the driver: a silo's volume names a StorageClass, which picks the provider's driver. Their
// volumes are deleted with their silo (reclaimPolicy Delete; the default, Retain, would keep them).
func fakeStorageClasses(ctx context.Context, t *testing.T, c *client.Client) {
	t.Helper()
	for _, d := range []string{drivertest.ClassBlock, drivertest.ClassShare} {
		sc := &v1.StorageClass{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "StorageClass"},
			ObjectMeta: meta.ObjectMeta{Name: d}, Spec: v1.StorageClassSpec{Provider: drivertest.Name, Driver: d, ReclaimPolicy: v1.ReclaimDelete}}
		if err := c.Create(ctx, sc); err != nil && !client.IsAlreadyExists(err) {
			t.Fatalf("StorageClass %s: %v", d, err)
		}
	}
}
