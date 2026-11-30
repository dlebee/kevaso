package apiserver_test

import (
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// A Provider a StorageClass names, and a StorageClass a silo's volume is on, can't be deleted:
// their volumes would be left with nothing to reach them. Once nothing uses them, they go.
func TestProvidersAndClassesInUseAreNotDeleted(t *testing.T) {
	c, ctx := setup(t)
	sha := strings.Repeat("ab", 32)
	p := &v1.Provider{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Provider"}, ObjectMeta: meta.ObjectMeta{Name: "juicefs"},
		Spec: v1.ProviderSpec{Version: "1", Drivers: []string{"ksi"},
			NodeSide: &v1.ProviderSide{Sources: []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "https://example.com/n", SHA256: sha}}}}}
	sc := &v1.StorageClass{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "StorageClass"}, ObjectMeta: meta.ObjectMeta{Name: "shared"},
		Spec: v1.StorageClassSpec{Provider: "juicefs", Driver: "juicefs"}}
	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: "notes", Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "busybox:1.36"},
			Volumes: []v1.Volume{{Name: "data", Class: "shared", Size: "1Gi", MountPath: "/data"}}}}
	for _, o := range []meta.Object{p, sc, s} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Delete(ctx, "Provider", "", "juicefs"); err == nil || !strings.Contains(err.Error(), "provider juicefs is in use: StorageClass shared names it") {
		t.Fatalf("deleting a Provider a class names: %v", err)
	}
	if err := c.Delete(ctx, "StorageClass", "", "shared"); err == nil || !strings.Contains(err.Error(), "StorageClass shared is in use: the volumes of silo dev/notes are on it") {
		t.Fatalf("deleting a class a silo uses: %v", err)
	}
	if err := c.Delete(ctx, "Silo", "dev", "notes"); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, "StorageClass", "", "shared"); err != nil {
		t.Fatalf("an unused class: %v", err)
	}
	if err := c.Delete(ctx, "Provider", "", "juicefs"); err != nil {
		t.Fatalf("an unused Provider: %v", err)
	}
}
