package apiserver_test

import (
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// The owner's P2: a silo's volume on a provider's class is a claim's. The claim must exist (made
// first); the API server writes its class and size into the silo's volume; a class written beside
// it must be the claim's; a claim is one silo's at a time; a claim's spec doesn't change; and a
// StorageClass with claims or Volumes on it isn't deleted.
func TestASilosProviderVolumeIsAClaims(t *testing.T) {
	c, ctx := setup(t)
	silo := func(name, claim, class string) *v1.Silo {
		s := newSilo(name)
		s.Spec.Runtime, s.Spec.VM, s.Spec.Container = "docker", nil, &v1.ContainerSource{Image: "nginx:1.27"}
		s.Spec.Volumes = []v1.Volume{{Name: "data", Claim: claim, Class: class, MountPath: "/data"}}
		return s
	}
	if err := c.Create(ctx, silo("db", "db-data", "")); code(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "make the VolumeClaim first") {
		t.Fatalf("a claim that doesn't exist: %v", err)
	}
	makeClaim(t, c, ctx, "dev", "db-data", "juicefs")
	if err := c.Create(ctx, silo("db", "db-data", "linode-block")); code(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "its claim db-data is on juicefs") {
		t.Fatalf("another class beside the claim: %v", err)
	}
	if err := c.Create(ctx, silo("db", "db-data", "")); err != nil {
		t.Fatal(err)
	}
	var got v1.Silo
	if err := c.Get(ctx, "Silo", "dev", "db", &got); err != nil {
		t.Fatal(err)
	}
	if v := got.Spec.Volumes[0]; v.Class != "juicefs" || v.Size != "1Gi" {
		t.Fatalf("class and size not from the claim: %+v", v)
	}
	if err := c.Create(ctx, silo("db2", "db-data", "")); code(err) != http.StatusConflict || !strings.Contains(err.Error(), "used by silo db") {
		t.Fatalf("a second silo on the claim: %v", err)
	}
	var cl v1.VolumeClaim
	if err := c.Get(ctx, "VolumeClaim", "dev", "db-data", &cl); err != nil {
		t.Fatal(err)
	}
	cl.Spec.Size = "2Gi"
	if err := c.Update(ctx, &cl); !client.IsInvalid(err) || !strings.Contains(err.Error(), "doesn't allow a claim to grow") {
		t.Fatalf("a claim grown on a class with no allowVolumeExpansion: %v", err)
	}
	cl.Spec.Size, cl.Spec.Class = "1Gi", "other"
	if err := c.Update(ctx, &cl); !client.IsInvalid(err) || !strings.Contains(err.Error(), "class and the Volume it names can't change") {
		t.Fatalf("a claim's class changed: %v", err)
	}
	sc := &v1.StorageClass{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "StorageClass"}, ObjectMeta: meta.ObjectMeta{Name: "juicefs"},
		Spec: v1.StorageClassSpec{Provider: "juicefs", Driver: "juicefs"}}
	if err := c.Create(ctx, sc); err != nil {
		t.Fatal(err)
	}
	cl.Spec.Size, cl.Spec.Class = "2Gi", "juicefs"
	if err := c.Update(ctx, &cl); !client.IsInvalid(err) || !strings.Contains(err.Error(), "doesn't allow a claim to grow") {
		t.Fatalf("a claim grown on a class whose object doesn't allow it: %v", err)
	}
	if err := c.Delete(ctx, "Silo", "dev", "db"); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, "StorageClass", "", "juicefs"); code(err) != http.StatusConflict || !strings.Contains(err.Error(), "claim dev/db-data") {
		t.Fatalf("deleting a class a claim is on: %v", err)
	}
}
