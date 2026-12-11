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
			NodeSide: &v1.ProviderSide{Runtime: v1.RuntimeProcess, Sources: []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "https://example.com/n", SHA256: sha}}}}}
	sc := &v1.StorageClass{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "StorageClass"}, ObjectMeta: meta.ObjectMeta{Name: "shared"},
		Spec: v1.StorageClassSpec{Provider: "juicefs", Driver: "juicefs"}}
	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: "notes", Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "busybox:1.36"},
			Volumes: []v1.Volume{{Name: "data", Claim: "notes-data", MountPath: "/data"}}}}
	claim := &v1.VolumeClaim{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "VolumeClaim"}, ObjectMeta: meta.ObjectMeta{Name: "notes-data", Namespace: "dev"},
		Spec: v1.VolumeClaimSpec{Class: "shared", Size: "1Gi"}}
	for _, o := range []meta.Object{p, sc, claim, s} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Delete(ctx, "Provider", "", "juicefs"); err == nil || !strings.Contains(err.Error(), "provider juicefs is in use: StorageClass shared;") {
		t.Fatalf("deleting a Provider a class names: %v", err)
	}
	// The silo and its claim at once (seen on bare metal: the refusal named only the silo, and
	// deleting the silo left the claim on the class), in the order they go.
	if err := c.Delete(ctx, "StorageClass", "", "shared"); err == nil || !strings.Contains(err.Error(),
		"StorageClass shared is in use: silo dev/notes, claim dev/notes-data are on it; delete the silos, then their claims") {
		t.Fatalf("deleting a class a silo uses: %v", err)
	}
	if err := c.Delete(ctx, "Silo", "dev", "notes"); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, "StorageClass", "", "shared"); err == nil || !strings.Contains(err.Error(), "claim dev/notes-data") {
		t.Fatalf("deleting a class a claim is on: %v", err)
	}
	if err := c.Delete(ctx, "VolumeClaim", "dev", "notes-data"); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, "StorageClass", "", "shared"); err != nil {
		t.Fatalf("an unused class: %v", err)
	}
	if err := c.Delete(ctx, "Provider", "", "juicefs"); err != nil {
		t.Fatalf("an unused Provider: %v", err)
	}
}

// A Provider whose balancers, addresses or DNS records are in use isn't deleted either: they are
// deleted at the provider only while it runs, so deleting it first would leave them there and
// what uses them waiting on its finalizer for good. Each user is named; once they're gone it goes.
func TestAProviderWithBalancersAddressesOrDNSIsNotDeleted(t *testing.T) {
	c, ctx := setup(t)
	sha := strings.Repeat("ab", 32)
	p := &v1.Provider{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Provider"}, ObjectMeta: meta.ObjectMeta{Name: "acme"},
		Spec: v1.ProviderSpec{Version: "1", Drivers: []string{"klbi", "kai", "kdi"},
			ControllerSide: &v1.ProviderSide{Runtime: v1.RuntimeProcess, Sources: []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "https://example.com/c", SHA256: sha}}}}}
	if err := c.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	p.Status.DNS = []string{"acme-dns"}
	if err := c.UpdateStatus(ctx, p); err != nil {
		t.Fatal(err)
	}
	users := []meta.Object{
		&v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: "shop", Namespace: "dev"},
			Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "nginx:1.27"},
				Ports:    []v1.SiloPort{{Name: "web", Port: 80}},
				Services: []v1.SiloService{{Name: "web", Type: "LoadBalancer", Ports: []v1.ServicePort{{Port: "web"}}, LoadBalancer: &v1.LoadBalancerSpec{Provider: "acme"}}}}},
		&v1.IP{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "IP"}, ObjectMeta: meta.ObjectMeta{Name: "kept", Namespace: "dev"},
			Spec: v1.IPSpec{Type: v1.IPTypeProvider, Provider: "acme", Region: "r1"}},
		&v1.IngressClass{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "IngressClass"}, ObjectMeta: meta.ObjectMeta{Name: "public"},
			Spec: v1.IngressClassSpec{Controller: v1.IngressController{Driver: "nginx", Namespace: "kevaso-system", Silo: "ingress"}, DNS: &v1.IngressDNS{Provider: "acme-dns"},
				Hosts: []v1.HostAssignment{{Host: "api.example.com", Namespaces: []string{"dev"}}}}},
		&v1.DNSRecord{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "DNSRecord"}, ObjectMeta: meta.ObjectMeta{Name: "api", Namespace: "dev"},
			Spec: v1.DNSRecordSpec{Provider: "acme-dns", Name: "api.example.com", Type: "TXT", Values: []string{"hello"}}},
	}
	for _, o := range users {
		if err := c.Create(ctx, o); err != nil {
			t.Fatalf("%s: %v", o.GetObjectMeta().Name, err)
		}
	}
	err := c.Delete(ctx, "Provider", "", "acme")
	for _, want := range []string{"provider acme is in use", "silo (its load balancer) dev/shop", "IP dev/kept", "IngressClass (its DNS) public", "DNSRecord dev/api"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("deleting a Provider in use: %v; want %q", err, want)
		}
	}
	for _, k := range [][3]string{{"Silo", "dev", "shop"}, {"IP", "dev", "kept"}, {"IngressClass", "", "public"}, {"DNSRecord", "dev", "api"}} {
		if err := c.Delete(ctx, k[0], k[1], k[2]); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Delete(ctx, "Provider", "", "acme"); err != nil {
		t.Fatalf("a Provider nothing uses: %v", err)
	}
}
