package apiserver_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
)

// A host deleted during a restore with ?confirmOff=true is recorded on the gate as confirmed off:
// kvoadm restore status stops waiting for it. Without it, it deletes as any host (nothing waits on
// a restore: the restored state is the desired state).
func TestAConfirmedOffHostDeleteIsRecordedOnTheRestoreGate(t *testing.T) {
	ctx := context.Background()
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c := client.New(ts.URL)
	if err := c.Create(ctx, ns("dev")); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, host("hv1")); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"},
		ObjectMeta: meta.ObjectMeta{Name: "web", Namespace: "dev"},
		Spec:       v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "app"}}}); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, &v1.RestoreGate{
		TypeMeta:   meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "RestoreGate"},
		ObjectMeta: meta.ObjectMeta{Name: v1.RestoreGateName},
		Spec: v1.RestoreGateSpec{
			History: "h2", Started: time.Now().Add(time.Hour).UTC(), NoHostsAdded: true, Required: []string{"hv1"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, "Host", "", "hv1", client.Precondition{ConfirmOff: true}); err != nil {
		t.Fatalf("delete with confirmation: %v", err)
	}
	var g v1.RestoreGate
	if err := c.Get(ctx, "RestoreGate", "", v1.RestoreGateName, &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Spec.ConfirmedOff) != 1 || g.Spec.ConfirmedOff[0] != "hv1" {
		t.Fatalf("confirmed off: %+v", g.Spec.ConfirmedOff)
	}
}
