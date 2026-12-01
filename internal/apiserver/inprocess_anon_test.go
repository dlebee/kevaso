package apiserver_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/issuer"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/store"
)

// On the lab's one-host control plane (a system node that runs silos), the example operator's
// silo got "Forbidden: host:epyc (worker): a worker may not read LeaderLease": its requests went
// through the worker's in-process client, whose connection is the host's identity, so the silo's
// own token was never looked at. A request through InProcessAnonymous is the token's alone, and
// without one it is nobody.
func TestInProcessAnonymousIsTheTokenNotTheHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	ca, err := pki.NewCA("test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory(0)
	iss, err := issuer.New(ctx, st, clock.Real{}, "https://placeholder")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := apiserver.NewWithAuth(st, clock.Real{}, &apiserver.Auth{CA: ca, Issuer: iss})
	if err != nil {
		t.Fatal(err)
	}
	admin, closeAdmin := srv.InProcess()
	t.Cleanup(closeAdmin)
	for _, o := range []meta.Object{
		&v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "ops"}},
		&v1.ServiceAccount{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "ServiceAccount"}, ObjectMeta: meta.ObjectMeta{Name: "ctl", Namespace: "ops"}},
	} {
		if err := admin.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	tok, _, err := iss.ServiceAccountToken(ctx, "ops", "ctl", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	whoami := func(c *client.Client, token string) (client.WhoAmI, error) {
		c.Token = func(context.Context) (string, error) { return token, nil }
		var who client.WhoAmI
		return who, c.Call(ctx, http.MethodGet, "/auth/whoami", nil, &who)
	}

	host, closeHost := srv.InProcessAs(pki.Identity{Type: "host", Name: "epyc", Role: "worker"})
	t.Cleanup(closeHost)
	if who, err := whoami(host, tok); err != nil || who.Type != "host" {
		t.Fatalf("through the host's in-process client: %+v %v (the connection is the host: why the silo needs its own way)", who, err)
	}

	anon, closeAnon := srv.InProcessAnonymous()
	t.Cleanup(closeAnon)
	if who, err := whoami(anon, tok); err != nil || who.Type != "serviceaccount" || who.Name != "system:serviceaccount:ops:ctl" {
		t.Errorf("a silo's token through InProcessAnonymous: %+v %v, want the service account", who, err)
	}
	if who, err := whoami(anon, ""); err == nil {
		t.Errorf("no token through InProcessAnonymous: %+v, want refused", who)
	}
}
