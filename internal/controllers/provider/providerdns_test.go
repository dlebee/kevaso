package provider_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/controllers/provider"
	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/sdk/drivertest"
)

// The DNS names a registered side serves are written on its Provider (status.dns), so the API
// knows which Provider an IngressClass publishes through.
func TestProviderDNSWritesWhatTheSideServes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	t.Cleanup(cancel)
	c := client.New(ts.URL)
	p := &v1.Provider{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Provider"}, ObjectMeta: meta.ObjectMeta{Name: "fake"},
		Spec: v1.ProviderSpec{Version: "1", Drivers: []string{"kdi"},
			ControllerSide: &v1.ProviderSide{Runtime: v1.RuntimeProcess, Sources: []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "https://example.com/c", SHA256: strings.Repeat("ab", 32)}}}}}
	if err := c.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	reg := &plugins.Registry{}
	if err := reg.Add(ctx, plugins.Local("fake", "0.0.0", drivertest.New())); err != nil {
		t.Fatal(err)
	}
	inf := informer.New(c, "Provider")
	go inf.Run(ctx)
	if !inf.WaitSynced(ctx) {
		t.Fatal("never synced")
	}
	(&provider.ProviderDNS{Client: c, Providers: inf, Plugins: reg}).Sync(ctx)
	var got v1.Provider
	if err := c.Get(ctx, "Provider", "", "fake", &got); err != nil || strings.Join(got.Status.DNS, ",") != "fake-dns" {
		t.Fatalf("status.dns %v %v", got.Status.DNS, err)
	}
}
