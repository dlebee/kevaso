package provider_test

import (
	"context"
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
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/sdk/drivertest"
)

// The leader marks active the controller side its registry uses (w2's, reached through w2's
// tunnel) and no other, writes the Provider's summary, and deletes a HostDaemon whose host is
// gone, then all of them when the Provider goes.
func TestHostDaemonsActiveSummaryAndCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ca, err := pki.NewCA("test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := apiserver.NewWithAuth(store.NewMemory(0), clock.Real{}, &apiserver.Auth{CA: ca})
	if err != nil {
		t.Fatal(err)
	}
	cp, done := srv.InProcess()
	defer done()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []string{"w1", "w2", "w3"} {
		must(cp.Create(ctx, &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: h},
			Spec: v1.HostSpec{InternalIP: "10.0.0.1", Components: v1.HostComponents{Worker: &v1.WorkerSpec{}}}}))
	}
	p := &v1.Provider{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Provider"}, ObjectMeta: meta.ObjectMeta{Name: "fake"},
		Spec: v1.ProviderSpec{Version: "1", Drivers: []string{"ksi"},
			NodeSide:       &v1.ProviderSide{Runtime: v1.RuntimeProcess, Sources: []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "https://example.com/n", SHA256: strings.Repeat("ab", 32)}}},
			ControllerSide: &v1.ProviderSide{Runtime: v1.RuntimeProcess, Sources: []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "https://example.com/c", SHA256: strings.Repeat("ab", 32)}}}}}
	must(cp.Create(ctx, p))
	must(cp.Get(ctx, "Provider", "", "fake", p))
	daemon := func(side, host, state string) {
		hd := &v1.HostDaemon{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "HostDaemon"},
			ObjectMeta: meta.ObjectMeta{Name: v1.HostDaemonName("fake", side, host),
				OwnerReferences: []meta.OwnerReference{{APIVersion: v1.APIVersion, Kind: "Provider", Name: "fake", UID: p.UID, Controller: true}}},
			Spec: v1.HostDaemonSpec{Provider: "fake", Side: side, Host: host, Runtime: v1.RuntimeProcess, Version: "1"}}
		must(cp.Create(ctx, hd))
		must(cp.Get(ctx, "HostDaemon", "", hd.Name, hd))
		hd.Status.State = state
		must(cp.UpdateStatus(ctx, hd))
	}
	daemon(v1.SideController, "w1", v1.HostDaemonRunning)
	daemon(v1.SideController, "w2", v1.HostDaemonRunning)
	daemon(v1.SideNode, "w1", v1.HostDaemonRunning)
	daemon(v1.SideNode, "w2", v1.HostDaemonFailed)
	daemon(v1.SideNode, "w3", v1.HostDaemonRunning)

	reg := &plugins.Registry{Remote: func() []plugins.Remote {
		return []plugins.Remote{{Provider: "fake", Host: "w2", Conn: plugins.Local("fake", "0.0.0", drivertest.New())}}
	}}
	reg.Scan(ctx)
	infs := map[string]*informer.Informer{}
	for _, k := range []string{"Provider", "HostDaemon", "Host"} {
		infs[k] = informer.New(cp, k)
		go infs[k].Run(ctx)
		if !infs[k].WaitSynced(ctx) {
			t.Fatal("never synced")
		}
	}
	ctl := &provider.HostDaemons{Client: cp, Providers: infs["Provider"], Daemons: infs["HostDaemon"], Hosts: infs["Host"], Plugins: reg, Host: "cp1"}
	reconcile := func() {
		t.Helper()
		time.Sleep(100 * time.Millisecond) // the informers catch up
		if _, err := ctl.Reconcile(ctx, engine.Key{Kind: "Provider", Name: "fake"}); err != nil {
			t.Fatal(err)
		}
	}
	reconcile()
	get := func(name string) v1.HostDaemon {
		var hd v1.HostDaemon
		must(cp.Get(ctx, "HostDaemon", "", name, &hd))
		return hd
	}
	if !get("fake.controller.w2").Status.Active || get("fake.controller.w1").Status.Active {
		t.Fatal("w2's controller side, the one the registry uses, isn't the only one active")
	}
	must(cp.Get(ctx, "Provider", "", "fake", p))
	if p.Status.Nodes != (v1.ProviderSideCount{Running: 2, Total: 3}) || p.Status.Controllers != (v1.ProviderSideCount{Running: 2, Total: 2}) || p.Status.ActiveHost != "w2" {
		t.Fatalf("summary %+v", p.Status)
	}

	// w3 is removed: its HostDaemon goes.
	must(cp.Delete(ctx, "Host", "", "w3"))
	reconcile()
	var hd v1.HostDaemon
	if err := cp.Get(ctx, "HostDaemon", "", "fake.node.w3", &hd); !client.IsNotFound(err) {
		t.Fatalf("a removed host's daemon is left: %v", err)
	}

	// The Provider is deleted: all of them go.
	must(cp.Delete(ctx, "Provider", "", "fake"))
	reconcile()
	l, err := cp.List(ctx, "HostDaemon", "")
	if err != nil || len(l.Items) != 0 {
		t.Fatalf("a deleted Provider's daemons are left: %d %v", len(l.Items), err)
	}
}
