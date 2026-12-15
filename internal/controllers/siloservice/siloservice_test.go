package siloservice_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	servicecontroller "kevaso.com/core/internal/controllers/service"
	"kevaso.com/core/internal/controllers/siloservice"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/store"
)

func tm(k string) meta.TypeMeta { return meta.TypeMeta{APIVersion: v1.APIVersion, Kind: k} }

// game is a silo like a real one: a web port behind an ingress, an API, and a pool of UDP game
// ports on its worker's external address.
func game() *v1.Silo {
	return &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: "game", Namespace: "play"},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "docker.io/library/nginx:1.27"},
			Ports: []v1.SiloPort{{Name: "web", Port: 8000}, {Name: "api", Port: 8080}, {Name: "download", Port: 8100},
				{Name: "enet1", Port: 7777, Protocol: "UDP"}, {Name: "enet2", Port: 7778, Protocol: "UDP"}},
			Services: []v1.SiloService{
				{Name: "api", Ports: []v1.ServicePort{{Port: "api"}}},
				{Name: "download", Ports: []v1.ServicePort{{Port: "download"}}},
				{Name: "web", Ports: []v1.ServicePort{{Port: "web"}}},
				{Name: "game", Type: v1.ServiceHostPort, Ports: []v1.ServicePort{{Port: "enet1"}, {Port: "enet2"}}},
			}}}
}

type env struct {
	ctx        context.Context
	comp, root *client.Client
	ctl        *siloservice.Controller
	silos, svc *informer.Informer
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	ca, err := pki.NewCA("test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := apiserver.NewWithAuth(store.NewMemory(0), clock.Real{}, &apiserver.Auth{CA: ca})
	if err != nil {
		t.Fatal(err)
	}
	comp, done := srv.InProcess()
	t.Cleanup(done)
	root, doneRoot := srv.InProcessAs(pki.Identity{Type: "user", Name: "root", Role: "cluster-admin"})
	t.Cleanup(doneRoot)
	if err := comp.Create(ctx, &v1.Namespace{TypeMeta: tm("Namespace"), ObjectMeta: meta.ObjectMeta{Name: "play"}}); err != nil {
		t.Fatal(err)
	}
	e := &env{ctx: ctx, comp: comp, root: root, silos: informer.New(comp, "Silo"), svc: informer.New(comp, "Service")}
	go e.silos.Run(ctx)
	go e.svc.Run(ctx)
	e.ctl = &siloservice.Controller{Client: comp, Silos: e.silos, Services: e.svc}
	return e
}

// settle runs the controller on silo play/name until the informers have caught up and a pass
// changes nothing more.
func (e *env) settle(t *testing.T, name string) {
	t.Helper()
	for i := 0; i < 50; i++ {
		before := e.svc.List()
		if _, err := e.ctl.Reconcile(e.ctx, engine.Key{Kind: "Silo", Namespace: "play", Name: name}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(40 * time.Millisecond)
		if informer.AllSynced(e.silos, e.svc) && len(before) == len(e.svc.List()) && i > 2 {
			return
		}
	}
}

func (e *env) services(t *testing.T) map[string]*v1.Service {
	t.Helper()
	out := map[string]*v1.Service{}
	raw, err := e.comp.List(e.ctx, "Service", "play")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range raw.Items {
		o, _, err := v1.Decode(r)
		if err != nil {
			t.Fatal(err)
		}
		s := o.(*v1.Service)
		out[s.Name] = s
	}
	return out
}

// The upgrade: a silo made before this controller existed gets its four Services on the
// controller's first pass, and the silo itself isn't written (its resourceVersion stays).
func TestSilosFromBeforeGetTheirServicesUntouched(t *testing.T) {
	e := newEnv(t)
	s := game()
	if err := e.comp.Create(e.ctx, s); err != nil {
		t.Fatal(err)
	}
	var before v1.Silo
	if err := e.comp.Get(e.ctx, "Silo", "play", "game", &before); err != nil {
		t.Fatal(err)
	}
	e.settle(t, "game")
	got := e.services(t)
	if len(got) != 4 {
		t.Fatalf("%d Services after the first pass, want 4 (api, download, web, game): %v", len(got), keys(got))
	}
	for _, n := range []string{"api", "download", "web", "game"} {
		g := got[n]
		if g == nil || g.Spec.Silo != "game" || g.Labels[v1.LabelSilo] != "game" || len(g.OwnerReferences) != 1 || g.OwnerReferences[0].UID != before.UID {
			t.Fatalf("%s: not the silo's: %+v", n, g)
		}
		if g.Status.Name != n+".play.kevaso" {
			t.Fatalf("%s: status.name %q", n, g.Status.Name)
		}
	}
	if g := got["game"]; g.Spec.Type != v1.ServiceHostPort || len(g.Spec.Ports) != 2 || g.Spec.Ports[0].Protocol != "UDP" {
		t.Fatalf("game: %+v", g.Spec)
	}
	var after v1.Silo
	if err := e.comp.Get(e.ctx, "Silo", "play", "game", &after); err != nil {
		t.Fatal(err)
	}
	if after.ResourceVersion != before.ResourceVersion || after.Generation != before.Generation {
		t.Fatalf("the silo was written: resourceVersion %s → %s, generation %d → %d", before.ResourceVersion, after.ResourceVersion, before.Generation, after.Generation)
	}
	// A second pass writes nothing.
	rvs := map[string]string{}
	for n, g := range got {
		rvs[n] = g.ResourceVersion
	}
	e.settle(t, "game")
	for n, g := range e.services(t) {
		if g.ResourceVersion != rvs[n] {
			t.Fatalf("%s written again by a pass with nothing to do", n)
		}
	}
}

// The silo's services change: a removed one's Service goes, a new one's comes, a changed one is put
// right. The silo deleted: they all go.
func TestServicesFollowTheSilo(t *testing.T) {
	e := newEnv(t)
	if err := e.comp.Create(e.ctx, game()); err != nil {
		t.Fatal(err)
	}
	e.settle(t, "game")
	var s v1.Silo
	if err := e.comp.Get(e.ctx, "Silo", "play", "game", &s); err != nil {
		t.Fatal(err)
	}
	s.Spec.Services = []v1.SiloService{
		{Name: "api", Ports: []v1.ServicePort{{Port: "api"}, {Port: "download"}}}, // changed
		{Name: "site", Ports: []v1.ServicePort{{Port: "web"}}},                    // new; web, download and game gone
	}
	if err := e.comp.Update(e.ctx, &s); err != nil {
		t.Fatal(err)
	}
	e.settle(t, "game")
	got := e.services(t)
	if len(got) != 2 || got["api"] == nil || got["site"] == nil || len(got["api"].Spec.Ports) != 2 {
		t.Fatalf("after the change: %v", keys(got))
	}
	if err := e.comp.Delete(e.ctx, "Silo", "play", "game"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		e.settle(t, "game")
		if len(e.services(t)) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the silo is gone and its Services stay: %v", keys(e.services(t)))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// People can't make, change or delete a silo's Service, and are told to change the silo. A
// standalone Service can't take a name a silo's service has.
func TestASilosServicesAreReadOnlyToPeople(t *testing.T) {
	e := newEnv(t)
	if err := e.comp.Create(e.ctx, game()); err != nil {
		t.Fatal(err)
	}
	e.settle(t, "game")
	var api v1.Service
	if err := e.root.Get(e.ctx, "Service", "play", "api", &api); err != nil {
		t.Fatal(err)
	}
	api.Spec.Ports[0].Port = 9999
	if err := e.root.Update(e.ctx, &api); code(err) != http.StatusForbidden || !strings.Contains(err.Error(), "silo game's") {
		t.Fatalf("a cluster-admin changing a silo's Service: %v, want 403 naming the silo", err)
	}
	if err := e.root.Delete(e.ctx, "Service", "play", "api"); code(err) != http.StatusForbidden || !strings.Contains(err.Error(), "silo game's") {
		t.Fatalf("a cluster-admin deleting a silo's Service: %v, want 403 naming the silo", err)
	}
	forged := &v1.Service{TypeMeta: tm("Service"), ObjectMeta: meta.ObjectMeta{Name: "fake", Namespace: "play"},
		Spec: v1.ServiceSpec{Silo: "game", Ports: []v1.ServicePortSpec{{Name: "x", Port: 1}}}}
	if err := e.root.Create(e.ctx, forged); code(err) != http.StatusForbidden {
		t.Fatalf("a person making a Service with spec.silo: %v, want 403", err)
	}
	clash := &v1.Service{TypeMeta: tm("Service"), ObjectMeta: meta.ObjectMeta{Name: "web", Namespace: "play"},
		Spec: v1.ServiceSpec{Selector: map[string]string{"app": "x"}, Ports: []v1.ServicePortSpec{{Name: "http", Port: 80}}}}
	if err := e.root.Create(e.ctx, clash); err == nil {
		t.Fatal("a standalone Service took the name of a silo's service")
	}
	hp := &v1.Service{TypeMeta: tm("Service"), ObjectMeta: meta.ObjectMeta{Name: "hp", Namespace: "play"},
		Spec: v1.ServiceSpec{Selector: map[string]string{"app": "x"}, Type: v1.ServiceHostPort, Ports: []v1.ServicePortSpec{{Name: "http", Port: 80}}}}
	if err := e.root.Create(e.ctx, hp); err == nil {
		t.Fatal("a standalone Service of type HostPort was accepted")
	}
	// The silo's own update still goes through with its Services there (they hold no name of their own).
	var s v1.Silo
	if err := e.root.Get(e.ctx, "Silo", "play", "game", &s); err != nil {
		t.Fatal(err)
	}
	s.Labels = map[string]string{"tier": "game"}
	if err := e.root.Update(e.ctx, &s); err != nil {
		t.Fatalf("updating a silo whose Services exist: %v", err)
	}
}

func code(err error) int {
	var se *client.Error
	if errors.As(err, &se) {
		return se.Code
	}
	return 0
}

func keys(m map[string]*v1.Service) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// The service controller leaves a silo's Service alone: no virtual IP, no node port, no endpoints
// or condition of its own. Only the silo's Service controller writes it.
func TestTheServiceControllerSkipsASilosService(t *testing.T) {
	e := newEnv(t)
	if err := e.comp.Create(e.ctx, game()); err != nil {
		t.Fatal(err)
	}
	e.settle(t, "game")
	before := e.services(t)
	sc := &servicecontroller.Controller{Client: e.comp, Services: e.svc, Silos: e.silos, Clock: clock.Real{}}
	for n := range before {
		if _, err := sc.Reconcile(e.ctx, engine.Key{Kind: "Service", Namespace: "play", Name: n}); err != nil {
			t.Fatal(err)
		}
	}
	for n, g := range e.services(t) {
		if g.ResourceVersion != before[n].ResourceVersion || g.Status.ClusterIP != "" || len(g.Status.NodePorts) > 0 || len(g.Status.Conditions) > 0 {
			t.Fatalf("%s: the service controller wrote it: %+v", n, g.Status)
		}
	}
}

// In an upgrade the system nodes go first, so for a while the workers run an older kevasod, which
// would take a silo's Service for a standalone one. So the Services wait until every host runs a
// kevasod that knows them (Since), and go again while an older host is in the cluster (one that
// joined later). Nothing else changes meanwhile.
func TestServicesWaitForEveryHostToBeAsNew(t *testing.T) {
	e := newEnv(t)
	hosts := informer.New(e.comp, "Host")
	go hosts.Run(e.ctx)
	e.ctl.Hosts, e.ctl.Version = hosts, "v0.1.0-rc.22"
	host := func(name, version string) {
		t.Helper()
		var h v1.Host
		err := e.comp.Get(e.ctx, "Host", "", name, &h)
		if client.IsNotFound(err) {
			h = v1.Host{TypeMeta: tm("Host"), ObjectMeta: meta.ObjectMeta{Name: name},
				Spec: v1.HostSpec{ExternalIP: "203.0.113.9", Components: v1.HostComponents{Worker: &v1.WorkerSpec{Runtimes: []v1.RuntimeSpec{{Name: "docker"}}}}}}
			if err := e.comp.Create(e.ctx, &h); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		h.Status.Version = version
		if err := e.comp.UpdateStatus(e.ctx, &h); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if o, ok := hosts.Get("", name); ok && o.(*v1.Host).Status.Version == version {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("the host cache never saw %s at %s", name, version)
			}
		}
	}
	host("cp", "v0.1.0-rc.22")
	host("w1", "v0.1.0-rc.21") // not upgraded yet
	if err := e.comp.Create(e.ctx, game()); err != nil {
		t.Fatal(err)
	}
	e.settle(t, "game")
	if got := e.services(t); len(got) != 0 {
		t.Fatalf("Services while w1 runs an older kevasod: %v", keys(got))
	}
	if why := e.ctl.Waiting(); !strings.Contains(why, "w1") || !strings.Contains(why, "v0.1.0-rc.21") {
		t.Fatalf("waiting says %q, want w1 and its version", why)
	}
	host("w1", "v0.1.0-rc.22") // upgraded
	e.settle(t, "game")
	if got := e.services(t); len(got) != 4 {
		t.Fatalf("%d Services once every host is as new, want 4", len(got))
	}
	host("w2", "") // joins, and hasn't said its version yet
	e.settle(t, "game")
	if got := e.services(t); len(got) != 0 {
		t.Fatalf("Services stay while a host hasn't said its version: %v", keys(got))
	}
}

// An upgrade between two releases that both know a silo's Services leaves them as they are: the
// control plane goes first, and the workers still on the release before are new enough.
func TestAnUpgradeLeavesTheServicesAlone(t *testing.T) {
	e := newEnv(t)
	hosts := informer.New(e.comp, "Host")
	go hosts.Run(e.ctx)
	e.ctl.Hosts, e.ctl.Version = hosts, "v0.1.0-rc.24"
	for _, h := range []struct{ name, version string }{{"cp", "v0.1.0-rc.24"}, {"w1", "v0.1.0-rc.23"}, {"w2", siloservice.Since}} {
		o := v1.Host{TypeMeta: tm("Host"), ObjectMeta: meta.ObjectMeta{Name: h.name},
			Spec: v1.HostSpec{ExternalIP: "203.0.113.9", Components: v1.HostComponents{Worker: &v1.WorkerSpec{Runtimes: []v1.RuntimeSpec{{Name: "docker"}}}}}}
		if err := e.comp.Create(e.ctx, &o); err != nil {
			t.Fatal(err)
		}
		o.Status.Version = h.version
		if err := e.comp.UpdateStatus(e.ctx, &o); err != nil {
			t.Fatal(err)
		}
	}
	reported := func() bool { // every host in the cache, with the version it reported (not only created)
		n := 0
		for _, o := range hosts.List() {
			if o.(*v1.Host).Status.Version != "" {
				n++
			}
		}
		return n == 3
	}
	for deadline := time.Now().Add(5 * time.Second); !reported(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the host cache never saw the hosts' versions")
		}
	}
	if why := e.ctl.Waiting(); why != "" {
		t.Fatalf("waiting in the middle of an upgrade: %q", why)
	}
	if err := e.comp.Create(e.ctx, game()); err != nil {
		t.Fatal(err)
	}
	e.settle(t, "game")
	if got := e.services(t); len(got) != 4 {
		t.Fatalf("%d Services with workers one release behind, want 4", len(got))
	}
}
