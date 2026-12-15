package ip_test

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	ipctl "kevaso.com/core/internal/controllers/ip"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/internal/store"
)

// The Service Kevaso makes for a silo's LoadBalancer service on a kept IP (loadBalancer.ip, the one
// way a Service claims an IP) claims nothing: the silo holds the IP, alone, as before.
func TestASilosServiceClaimsNoIP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	defer cancel()
	c := client.New(ts.URL)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(c.Create(ctx, &v1.Namespace{TypeMeta: tm("Namespace"), ObjectMeta: meta.ObjectMeta{Name: "d"}}))
	s := &v1.Silo{TypeMeta: tm("Silo"), ObjectMeta: meta.ObjectMeta{Name: "web", Namespace: "d"},
		Spec: v1.SiloSpec{Runtime: "cloud-hypervisor", VM: &v1.VMSource{Image: "ubuntu-24.04"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "2", Memory: "4Gi"}},
			Ports:    []v1.SiloPort{{Name: "http", Port: 80}},
			Services: []v1.SiloService{{Type: v1.ServiceLoadBalancer, LoadBalancer: &v1.LoadBalancerSpec{Provider: "cloud", IP: "web-ip"}, Ports: []v1.ServicePort{{Port: "http"}}}}}}
	must(c.Create(ctx, s))
	ip := &v1.IP{TypeMeta: tm("IP"), ObjectMeta: meta.ObjectMeta{Name: "web-ip", Namespace: "d", Finalizers: []string{v1.FinalizerIP}},
		Spec: v1.IPSpec{Type: v1.IPTypeProvider, Provider: "cloud", Region: "r1"}}
	must(c.Create(ctx, ip))
	ip.Status.Holder = &v1.IPHolder{Holder: v1.HolderSiloPrefix + s.Name, UID: s.UID, Ports: []string{"80/TCP"}}
	must(c.UpdateStatus(ctx, ip))
	for _, sv := range v1.SiloServiceObjects(s) {
		must(c.Create(ctx, sv))
	}

	live := func(kind string) *informer.Informer {
		inf := informer.New(c, kind)
		go inf.Run(ctx)
		if !inf.WaitSynced(ctx) {
			t.Fatalf("%s never synced", kind)
		}
		return inf
	}
	ctl := &ipctl.Controller{Client: c, IPs: live("IP"), Silos: live("Silo"), Services: live("Service"), Hosts: live("Host")}
	var before v1.IP
	must(c.Get(ctx, "IP", "d", "web-ip", &before))
	for i := 0; i < 5; i++ {
		if _, err := ctl.Reconcile(ctx, engine.Key{Kind: "IP", Namespace: "d", Name: "web-ip"}); err != nil && !client.IsConflict(err) {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond) // the caches see what it wrote
	}
	var now v1.IP
	must(c.Get(ctx, "IP", "d", "web-ip", &now))
	if h := now.Status.Holder; h == nil || h.Holder != v1.HolderSiloPrefix+"web" || len(now.Status.Waiting) > 0 {
		t.Fatalf("the IP's holder %+v, waiting %+v: the silo's Service claimed it too", now.Status.Holder, now.Status.Waiting)
	}
}
