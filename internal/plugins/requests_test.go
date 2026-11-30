package plugins_test

import (
	"context"
	"errors"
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
	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/internal/providers"
	"kevaso.com/core/internal/store"
)

func setup(t *testing.T) (context.Context, *client.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(func() { cancel(); ts.Close() })
	return ctx, client.New(ts.URL)
}

// The providers are what their LoadBalancerClass and DNSProvider objects declare; a class's
// networking reaches admission's questions.
func TestRegistryFromObjects(t *testing.T) {
	ctx, c := setup(t)
	tm := func(k string) meta.TypeMeta { return meta.TypeMeta{APIVersion: v1.APIVersion, Kind: k} }
	for _, o := range []meta.Object{
		&v1.LoadBalancerClass{TypeMeta: tm("LoadBalancerClass"), ObjectMeta: meta.ObjectMeta{Name: "linode-nodebalancer"},
			Spec: v1.LoadBalancerClassSpec{Provider: "linode", NodePorts: true, FiltersSources: true, Follows: "region", KeepsClientIP: false,
				Annotations: []v1.ProviderAnnotation{{Key: "nodebalancer", On: []string{"service"}}}}},
		&v1.LoadBalancerClass{TypeMeta: tm("LoadBalancerClass"), ObjectMeta: meta.ObjectMeta{Name: "linode-shared-ip"},
			Spec: v1.LoadBalancerClassSpec{Provider: "linode", Announce: true, Reserve: true, SendsFrom: true, Follows: "region",
				NoIPv6: "a /64 moves as one unit", Regions: []string{"us-ord", "ca-central"}}},
		&v1.DNSProvider{TypeMeta: tm("DNSProvider"), ObjectMeta: meta.ObjectMeta{Name: "linode"}, Spec: v1.DNSProviderSpec{Provider: "linode"}},
	} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	r := &plugins.Registry{Client: c, Classes: informer.New(c, "LoadBalancerClass"), DNSServices: informer.New(c, "DNSProvider")}
	for _, inf := range []*informer.Informer{r.Classes, r.DNSServices} {
		go inf.Run(ctx)
		inf.WaitSynced(ctx)
	}
	changed := make(chan struct{}, 4)
	r.SetOnChange(func() { changed <- struct{}{} })
	r.Sync()
	select {
	case <-changed:
	default:
		t.Fatal("no change said")
	}
	p, cl, ok := r.LoadBalancer("linode-shared-ip")
	if !ok || p.Info.Name != "linode" || !cl.Announce || !cl.Reserve || !cl.OwnHostsOnly {
		t.Fatalf("class: %+v %+v %v", p, cl, ok)
	}
	if _, ok := r.DNS("linode"); !ok {
		t.Fatal("no DNS provider")
	}
	if err := r.ValidateServiceAnnotations("linode", map[string]string{"linode.kevaso.com/nodebalancer": "edge"}); err != nil {
		t.Fatalf("a declared annotation: %v", err)
	}
	if err := r.ValidateServiceAnnotations("linode", map[string]string{"linode.kevaso.com/nodebalancr": "edge"}); err == nil {
		t.Fatal("an undeclared annotation was taken")
	}
	if err := r.ValidateProviderIP("linode", "us-ord", ""); err != nil {
		t.Fatalf("provider IP in us-ord: %v", err)
	}
	if err := r.ValidateProviderIP("linode", "us-ord", "IPv6"); err == nil || !strings.Contains(err.Error(), "a /64 moves as one unit") {
		t.Fatalf("IPv6: %v", err)
	}
	if err := r.ValidateProviderIP("linode", "eu-west", ""); err == nil {
		t.Fatal("a region the classes don't serve was taken")
	}
}

// Each call writes a request and reads its provider's answer; deleting waits for Deleted.
func TestRequestsTalkThroughRequestObjects(t *testing.T) {
	ctx, c := setup(t)
	req := &plugins.Requests{Client: c, Provider: "linode"}
	inProgress := func(err error) {
		t.Helper()
		if !errors.Is(err, providers.ErrInProgress) {
			t.Fatalf("want in progress, got %v", err)
		}
	}
	lbName := v1.RequestName("lb", "u-1/web")
	answerLB := func(f func(*v1.LoadBalancerAnswer)) {
		t.Helper()
		var o v1.LoadBalancerObject
		if err := c.Get(ctx, "LoadBalancer", "", lbName, &o); err != nil {
			t.Fatal(err)
		}
		f(&o.Status)
		o.Status.ObservedGeneration = o.Generation
		if err := c.UpdateStatus(ctx, &o); err != nil {
			t.Fatal(err)
		}
	}
	lb := providers.LoadBalancer{Class: "linode-nodebalancer", ID: "u-1/web", Namespace: "d", Name: "silo/web",
		Ports:    []providers.Port{{Name: "http", Protocol: "TCP", Port: 80, NodePort: 30080, Backends: []providers.HostInfo{{Name: "w1", ID: "1"}}}},
		Backends: []providers.HostInfo{{Name: "w1", ID: "1", Region: "us-ord"}}}
	if _, err := req.EnsureLoadBalancer(ctx, providers.LoadBalancer{Class: lb.Class, ID: lb.ID}); !errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("nothing to park: %v", err)
	}
	_, err := req.EnsureLoadBalancer(ctx, lb)
	inProgress(err)
	_, err = req.EnsureLoadBalancer(ctx, lb)
	inProgress(err)
	answerLB(func(a *v1.LoadBalancerAnswer) {
		a.Address, a.SourceRanges, a.Phase = "203.0.113.5", []string{"192.168.255.0/24"}, v1.RequestReady
	})
	st, err := req.EnsureLoadBalancer(ctx, lb)
	if err != nil || st.Address != "203.0.113.5" || len(st.SourceRanges) != 1 {
		t.Fatalf("answered: %+v %v", st, err)
	}
	lb.Ports[0].Port = 8080 // a changed request: the old answer no longer counts
	_, err = req.EnsureLoadBalancer(ctx, lb)
	inProgress(err)
	_, err = req.EnsureLoadBalancer(ctx, lb)
	inProgress(err)
	answerLB(func(a *v1.LoadBalancerAnswer) { a.Phase = v1.RequestFailed; a.Message = "no NodeBalancers left" })
	if _, err := req.EnsureLoadBalancer(ctx, lb); err == nil || errors.Is(err, providers.ErrInProgress) || !strings.Contains(err.Error(), "no NodeBalancers left") {
		t.Fatalf("a failure: %v", err)
	}
	inProgress(req.DeleteLoadBalancer(ctx, providers.LoadBalancerRef{Class: lb.Class, ID: lb.ID}))
	inProgress(req.DeleteLoadBalancer(ctx, providers.LoadBalancerRef{Class: lb.Class, ID: lb.ID}))
	answerLB(func(a *v1.LoadBalancerAnswer) { a.Phase = v1.RequestDeleted })
	if err := req.DeleteLoadBalancer(ctx, providers.LoadBalancerRef{Class: lb.Class, ID: lb.ID}); err != nil {
		t.Fatal(err)
	}
	if err := req.DeleteLoadBalancer(ctx, providers.LoadBalancerRef{Class: lb.Class, ID: lb.ID}); !errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("gone: %v", err)
	}

	// An address held for an IP.
	res := providers.AddressReservation{Class: "linode-shared-ip", ID: "ip-1", Namespace: "d", Name: "edge", Region: "us-ord"}
	_, err = req.ReserveAddress(ctx, res)
	inProgress(err)
	var ac v1.AddressClaim
	if err := c.Get(ctx, "AddressClaim", "", v1.RequestName("addr", "ip-1"), &ac); err != nil || ac.Spec.Region != "us-ord" || ac.Spec.IP != "edge" {
		t.Fatalf("claim: %+v %v", ac.Spec, err)
	}
	ac.Status = v1.AddressClaimAnswer{Address: "203.0.113.9", Region: "us-ord", Handle: "reserved:203.0.113.9", Phase: v1.RequestReady, ObservedGeneration: ac.Generation}
	if err := c.UpdateStatus(ctx, &ac); err != nil {
		t.Fatal(err)
	}
	as, err := req.ReserveAddress(ctx, res)
	if err != nil || as.Address != "203.0.113.9" || as.Handle != "reserved:203.0.113.9" {
		t.Fatalf("held: %+v %v", as, err)
	}
	inProgress(req.ReleaseAddress(ctx, providers.AddressRef{Class: res.Class, ID: res.ID}))

	// A DNS record.
	rec := providers.Record{Provider: "linode", Name: "app.example.com", Type: "A", Values: []string{"203.0.113.5"}, TTL: 300, Owner: "kevaso:c/ingress/d/app"}
	inProgress(req.EnsureRecord(ctx, rec))
	var dr v1.DNSRecord
	if err := c.Get(ctx, "DNSRecord", "", v1.RequestName("dns", "linode", "app.example.com", "A"), &dr); err != nil || dr.Spec.Owner != rec.Owner {
		t.Fatalf("record: %+v %v", dr.Spec, err)
	}
	dr.Status = v1.DNSRecordAnswer{Phase: v1.RequestReady, ObservedGeneration: dr.Generation}
	if err := c.UpdateStatus(ctx, &dr); err != nil {
		t.Fatal(err)
	}
	if err := req.EnsureRecord(ctx, rec); err != nil {
		t.Fatalf("record answered: %v", err)
	}
}
