package provider_test

import (
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/provider"
	"kevaso.com/core/internal/engine"
)

// Review (check-then-act) item 8, DNS: an Ingress's records are deleted for names it no longer
// lists, as cached. A name put back since must keep its record: the Ingress is read fresh before
// any record is deleted.
func TestADNSNamePutBackSinceTheReadIsNotDeleted(t *testing.T) {
	x := newK037(t)
	x.must(x.c.Create(x.ctx, &v1.IngressClass{TypeMeta: tm037("IngressClass"), ObjectMeta: meta.ObjectMeta{Name: "web"},
		Spec: v1.IngressClassSpec{Controller: v1.IngressController{Driver: "nginx", Silo: "ingress", Namespace: "d"}, DNS: &v1.IngressDNS{Provider: "fake-dns", TTL: 120},
			Hosts: []v1.HostAssignment{{Host: "*.example.com", Namespaces: []string{"d"}}}}}))
	ing := &v1.Ingress{TypeMeta: tm037("Ingress"), ObjectMeta: meta.ObjectMeta{Name: "shop", Namespace: "d", Finalizers: []string{provider.FinalizerDNS}},
		Spec: v1.IngressSpec{IngressClass: "web", Hosts: []string{"a.example.com", "b.example.com"}, Rules: []v1.IngressRule{{Path: "/", Service: v1.IngressTarget{Name: "web", Port: "http"}}}}}
	x.must(x.c.Create(x.ctx, ing))
	ing.Status.Address = "198.51.100.9"
	x.must(x.c.UpdateStatus(x.ctx, ing))
	for _, h := range []string{"a.example.com", "b.example.com"} {
		x.must(x.c.Create(x.ctx, &v1.DNSRecord{TypeMeta: tm037("DNSRecord"), ObjectMeta: meta.ObjectMeta{Name: v1.IngressRecordName("shop", h), Namespace: "d",
			Labels: map[string]string{v1.LabelIngress: "shop"}, OwnerReferences: []meta.OwnerReference{{APIVersion: v1.APIVersion, Kind: "Ingress", Name: "shop", UID: ing.UID, Controller: true}}},
			Spec: v1.DNSRecordSpec{Provider: "fake-dns", Name: h, Type: "A", Values: []string{"198.51.100.9"}, TTL: 120}}))
	}
	// b removed from the spec…
	var cur v1.Ingress
	x.must(x.c.Get(x.ctx, "Ingress", "d", "shop", &cur))
	cur.Spec.Hosts = []string{"a.example.com"}
	x.must(x.c.Update(x.ctx, &cur))
	ctl := &provider.IngressDNS{Client: x.c, Ingresses: x.frozen("Ingress"), Classes: x.frozen("IngressClass"), Records: x.frozen("DNSRecord")}
	// …and put back after the controller's read.
	x.must(x.c.Get(x.ctx, "Ingress", "d", "shop", &cur))
	cur.Spec.Hosts = []string{"a.example.com", "b.example.com"}
	x.must(x.c.Update(x.ctx, &cur))
	if _, err := ctl.Reconcile(x.ctx, engine.Key{Kind: "Ingress", Namespace: "d", Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	var r v1.DNSRecord
	if err := x.c.Get(x.ctx, "DNSRecord", "d", v1.IngressRecordName("shop", "b.example.com"), &r); client.IsNotFound(err) || r.DeletionTimestamp != nil {
		t.Fatalf("deleted the record of a name the Ingress lists again (%v)", err)
	}
}
