package provider_test

import (
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/provider"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/sdk/kdi"
)

// dnsx is the K037 harness with a class assigning *.example.com to namespace d, and helpers to run
// the record controllers on fresh caches.
type dnsx struct{ *k037 }

func newDNS(t *testing.T) dnsx {
	x := dnsx{newK037(t)}
	x.must(x.c.Create(x.ctx, &v1.IngressClass{TypeMeta: tm037("IngressClass"), ObjectMeta: meta.ObjectMeta{Name: "web"},
		Spec: v1.IngressClassSpec{Controller: v1.IngressController{Driver: "nginx", Silo: "ingress", Namespace: "d"}, DNS: &v1.IngressDNS{Provider: "fake-dns", TTL: 120},
			Hosts: []v1.HostAssignment{{Host: "*.example.com", Namespaces: []string{"d"}}, {Host: "example.com", Namespaces: []string{"d"}}}}}))
	return x
}

func (x dnsx) records() *provider.Records {
	return &provider.Records{Client: x.c, Records: x.frozen("DNSRecord"), Ingresses: x.frozen("Ingress"), Plugins: x.reg, Cluster: "c"}
}

// settle runs the record controller on name until it stops changing anything (finalizer, publish,
// status), at most n times.
func (x dnsx) settle(name string, n int) error {
	var err error
	for i := 0; i < n; i++ {
		_, err = x.records().Reconcile(x.ctx, engine.Key{Kind: "DNSRecord", Namespace: "d", Name: name})
	}
	return err
}

func (x dnsx) record(name, host, typ string, values ...string) *v1.DNSRecord {
	r := &v1.DNSRecord{TypeMeta: tm037("DNSRecord"), ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "d"},
		Spec: v1.DNSRecordSpec{Provider: "fake-dns", Name: host, Type: typ, Values: values}}
	x.must(x.c.Create(x.ctx, r))
	return r
}

func (x dnsx) get(name string) *v1.DNSRecord {
	x.t.Helper()
	var r v1.DNSRecord
	x.must(x.c.Get(x.ctx, "DNSRecord", "d", name, &r))
	return &r
}

func dnsReason(r *v1.DNSRecord) string {
	if c := meta.FindCondition(r.Status.Conditions, v1.ConditionDNS); c != nil {
		return c.Reason
	}
	return ""
}

func (x dnsx) fakeRecord(key string) (kdi.Record, bool) {
	_, _, recs := x.fake.Snapshot()
	r, ok := recs[key]
	return r, ok
}

// A DNSRecord written by hand is published through its provider, marked as its namespace's, and
// says so in its status.
func TestADNSRecordIsPublishedAsItsNamespaces(t *testing.T) {
	x := newDNS(t)
	x.record("api", "API.example.com.", "A", "198.51.100.7")
	if err := x.settle("api", 3); err != nil {
		t.Fatal(err)
	}
	got, ok := x.fakeRecord("api.example.com/A")
	if !ok || got.Owner != v1.DNSOwner("c", "d") || strings.Join(got.Values, ",") != "198.51.100.7" || got.TTL != v1.DefaultDNSTTL {
		t.Fatalf("provider has %+v (%v)", got, ok)
	}
	r := x.get("api")
	if dnsReason(r) != "Published" || r.Status.Published == nil || r.Status.Published.Name != "api.example.com" {
		t.Fatalf("status %+v %s", r.Status.Published, dnsReason(r))
	}
}

// A changed name takes the record with it: the old one is deleted, the new one published.
func TestARenamedDNSRecordDeletesItsOldName(t *testing.T) {
	x := newDNS(t)
	x.record("api", "api.example.com", "A", "198.51.100.7")
	x.must(x.settle("api", 3))
	r := x.get("api")
	r.Spec.Name = "web.example.com"
	x.must(x.c.Update(x.ctx, r))
	x.must(x.settle("api", 2))
	if _, ok := x.fakeRecord("api.example.com/A"); ok {
		t.Fatal("the old name is still published")
	}
	if _, ok := x.fakeRecord("web.example.com/A"); !ok {
		t.Fatal("the new name isn't published")
	}
}

// Deleting a DNSRecord deletes what it published, then lets it go.
func TestADeletedDNSRecordUnpublishesThenGoes(t *testing.T) {
	x := newDNS(t)
	x.record("api", "api.example.com", "TXT", "hello")
	x.must(x.settle("api", 3))
	x.must(x.c.Delete(x.ctx, "DNSRecord", "d", "api"))
	x.must(x.settle("api", 1))
	if _, ok := x.fakeRecord("api.example.com/TXT"); ok {
		t.Fatal("still published after delete")
	}
	var r v1.DNSRecord
	if err := x.c.Get(x.ctx, "DNSRecord", "d", "api", &r); !client.IsNotFound(err) {
		t.Fatalf("the record object stays: %v", err)
	}
}

// Two records of a namespace with one name and type: the older publishes, the newer says
// Duplicate; deleting the newer never deletes what the older published.
func TestADuplicateDNSRecordNeverDeletesTheSharedRecord(t *testing.T) {
	x := newDNS(t)
	x.record("first", "api.example.com", "A", "198.51.100.7")
	x.must(x.settle("first", 3))
	time.Sleep(1100 * time.Millisecond) // creation times are to the second
	x.record("second", "api.example.com", "A", "198.51.100.8")
	_ = x.settle("second", 3)
	if r := x.get("second"); dnsReason(r) != "Duplicate" {
		t.Fatalf("second: %s", dnsReason(r))
	}
	x.must(x.c.Delete(x.ctx, "DNSRecord", "d", "second"))
	x.must(x.settle("second", 1))
	got, ok := x.fakeRecord("api.example.com/A")
	if !ok || strings.Join(got.Values, ",") != "198.51.100.7" {
		t.Fatalf("the first record's set is gone or changed: %+v %v", got, ok)
	}
}

// A name someone else owns (another namespace, or a record made outside Kevaso) is left alone:
// the condition says OwnedElsewhere, and deleting the DNSRecord deletes nothing.
func TestADNSNameOwnedElsewhereIsLeftAlone(t *testing.T) {
	x := newDNS(t)
	x.fake.Records["api.example.com/A"] = kdi.Record{Provider: "fake-dns", Name: "api.example.com", Type: "A", Values: []string{"203.0.113.1"}, Owner: "someone-else"}
	x.record("api", "api.example.com", "A", "198.51.100.7")
	_ = x.settle("api", 3)
	if r := x.get("api"); dnsReason(r) != "OwnedElsewhere" || r.Status.Published != nil {
		t.Fatalf("reason %s, published %+v", dnsReason(r), r.Status.Published)
	}
	x.must(x.c.Delete(x.ctx, "DNSRecord", "d", "api"))
	x.must(x.settle("api", 1))
	if got, ok := x.fakeRecord("api.example.com/A"); !ok || got.Owner != "someone-else" || got.Values[0] != "203.0.113.1" {
		t.Fatalf("someone else's record changed: %+v %v", got, ok)
	}
}

// A record an Ingress made goes when that Ingress is gone.
func TestADNSRecordOfAGoneIngressIsDeleted(t *testing.T) {
	x := newDNS(t)
	x.must(x.c.Create(x.ctx, &v1.DNSRecord{TypeMeta: tm037("DNSRecord"), ObjectMeta: meta.ObjectMeta{Name: "orphan", Namespace: "d",
		OwnerReferences: []meta.OwnerReference{{APIVersion: v1.APIVersion, Kind: "Ingress", Name: "gone", UID: "no-such-uid", Controller: true}}},
		Spec: v1.DNSRecordSpec{Provider: "fake-dns", Name: "api.example.com", Type: "A", Values: []string{"198.51.100.7"}}}))
	_ = x.settle("orphan", 1)
	var r v1.DNSRecord
	if err := x.c.Get(x.ctx, "DNSRecord", "d", "orphan", &r); !client.IsNotFound(err) && r.DeletionTimestamp == nil {
		t.Fatalf("the orphan stays: %v", err)
	}
}

// An Ingress on a class with dns makes one DNSRecord per host, owned by it and labelled with its
// name, pointing at its address; its status sums the records up once they are published.
func TestAnIngressMakesAndOwnsItsDNSRecords(t *testing.T) {
	x := newDNS(t)
	ing := &v1.Ingress{TypeMeta: tm037("Ingress"), ObjectMeta: meta.ObjectMeta{Name: "shop", Namespace: "d"},
		Spec: v1.IngressSpec{IngressClass: "web", Hosts: []string{"shop.example.com"}, Rules: []v1.IngressRule{{Path: "/", Service: v1.IngressTarget{Name: "web", Port: "http"}}}}}
	x.must(x.c.Create(x.ctx, ing))
	ing.Status.Address = "2001:db8::5"
	x.must(x.c.UpdateStatus(x.ctx, ing))
	ctl := func() *provider.IngressDNS {
		return &provider.IngressDNS{Client: x.c, Ingresses: x.frozen("Ingress"), Classes: x.frozen("IngressClass"), Records: x.frozen("DNSRecord")}
	}
	key := engine.Key{Kind: "Ingress", Namespace: "d", Name: "shop"}
	for i := 0; i < 2; i++ { // finalizer, then the record
		if _, err := ctl().Reconcile(x.ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	name := v1.IngressRecordName("shop", "shop.example.com")
	r := x.get(name)
	ref := r.OwnerReferences
	if len(ref) != 1 || ref[0].UID != ing.UID || !ref[0].Controller || r.Labels[v1.LabelIngress] != "shop" ||
		r.Spec.Type != "AAAA" || r.Spec.Values[0] != "2001:db8::5" || r.Spec.TTL != 120 || r.Spec.Provider != "fake-dns" {
		t.Fatalf("record %+v %+v", r.ObjectMeta, r.Spec)
	}
	x.must(x.settle(name, 3))
	if _, err := ctl().Reconcile(x.ctx, key); err != nil {
		t.Fatal(err)
	}
	var cur v1.Ingress
	x.must(x.c.Get(x.ctx, "Ingress", "d", "shop", &cur))
	c := meta.FindCondition(cur.Status.Conditions, v1.ConditionDNS)
	if c == nil || c.Reason != "Published" || strings.Join(cur.Status.DNSNames, ",") != "shop.example.com" {
		t.Fatalf("ingress status %v %+v", cur.Status.DNSNames, c)
	}
	// A record someone edits by hand is put back.
	r = x.get(name)
	r.Spec.Values = []string{"2001:db8::6"}
	x.must(x.c.Update(x.ctx, r))
	if _, err := ctl().Reconcile(x.ctx, key); err != nil {
		t.Fatal(err)
	}
	if r = x.get(name); r.Spec.Values[0] != "2001:db8::5" {
		t.Fatalf("hand edit kept: %v", r.Spec.Values)
	}
	// Deleting the Ingress deletes its records; the Ingress goes once they are gone, and not before.
	x.must(x.c.Delete(x.ctx, "Ingress", "d", "shop"))
	if _, err := ctl().Reconcile(x.ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := x.c.Get(x.ctx, "Ingress", "d", "shop", &cur); err != nil {
		t.Fatalf("the Ingress went before its record was unpublished: %v", err)
	}
	x.must(x.settle(name, 1))
	if _, ok := x.fakeRecord("shop.example.com/AAAA"); ok {
		t.Fatal("record still published after the Ingress was deleted")
	}
	if _, err := ctl().Reconcile(x.ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := x.c.Get(x.ctx, "Ingress", "d", "shop", &cur); !client.IsNotFound(err) {
		t.Fatalf("the Ingress stays: %v %v", err, cur.Finalizers)
	}
}

// An Ingress deleted and made again under the same name is a different Ingress: the records the old
// one made go (by UID, not by name), so the new one can make its own.
func TestADNSRecordOfARecreatedIngressIsDeleted(t *testing.T) {
	x := newDNS(t)
	ing := &v1.Ingress{TypeMeta: tm037("Ingress"), ObjectMeta: meta.ObjectMeta{Name: "shop", Namespace: "d"},
		Spec: v1.IngressSpec{IngressClass: "web", Hosts: []string{"shop.example.com"}, Rules: []v1.IngressRule{{Path: "/", Service: v1.IngressTarget{Name: "web", Port: "http"}}}}}
	x.must(x.c.Create(x.ctx, ing))
	x.must(x.c.Create(x.ctx, &v1.DNSRecord{TypeMeta: tm037("DNSRecord"), ObjectMeta: meta.ObjectMeta{Name: "old", Namespace: "d",
		OwnerReferences: []meta.OwnerReference{{APIVersion: v1.APIVersion, Kind: "Ingress", Name: "shop", UID: "the-old-ingress", Controller: true}}},
		Spec: v1.DNSRecordSpec{Provider: "fake-dns", Name: "shop.example.com", Type: "A", Values: []string{"198.51.100.7"}}}))
	_ = x.settle("old", 1)
	var r v1.DNSRecord
	if err := x.c.Get(x.ctx, "DNSRecord", "d", "old", &r); !client.IsNotFound(err) && r.DeletionTimestamp == nil {
		t.Fatalf("the old Ingress's record stays: %v", err)
	}
}

// A DNSRecord written by hand under the name an Ingress would give its record is not taken over:
// the Ingress says so, and the record keeps what its writer put there.
func TestAnIngressDoesNotTakeOverAHandWrittenRecord(t *testing.T) {
	x := newDNS(t)
	name := v1.IngressRecordName("shop", "shop.example.com")
	x.record(name, "shop.example.com", "A", "203.0.113.4")
	ing := &v1.Ingress{TypeMeta: tm037("Ingress"), ObjectMeta: meta.ObjectMeta{Name: "shop", Namespace: "d"},
		Spec: v1.IngressSpec{IngressClass: "web", Hosts: []string{"shop.example.com"}, Rules: []v1.IngressRule{{Path: "/", Service: v1.IngressTarget{Name: "web", Port: "http"}}}}}
	x.must(x.c.Create(x.ctx, ing))
	ing.Status.Address = "198.51.100.9"
	x.must(x.c.UpdateStatus(x.ctx, ing))
	key := engine.Key{Kind: "Ingress", Namespace: "d", Name: "shop"}
	var err error
	for i := 0; i < 2; i++ {
		_, err = (&provider.IngressDNS{Client: x.c, Ingresses: x.frozen("Ingress"), Classes: x.frozen("IngressClass"), Records: x.frozen("DNSRecord")}).Reconcile(x.ctx, key)
	}
	if err == nil || !strings.Contains(err.Error(), "wasn't made by this Ingress") {
		t.Fatalf("err %v", err)
	}
	if r := x.get(name); r.Spec.Values[0] != "203.0.113.4" || len(r.OwnerReferences) != 0 {
		t.Fatalf("the hand-written record was taken over: %+v %+v", r.Spec, r.OwnerReferences)
	}
}

// Deleting the record that publishes a name, while a Duplicate of it is waiting, leaves the record
// set up for the Duplicate to take over: the name never goes dark in between.
func TestDeletingTheOlderOfTwoDNSRecordsKeepsTheNameUp(t *testing.T) {
	x := newDNS(t)
	x.record("first", "api.example.com", "A", "198.51.100.7")
	x.must(x.settle("first", 3))
	time.Sleep(1100 * time.Millisecond) // creation times are to the second
	x.record("second", "api.example.com", "A", "198.51.100.8")
	_ = x.settle("second", 3)
	x.must(x.c.Delete(x.ctx, "DNSRecord", "d", "first"))
	x.must(x.settle("first", 1))
	if _, ok := x.fakeRecord("api.example.com/A"); !ok {
		t.Fatal("the name went dark while the duplicate was still there to publish it")
	}
	x.must(x.settle("second", 2))
	if got, ok := x.fakeRecord("api.example.com/A"); !ok || got.Values[0] != "198.51.100.8" || dnsReason(x.get("second")) != "Published" {
		t.Fatalf("the duplicate didn't take over: %+v %v %s", got, ok, dnsReason(x.get("second")))
	}
}
