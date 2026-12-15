package provider_test

import (
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/provider"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/sdk/kdi"
)

// dnsx is the K037 harness with a class assigning *.example.com to namespace d, and helpers to run
// the record controllers on fresh caches. services and silos are what the record controller sees
// of them (seeded caches: their status is the test's to set).
type dnsx struct {
	*k037
	services, silos *[]meta.Object
}

func newDNS(t *testing.T) dnsx {
	x := dnsx{k037: newK037(t), services: &[]meta.Object{}, silos: &[]meta.Object{}}
	x.must(x.c.Create(x.ctx, &v1.IngressClass{TypeMeta: tm037("IngressClass"), ObjectMeta: meta.ObjectMeta{Name: "web"},
		Spec: v1.IngressClassSpec{Controller: v1.IngressController{Driver: "nginx", Silo: "ingress", Namespace: "d"}, DNS: &v1.IngressDNS{Provider: "fake-dns", TTL: 120},
			Hosts: []v1.HostAssignment{{Host: "*.example.com", Namespaces: []string{"d"}}, {Host: "example.com", Namespaces: []string{"d"}}}}}))
	return x
}

func (x dnsx) records() *provider.Records {
	return &provider.Records{Client: x.c, Records: x.frozen("DNSRecord"), Ingresses: x.frozen("Ingress"),
		Services: x.seeded("Service", *x.services), Silos: x.seeded("Silo", *x.silos), Plugins: x.reg, Cluster: "c"}
}

func (x dnsx) seeded(kind string, objs []meta.Object) *informer.Informer {
	inf := informer.New(x.c, kind)
	inf.Seed(objs)
	return inf
}

// target is a DNSRecord pointing at t.
func (x dnsx) target(name, host string, t v1.DNSTarget) *v1.DNSRecord {
	r := &v1.DNSRecord{TypeMeta: tm037("DNSRecord"), ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "d"},
		Spec: v1.DNSRecordSpec{Provider: "fake-dns", Name: host, Target: &t}}
	x.must(x.c.Create(x.ctx, r))
	return r
}

// published are the record's published sets as "TYPE=v1,v2" in order.
func published(r *v1.DNSRecord) string {
	var out []string
	for _, p := range r.Status.Published {
		out = append(out, p.Type+"="+strings.Join(p.Values, ","))
	}
	return strings.Join(out, " ")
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
	x.record("api", "API.example.com.", "TXT", "site-check=1")
	if err := x.settle("api", 3); err != nil {
		t.Fatal(err)
	}
	got, ok := x.fakeRecord("api.example.com/TXT")
	if !ok || got.Owner != v1.DNSOwner("c", "d") || strings.Join(got.Values, ",") != "site-check=1" || got.TTL != v1.DefaultDNSTTL {
		t.Fatalf("provider has %+v (%v)", got, ok)
	}
	r := x.get("api")
	if dnsReason(r) != "Published" || len(r.Status.Published) != 1 || r.Status.Published[0].Name != "api.example.com" {
		t.Fatalf("status %+v %s", r.Status.Published, dnsReason(r))
	}
}

// A changed name takes the record with it: the old one is deleted, the new one published.
func TestARenamedDNSRecordDeletesItsOldName(t *testing.T) {
	x := newDNS(t)
	x.record("api", "api.example.com", "CNAME", "shops.example.net")
	x.must(x.settle("api", 3))
	r := x.get("api")
	r.Spec.Name = "web.example.com"
	x.must(x.c.Update(x.ctx, r))
	x.must(x.settle("api", 2))
	if _, ok := x.fakeRecord("api.example.com/CNAME"); ok {
		t.Fatal("the old name is still published")
	}
	if _, ok := x.fakeRecord("web.example.com/CNAME"); !ok {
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
	x.record("first", "api.example.com", "TXT", "one")
	x.must(x.settle("first", 3))
	time.Sleep(1100 * time.Millisecond) // creation times are to the second
	x.record("second", "api.example.com", "TXT", "two")
	_ = x.settle("second", 3)
	if r := x.get("second"); dnsReason(r) != "Duplicate" {
		t.Fatalf("second: %s", dnsReason(r))
	}
	x.must(x.c.Delete(x.ctx, "DNSRecord", "d", "second"))
	x.must(x.settle("second", 1))
	got, ok := x.fakeRecord("api.example.com/TXT")
	if !ok || strings.Join(got.Values, ",") != "one" {
		t.Fatalf("the first record's set is gone or changed: %+v %v", got, ok)
	}
}

// A name someone else owns (another namespace, or a record made outside Kevaso) is left alone:
// the condition says OwnedElsewhere, and deleting the DNSRecord deletes nothing.
func TestADNSNameOwnedElsewhereIsLeftAlone(t *testing.T) {
	x := newDNS(t)
	x.fake.Records["api.example.com/A"] = kdi.Record{Provider: "fake-dns", Name: "api.example.com", Type: "A", Values: []string{"203.0.113.1"}, Owner: "someone-else"}
	x.lbService("api", "198.51.100.7", "")
	x.target("api", "api.example.com", v1.DNSTarget{Service: "api"})
	_ = x.settle("api", 3)
	if r := x.get("api"); dnsReason(r) != "OwnedElsewhere" || len(r.Status.Published) != 0 {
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
		Spec: v1.DNSRecordSpec{Provider: "fake-dns", Name: "api.example.com", Target: &v1.DNSTarget{Ingress: "gone"}}}))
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
		r.Spec.Target == nil || r.Spec.Target.Ingress != "shop" || r.Spec.Type != "" || r.Spec.TTL != 120 || r.Spec.Provider != "fake-dns" {
		t.Fatalf("record %+v %+v", r.ObjectMeta, r.Spec)
	}
	x.must(x.settle(name, 3))
	if got := published(x.get(name)); got != "AAAA=2001:db8::5" {
		t.Fatalf("published %q", got)
	}
	// The Ingress's address changes: the record follows it (the old type goes).
	x.must(x.c.Get(x.ctx, "Ingress", "d", "shop", ing))
	ing.Status.Address = "198.51.100.5"
	x.must(x.c.UpdateStatus(x.ctx, ing))
	x.must(x.settle(name, 2))
	if _, ok := x.fakeRecord("shop.example.com/AAAA"); ok || published(x.get(name)) != "A=198.51.100.5" {
		t.Fatalf("the record didn't follow the address: %q", published(x.get(name)))
	}
	if got, ok := x.fakeRecord("shop.example.com/A"); !ok || got.Values[0] != "198.51.100.5" || got.TTL != 120 {
		t.Fatalf("provider has %+v %v", got, ok)
	}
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
	r.Spec.Target = &v1.DNSTarget{Service: "other"}
	x.must(x.c.Update(x.ctx, r))
	if _, err := ctl().Reconcile(x.ctx, key); err != nil {
		t.Fatal(err)
	}
	if r = x.get(name); r.Spec.Target.String() != "ingress/shop" {
		t.Fatalf("hand edit kept: %v", r.Spec.Target)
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
	if _, ok := x.fakeRecord("shop.example.com/A"); ok {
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
		Spec: v1.DNSRecordSpec{Provider: "fake-dns", Name: "shop.example.com", Target: &v1.DNSTarget{Ingress: "shop"}}}))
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
	x.record(name, "shop.example.com", "TXT", "mine")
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
	if r := x.get(name); r.Spec.Values[0] != "mine" || r.Spec.Target != nil || len(r.OwnerReferences) != 0 {
		t.Fatalf("the hand-written record was taken over: %+v %+v", r.Spec, r.OwnerReferences)
	}
}

// Deleting the record that publishes a name, while a Duplicate of it is waiting, leaves the record
// set up for the Duplicate to take over: the name never goes dark in between.
func TestDeletingTheOlderOfTwoDNSRecordsKeepsTheNameUp(t *testing.T) {
	x := newDNS(t)
	x.lbService("one", "198.51.100.7", "")
	x.lbService("two", "198.51.100.8", "")
	x.target("first", "api.example.com", v1.DNSTarget{Service: "one"})
	x.must(x.settle("first", 3))
	time.Sleep(1100 * time.Millisecond) // creation times are to the second
	x.target("second", "api.example.com", v1.DNSTarget{Service: "two"})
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

// lbService is a LoadBalancer Service named name as the record controller sees it, with its
// balancer's addresses (either may be empty).
func (x dnsx) lbService(name, v4, v6 string) {
	x.setService(&v1.Service{TypeMeta: tm037("Service"), ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "d"},
		Spec:   v1.ServiceSpec{Type: v1.ServiceLoadBalancer, LoadBalancer: &v1.LoadBalancerSpec{Provider: "fake"}},
		Status: v1.ServiceStatus{LoadBalancerIP: v4, LoadBalancerIPv6: v6}})
}

func (x dnsx) setService(svc *v1.Service) {
	*x.services = slices.DeleteFunc(*x.services, func(o meta.Object) bool { return o.GetObjectMeta().Name == svc.Name })
	*x.services = append(*x.services, svc)
}

// A record pointing at a LoadBalancer service publishes its balancer's IPv4 as A and IPv6 as AAAA,
// follows them when they change, and takes them down when the service goes.
func TestADNSRecordFollowsALoadBalancerService(t *testing.T) {
	x := newDNS(t)
	x.lbService("web", "198.51.100.7", "2001:db8::7")
	x.target("web", "web.example.com", v1.DNSTarget{Service: "web"})
	x.must(x.settle("web", 3))
	r := x.get("web")
	if dnsReason(r) != "Published" || published(r) != "A=198.51.100.7 AAAA=2001:db8::7" {
		t.Fatalf("%s %q", dnsReason(r), published(r))
	}
	for _, k := range []string{"web.example.com/A", "web.example.com/AAAA"} {
		if got, ok := x.fakeRecord(k); !ok || got.Owner != v1.DNSOwner("c", "d") {
			t.Fatalf("%s: %+v %v", k, got, ok)
		}
	}
	// The balancer loses its IPv6 and gets a new IPv4.
	x.lbService("web", "203.0.113.9", "")
	x.must(x.settle("web", 2))
	if _, ok := x.fakeRecord("web.example.com/AAAA"); ok {
		t.Fatal("the AAAA stays after the balancer lost its IPv6")
	}
	if got, ok := x.fakeRecord("web.example.com/A"); !ok || got.Values[0] != "203.0.113.9" || published(x.get("web")) != "A=203.0.113.9" {
		t.Fatalf("the A didn't follow: %+v %v %q", got, ok, published(x.get("web")))
	}
	// The service goes: so does the record set, and the record says why.
	*x.services = nil
	x.must(x.settle("web", 2))
	if _, ok := x.fakeRecord("web.example.com/A"); ok {
		t.Fatal("the A stays after its service went")
	}
	if r := x.get("web"); dnsReason(r) != "TargetMissing" || len(r.Status.Published) != 0 {
		t.Fatalf("%s %q", dnsReason(r), published(r))
	}
}

// A service reachable only inside the cluster has no outside address: nothing is published and the
// record says so. A LoadBalancer still waiting for its address says that.
func TestADNSRecordOfAnInternalServicePublishesNothing(t *testing.T) {
	x := newDNS(t)
	x.setService(&v1.Service{TypeMeta: tm037("Service"), ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "d"},
		Status: v1.ServiceStatus{ClusterIP: "10.96.0.9"}})
	x.target("db", "db.example.com", v1.DNSTarget{Service: "db"})
	_ = x.settle("db", 3)
	r := x.get("db")
	c := meta.FindCondition(r.Status.Conditions, v1.ConditionDNS)
	if c == nil || c.Reason != "NoAddress" || !strings.Contains(c.Message, "only inside the cluster") || len(r.Status.Published) != 0 {
		t.Fatalf("%+v %q", c, published(r))
	}
	if _, ok := x.fakeRecord("db.example.com/A"); ok {
		t.Fatal("published a cluster IP")
	}
	x.lbService("db", "", "")
	_ = x.settle("db", 2)
	if c := meta.FindCondition(x.get("db").Status.Conditions, v1.ConditionDNS); c == nil || c.Reason != "NoAddress" || !strings.Contains(c.Message, "waiting") {
		t.Fatalf("%+v", c)
	}
}

// A record pointing at a silo's service: a HostPort service's host public IPs (the port plays no
// part), a LoadBalancer one's balancer; an Internal one has none. The same with the Service
// objects Kevaso makes for the silos' services there: the silo still answers, not them.
func TestADNSRecordFollowsASilosService(t *testing.T) {
	for _, withTheirServices := range []bool{false, true} {
		t.Run(map[bool]string{false: "alone", true: "with their Services"}[withTheirServices], func(t *testing.T) {
			recordsFollowSilos(t, withTheirServices)
		})
	}
}

func recordsFollowSilos(t *testing.T, withTheirServices bool) {
	x := newDNS(t)
	*x.silos = []meta.Object{
		&v1.Silo{TypeMeta: tm037("Silo"), ObjectMeta: meta.ObjectMeta{Name: "game-0", Namespace: "d"},
			Spec: v1.SiloSpec{Services: []v1.SiloService{
				{Name: "game", Type: v1.ServiceHostPort, Ports: []v1.ServicePort{{Port: "play"}}},
				{Name: "game-admin", Ports: []v1.ServicePort{{Port: "admin"}}}}},
			Status: v1.SiloStatus{Service: v1.SiloServiceStatus{Ports: []v1.ServicePortStatus{
				{Port: "play", External: "203.0.113.5:27015", ExternalIPv6: "[2001:db8::9]:27015"},
				{Port: "admin", Mesh: "10.244.0.5:9000"}}}}},
		&v1.Silo{TypeMeta: tm037("Silo"), ObjectMeta: meta.ObjectMeta{Name: "shop", Namespace: "d"},
			Spec:   v1.SiloSpec{Services: []v1.SiloService{{Type: v1.ServiceLoadBalancer, Ports: []v1.ServicePort{{Port: "http"}}}}},
			Status: v1.SiloStatus{Service: v1.SiloServiceStatus{LoadBalancerIP: "198.51.100.20"}}},
	}
	if withTheirServices {
		for _, o := range *x.silos {
			for _, sv := range v1.SiloServiceObjects(o.(*v1.Silo)) {
				x.setService(sv)
			}
		}
	}
	x.target("game", "play.example.com", v1.DNSTarget{Service: "game"})
	x.target("shop", "shop.example.com", v1.DNSTarget{Service: "shop"})
	x.target("admin", "admin.example.com", v1.DNSTarget{Service: "game-admin"})
	x.target("none", "none.example.com", v1.DNSTarget{Service: "nothing"})
	for _, n := range []string{"game", "shop", "admin", "none"} {
		_ = x.settle(n, 3)
	}
	if got := published(x.get("game")); got != "A=203.0.113.5 AAAA=2001:db8::9" {
		t.Fatalf("game: %q", got)
	}
	if got := published(x.get("shop")); got != "A=198.51.100.20" {
		t.Fatalf("shop: %q", got)
	}
	if r := x.get("admin"); dnsReason(r) != "NoAddress" || len(r.Status.Published) != 0 {
		t.Fatalf("admin: %s %q", dnsReason(r), published(r))
	}
	if r := x.get("none"); dnsReason(r) != "TargetMissing" {
		t.Fatalf("none: %s", dnsReason(r))
	}
}

// A service, silo or Ingress that changes wakes the records pointing at it, and only those.
func TestTargetsWakeTheirDNSRecords(t *testing.T) {
	x := newDNS(t)
	x.target("a", "a.example.com", v1.DNSTarget{Service: "web"})
	x.target("b", "b.example.com", v1.DNSTarget{Ingress: "shop"})
	x.target("c", "c.example.com", v1.DNSTarget{Service: "other"})
	*x.silos = []meta.Object{&v1.Silo{TypeMeta: tm037("Silo"), ObjectMeta: meta.ObjectMeta{Name: "web-0", Namespace: "d"},
		Spec: v1.SiloSpec{Services: []v1.SiloService{{Name: "web"}}}}}
	names := func(ks []engine.Key) string {
		var out []string
		for _, k := range ks {
			out = append(out, k.Name)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	for _, tc := range []struct {
		kind, name, want string
	}{{"Service", "web", "a"}, {"Ingress", "shop", "b"}, {"Silo", "web-0", "a"}, {"Silo", "gone", "a,c"}, {"Service", "nope", ""}} {
		if got := names(x.records().Map(engine.Key{Kind: tc.kind, Namespace: "d", Name: tc.name})); got != tc.want {
			t.Errorf("%s %s wakes %q, want %q", tc.kind, tc.name, got, tc.want)
		}
	}
}
