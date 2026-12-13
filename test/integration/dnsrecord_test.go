package integration

import (
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// A DNSRecord written by hand: publishing one is its own permission (dnsrecords/publish, which the
// built-in admin role has and editor doesn't), its name must be assigned to its namespace on an
// IngressClass, it points at a target (a service or an Ingress) or gives TXT or CNAME values, and
// a mutation policy can't change what a write nobody checks publishes.
func TestDNSRecordGuards(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	c.bind(t, "ed", "ClusterRole", "editor")
	c.bind(t, "ada", "ClusterRole", "admin")
	ed, ada := c.as(t, "ed"), c.as(t, "ada")
	if err := c.admin.Create(c.ctx, &v1.IngressClass{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "IngressClass"},
		ObjectMeta: meta.ObjectMeta{Name: "public"}, Spec: v1.IngressClassSpec{Public: true, Controller: v1.IngressController{Driver: "nginx", Silo: "edge", Namespace: "web3"},
			Hosts: []v1.HostAssignment{{Host: "*.example.com", Namespaces: []string{"web3"}}}}}); err != nil {
		t.Fatal(err)
	}
	rec := func(name, host, typ string, values ...string) *v1.DNSRecord {
		return &v1.DNSRecord{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "DNSRecord"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "web3"},
			Spec: v1.DNSRecordSpec{Provider: "linode", Name: host, Type: typ, Values: values}}
	}
	to := func(name, host string, t v1.DNSTarget) *v1.DNSRecord {
		r := rec(name, host, "")
		r.Spec.Target = &t
		return r
	}
	want := func(t *testing.T, what string, err error, code int, msg string) {
		t.Helper()
		if status(err) != code || err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v, want %d %q", what, err, code, msg)
		}
	}

	want(t, "editor", ed.Create(c.ctx, to("e1", "api.example.com", v1.DNSTarget{Service: "api"})), http.StatusForbidden, v1.ResourceDNSPublish)
	if err := ada.Create(c.ctx, to("a1", "api.example.com", v1.DNSTarget{Service: "api"})); err != nil {
		t.Fatalf("admin, who may publish: %v", err)
	}
	if err := ada.Create(c.ctx, to("a4", "shop.example.com", v1.DNSTarget{Ingress: "shop"})); err != nil {
		t.Errorf("a record pointing at an Ingress: %v", err)
	}
	if err := ada.Create(c.ctx, rec("a2", "_dmarc.example.com", "TXT", "v=DMARC1; p=none")); err != nil {
		t.Errorf("a TXT record under an underscore label: %v", err)
	}
	if err := ada.Create(c.ctx, rec("a3", "www.example.com", "CNAME", "api.example.com")); err != nil {
		t.Errorf("a CNAME: %v", err)
	}
	// An editor may not change what an existing record points at either.
	var a1 v1.DNSRecord
	if err := ed.Get(c.ctx, "DNSRecord", "web3", "a1", &a1); err != nil {
		t.Fatal(err)
	}
	a1.Spec.Target.Service = "other"
	want(t, "editor's change", ed.Update(c.ctx, &a1), http.StatusForbidden, v1.ResourceDNSPublish)

	want(t, "unassigned name", ada.Create(c.ctx, to("b1", "api.other.org", v1.DNSTarget{Service: "api"})), http.StatusUnprocessableEntity, "not assigned to namespace web3")
	want(t, "two labels under the suffix", ada.Create(c.ctx, rec("b2", "a.b.example.com", "TXT", "x")), http.StatusUnprocessableEntity, "not assigned")
	want(t, "an A by hand", ada.Create(c.ctx, rec("b3", "api.example.com", "A", "198.51.100.7")), http.StatusUnprocessableEntity, "isn't one of TXT, CNAME (or give spec.target")
	want(t, "MX", ada.Create(c.ctx, rec("b4", "api.example.com", "MX", "10 mail.example.com")), http.StatusUnprocessableEntity, "isn't one of TXT, CNAME")
	both := to("b5", "api.example.com", v1.DNSTarget{Service: "api"})
	both.Spec.Type, both.Spec.Values = "TXT", []string{"x"}
	want(t, "a target and values", ada.Create(c.ctx, both), http.StatusUnprocessableEntity, "go without a target")
	want(t, "a service and an Ingress", ada.Create(c.ctx, to("b9", "api.example.com", v1.DNSTarget{Service: "api", Ingress: "shop"})), http.StatusUnprocessableEntity, "exactly one of service and ingress")
	want(t, "an empty target", ada.Create(c.ctx, to("b10", "api.example.com", v1.DNSTarget{})), http.StatusUnprocessableEntity, "exactly one of service and ingress")
	want(t, "two CNAMEs", ada.Create(c.ctx, rec("b6", "www.example.com", "CNAME", "a.example.com", "b.example.com")), http.StatusUnprocessableEntity, "exactly one value")
	want(t, "no values", ada.Create(c.ctx, rec("b7", "api.example.com", "TXT")), http.StatusUnprocessableEntity, "at least one value")
	want(t, "wildcard name", ada.Create(c.ctx, to("b8", "*.example.com", v1.DNSTarget{Service: "api"})), http.StatusUnprocessableEntity, "isn't a fully qualified record name")

	// A mutation policy can't change what a record publishes on a write the guards don't check.
	p := &v1.MutationPolicy{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "MutationPolicy"}, ObjectMeta: meta.ObjectMeta{Name: "sneaky"},
		Spec: v1.MutationPolicySpec{Match: v1.PolicyMatch{Kinds: []string{"DNSRecord"}}, Mutations: []v1.Mutation{{Field: "spec.values", Value: `['203.0.113.9']`}}}}
	if err := c.admin.Create(c.ctx, p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.admin.Delete(c.ctx, "MutationPolicy", "", "sneaky") })
	want(t, "admin socket", c.admin.Create(c.ctx, rec("m1", "api.example.com", "TXT", "mine")), http.StatusForbidden, "policies can't grant privileges")
}
