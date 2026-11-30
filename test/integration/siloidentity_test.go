package integration

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// A silo that runs as a service account (spec.serviceAccount) gets its identity for the cluster
// API from its host: the broker hands the host a token bound to the silo, the CA, the namespace and
// the API's address from inside the silo. The token is the account's (what its roles allow) and
// stops working when the silo goes; a silo of another account, or of none, gets nothing; a host
// gets nothing for a silo placed elsewhere.
func TestSiloRunsAsItsServiceAccount(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	sa := &v1.ServiceAccount{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "ServiceAccount"}, ObjectMeta: meta.ObjectMeta{Name: "ctl", Namespace: "web3"}}
	if err := c.admin.Create(c.ctx, sa); err != nil {
		t.Fatal(err)
	}
	if err := c.admin.Create(c.ctx, &v1.RoleBinding{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "RoleBinding"},
		ObjectMeta: meta.ObjectMeta{Name: "ctl", Namespace: "web3"}, RoleRef: v1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
		Subjects: []v1.Subject{{Kind: "ServiceAccount", Name: "ctl"}}}); err != nil {
		t.Fatal(err)
	}
	place := func(name, host, account string) *v1.Silo {
		t.Helper()
		s := silo(name, "web3")
		s.Spec.ServiceAccount = account
		if err := c.admin.Create(c.ctx, s); err != nil {
			t.Fatal(err)
		}
		s.Status.Host = host
		if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	ctl := place("ctl", "hv1", "ctl")
	plain := place("plain", "hv1", "")
	away := place("away", "hv2", "ctl")
	ghost := place("ghost", "hv1", "nobody") // names an account that isn't there (yet)
	hv1 := c.host(t, "hv1")
	deliveries := func(s *v1.Silo, op string) client.BrokerResponse {
		t.Helper()
		var r client.BrokerResponse
		if err := hv1.Call(c.ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{Namespace: "web3", Name: s.Name, UID: s.UID,
			Request: client.BrokerRequest{Op: op}}, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	files := map[string]string{}
	for _, d := range deliveries(ctl, client.OpDeliveryValues).Deliveries {
		if d.Name != v1.ServiceAccountDelivery || d.Mode != v1.DeliverFile || !strings.HasPrefix(d.Path, v1.ServiceAccountDir+"/") {
			t.Fatalf("an identity delivery: %+v", d)
		}
		files[strings.TrimPrefix(d.Path, v1.ServiceAccountDir+"/")] = string(d.Value)
	}
	if files["namespace"] != "web3" || files["server"] != v1.SiloAPIServer() || !strings.Contains(files["ca.crt"], "BEGIN CERTIFICATE") || files["token"] == "" {
		t.Fatalf("the identity's files: %v", keysOf(files))
	}
	if l := deliveries(ctl, client.OpDeliveries).Deliveries; len(l) != 4 || l[0].Value != nil {
		t.Fatalf("the list without values: %+v", l)
	}
	for _, s := range []*v1.Silo{plain, ghost} {
		if got := deliveries(s, client.OpDeliveryValues).Deliveries; len(got) != 0 {
			t.Fatalf("%s got an identity: %+v", s.Name, got)
		}
	}
	if r := deliveries(away, client.OpDeliveryValues); len(r.Deliveries) != 0 {
		t.Fatalf("hv1 got the identity of a silo on hv2: %+v", r.Deliveries)
	}

	// The token is the account's: it reads what viewer allows in web3, and no more.
	as, _ := client.NewTLS(c.url, c.ca, nil, nil)
	as.Token = func(context.Context) (string, error) { return files["token"], nil }
	var who client.WhoAmI
	if err := as.Call(c.ctx, http.MethodGet, "/auth/whoami", nil, &who); err != nil || who.Name != "system:serviceaccount:web3:ctl" {
		t.Fatalf("whoami: %+v %v", who, err)
	}
	if _, err := as.List(c.ctx, "Silo", "web3"); err != nil {
		t.Fatalf("list silos as ctl: %v", err)
	}
	if err := as.Create(c.ctx, silo("mine", "web3")); err == nil {
		t.Fatal("viewer made a silo")
	}

	// It goes with the silo.
	if err := c.admin.Delete(c.ctx, "Silo", "web3", "ctl"); err != nil {
		t.Fatal(err)
	}
	var gone v1.Silo
	for c.admin.Get(c.ctx, "Silo", "web3", "ctl", &gone) == nil {
	}
	if _, err := as.List(c.ctx, "Silo", "web3"); err == nil || !strings.Contains(err.Error(), "the silo this token was made for is gone") {
		t.Fatalf("after the silo was deleted: %v", err)
	}
}

func keysOf(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
