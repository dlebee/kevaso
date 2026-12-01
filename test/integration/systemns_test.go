package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// kevaso-system holds provider controllers and their credentials (ADR 0013). A person, or a
// service account of another namespace, can neither read nor list anything there, even with a
// cluster-wide role, and a list across namespaces leaves it out; a cluster admin and the
// namespace's own service accounts (per their bindings) can.
func TestSystemNamespaceIsHiddenFromEveryoneButAdmins(t *testing.T) {
	c := newCluster(t)
	sys := v1.SystemNamespace
	for _, n := range []string{"web3"} { // sys: every cluster has it
		if err := c.admin.Create(c.ctx, ns(n)); err != nil {
			t.Fatal(err)
		}
	}
	sa := func(name, namespace string) {
		t.Helper()
		if err := c.admin.Create(c.ctx, &v1.ServiceAccount{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "ServiceAccount"},
			ObjectMeta: meta.ObjectMeta{Name: name, Namespace: namespace}}); err != nil {
			t.Fatal(err)
		}
	}
	token := func(name, namespace string) *client.Client {
		t.Helper()
		var tok client.TokenResponse
		if err := c.admin.Call(c.ctx, http.MethodPost, "/apis/kevaso/v1/namespaces/"+namespace+"/serviceaccounts/"+name+"/token", client.TokenRequest{}, &tok); err != nil {
			t.Fatal(err)
		}
		cl, _ := client.NewTLS(c.url, c.ca, nil, nil)
		cl.Token = func(context.Context) (string, error) { return tok.Token, nil }
		return cl
	}
	grants := func(namespace, name string) *v1.Grant {
		return &v1.Grant{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Grant"},
			ObjectMeta: meta.ObjectMeta{Name: name, Namespace: namespace},
			Spec:       v1.GrantSpec{Egress: []v1.EgressRule{{To: "api.linode.com"}}}}
	}
	if err := c.admin.Create(c.ctx, grants(sys, "linode")); err != nil {
		t.Fatal(err)
	}
	if err := c.admin.Create(c.ctx, grants("web3", "app")); err != nil {
		t.Fatal(err)
	}

	// ana can read everything everywhere (ClusterRoleBinding to view); bot is a service account of
	// web3 with the same; ctl is kevaso-system's own controller account, bound there.
	viewEverywhere := func(name string, s v1.Subject) {
		t.Helper()
		if err := c.admin.Create(c.ctx, clusterBind(name, "viewer", s)); err != nil {
			t.Fatal(err)
		}
	}
	viewEverywhere("ana-view", v1.Subject{Kind: "User", Name: "ana"})
	sa("bot", "web3")
	viewEverywhere("bot-view", v1.Subject{Kind: "ServiceAccount", Name: "bot", Namespace: "web3"})
	sa("ctl", sys)
	if err := c.admin.Create(c.ctx, &v1.RoleBinding{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "RoleBinding"},
		ObjectMeta: meta.ObjectMeta{Name: "ctl", Namespace: sys}, RoleRef: v1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
		Subjects: []v1.Subject{{Kind: "ServiceAccount", Name: "ctl"}}}); err != nil {
		t.Fatal(err)
	}
	ana, bot, ctl := c.as(t, "ana"), token("bot", "web3"), token("ctl", sys)

	for who, cl := range map[string]*client.Client{"ana": ana, "bot (web3)": bot} {
		var g v1.Grant
		if err := cl.Get(c.ctx, "Grant", sys, "linode", &g); err == nil || !strings.Contains(err.Error(), "namespace kevaso-system is reserved") {
			t.Errorf("%s: get a Grant in %s: want refused as reserved, got %v", who, sys, err)
		}
		if _, err := cl.List(c.ctx, "Grant", sys); err == nil {
			t.Errorf("%s: list Grants in %s: want refused", who, sys)
		}
		if err := cl.Create(c.ctx, grants(sys, "mine")); err == nil {
			t.Errorf("%s: create a Grant in %s: want refused", who, sys)
		}
		items, err := cl.List(c.ctx, "Grant", "")
		if err != nil {
			t.Fatalf("%s: list Grants everywhere: %v", who, err)
		}
		nss := namespacesOf(t, items)
		if slices.Contains(nss, sys) || !slices.Contains(nss, "web3") {
			t.Errorf("%s: list Grants everywhere gave namespaces %v: want web3 and never %s", who, nss, sys)
		}
	}

	var g v1.Grant
	if err := ctl.Get(c.ctx, "Grant", sys, "linode", &g); err != nil {
		t.Errorf("the namespace's own service account, bound there: %v", err)
	}
	if err := c.admin.Get(c.ctx, "Grant", sys, "linode", &g); err != nil {
		t.Errorf("cluster admin: %v", err)
	}
	items, err := c.admin.List(c.ctx, "Grant", "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(namespacesOf(t, items), sys) {
		t.Error("cluster admin: a list everywhere left kevaso-system out")
	}
}

func namespacesOf(t *testing.T, l *client.List) []string {
	t.Helper()
	var out []string
	for _, raw := range l.Items {
		var m struct {
			Metadata meta.ObjectMeta `json:"metadata"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m.Metadata.Namespace)
	}
	return out
}
