package integration

import (
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/approvals"
)

// proxy and intercept (design §8.5): the broker gives the silo's host the headers to add, by mode,
// for each entry whose secret allows that mode (a Secret's allowedDelivery lists them apart), and
// an entry that needs a person's yes is asked about per request, with where it goes.
func TestProxyAndInterceptInjections(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	gh := keyed("gh", map[string]string{"token": "gh-1"})
	gh.Spec.AllowedDelivery = []string{v1.DeliverIntercept} // never proxied
	ai := keyed("ai", map[string]string{"token": "ai-1"})
	for _, sec := range []*v1.Secret{gh, ai} {
		if err := c.admin.Create(c.ctx, sec); err != nil {
			t.Fatal(err)
		}
	}
	s := silo("agent", "web3")
	s.Spec.Secrets = []v1.SiloSecret{
		{Name: "gh", Key: "token", Deliver: v1.DeliverIntercept, To: &v1.InjectTarget{Host: "api.github.com"}},
		{Name: "ai", Key: "token", Deliver: v1.DeliverProxy, To: &v1.InjectTarget{Host: "api.anthropic.com", Header: "x-api-key", Format: "{{value}}"},
			Approval: &v1.ApprovalRule{Required: true}},
	}
	if err := c.admin.Create(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	// gh allows intercept only: proxying it is refused at apply.
	bad := silo("bad", "web3")
	bad.Spec.Secrets = []v1.SiloSecret{{Name: "gh", Key: "token", Deliver: v1.DeliverProxy, To: &v1.InjectTarget{Host: "api.github.com"}}}
	if err := c.admin.Create(c.ctx, bad); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "doesn't allow delivery proxy") {
		t.Fatalf("proxying a secret that allows intercept only: want 422, got %v", err)
	}
	s.Status.Host = "hv1"
	if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	hv1 := c.host(t, "hv1")
	broker := func(req client.BrokerRequest) client.BrokerResponse {
		t.Helper()
		var r client.BrokerResponse
		if err := hv1.Call(c.ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{Namespace: "web3", Name: "agent", UID: s.UID, Request: req}, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := broker(client.BrokerRequest{Op: client.OpInjections})
	got := map[string]client.Injection{}
	for _, in := range r.Injections {
		got[in.Mode] = in
	}
	if in := got[v1.DeliverIntercept]; in.Host != "api.github.com" || in.Header != "Authorization" || in.Value != "Bearer gh-1" || in.Approval {
		t.Fatalf("intercept: %+v", in)
	}
	if in := got[v1.DeliverProxy]; in.Host != "api.anthropic.com" || in.Header != "x-api-key" || in.Value != "ai-1" || !in.Approval {
		t.Fatalf("proxy: %+v", in)
	}
	// None of it is a file, an env or a broker value.
	if ds := secretDeliveries(broker(client.BrokerRequest{Op: client.OpDeliveryValues}).Deliveries); len(ds) != 0 {
		t.Fatalf("proxy/intercept delivered into the silo: %+v", ds)
	}
	if v := broker(client.BrokerRequest{Op: client.OpGetSecret, Name: "ai", Key: "token"}); len(v.Value) != 0 {
		t.Fatalf("the broker gave a proxied secret: %+v", v)
	}
	// intercept needs no yes; proxy waits for one, per request.
	if a := broker(client.BrokerRequest{Op: client.OpAskInject, Mode: v1.DeliverIntercept, Name: "gh", Host: "api.github.com", Method: "GET", Path: "/user"}); a.Error != "" || a.Pending != nil {
		t.Fatalf("intercept without approval: %+v", a)
	}
	ask := client.BrokerRequest{Op: client.OpAskInject, Mode: v1.DeliverProxy, Name: "ai", Host: "api.anthropic.com", Method: "POST", Path: "/v1/messages"}
	a := broker(ask)
	if a.Pending == nil {
		t.Fatalf("proxy with approval: %+v", a)
	}
	var pending v1.Approval
	if err := c.admin.Get(c.ctx, "Approval", "web3", a.Pending.Name, &pending); err != nil {
		t.Fatal(err)
	}
	if pending.Spec.Use != v1.ApprovalForProxy || pending.Spec.Destination == nil || pending.Spec.Destination.Host != "api.anthropic.com" || pending.Spec.Destination.Path != "/v1/messages" {
		t.Fatalf("the approval: %+v", pending.Spec)
	}
	if err := c.admin.Call(c.ctx, http.MethodPost, "/apis/kevaso/v1/namespaces/web3/approvals/"+pending.Name+"/approve",
		client.ApprovalAnswer{Request: approvals.RequestID(&pending)}, nil); err != nil {
		t.Fatal(err)
	}
	ask.Approval = pending.Name
	if a := broker(ask); a.Error != "" || a.Pending != nil {
		t.Fatalf("after the yes: %+v", a)
	}
	// The secret's owner narrows it to intercept: the proxy gets it no more.
	var cur v1.Secret
	if err := c.admin.Get(c.ctx, "Secret", "web3", "ai", &cur); err != nil {
		t.Fatal(err)
	}
	cur.Spec.AllowedDelivery = []string{v1.DeliverIntercept}
	if err := c.admin.Update(c.ctx, &cur); err != nil {
		t.Fatal(err)
	}
	for _, in := range broker(client.BrokerRequest{Op: client.OpInjections}).Injections {
		if in.Mode == v1.DeliverProxy {
			t.Fatalf("proxied after allowedDelivery dropped proxy: %+v", in)
		}
	}
	// Another host, or the other mode, is not the entry: refused like a missing secret.
	if a := broker(client.BrokerRequest{Op: client.OpAskInject, Mode: v1.DeliverIntercept, Name: "ai", Host: "api.anthropic.com"}); a.Error == "" {
		t.Fatalf("the other mode: %+v", a)
	}
}
