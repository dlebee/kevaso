package agent_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/sdk/kri"
)

// The sandbox endpoint (OpenShell silos): who is asking is the identity token OpenShell adds in
// place of the silo's placeholder, never where the request came from. An unknown token, none, or
// a placeholder OpenShell didn't swap is no silo; a silo forgotten loses its token. /proxy/HOST/…
// goes to the egress proxy as that silo, without the token.
func TestSandboxEndpointKnowsASiloByItsToken(t *testing.T) {
	cp := &fakeBroker{}
	cps := httptest.NewServer(cp)
	t.Cleanup(cps.Close)
	cp.answer = func(q client.AgentBrokerRequest) client.BrokerResponse {
		return client.BrokerResponse{Value: []byte("pw-" + q.Request.Name), Version: 1}
	}
	ep := &agent.Endpoint{Client: client.New(cps.URL), HostName: "hv1", Hosts: agent.SandboxHosts()}
	ep.Identify = ep.ByToken
	var proxied []string
	ep.Proxy = func(w http.ResponseWriter, r *http.Request, id kri.ID, host string) {
		proxied = append(proxied, id.Name+" "+host+" "+r.URL.Path+" token="+r.Header.Get(v1.TokenHeader))
		_, _ = io.WriteString(w, "proxied")
	}
	a := &agent.Agent{IdentityKey: []byte("0123456789abcdef0123456789abcdef")}
	agentA, agentB := kri.ID{Namespace: "dev", Name: "a", UID: "ua"}, kri.ID{Namespace: "dev", Name: "b", UID: "ub"}
	tokA, tokB := a.SiloToken(agentA.UID), a.SiloToken(agentB.UID)
	if tokA == tokB || tokA != a.SiloToken("ua") || len(tokA) < 32 {
		t.Fatalf("tokens %q %q", tokA, tokB)
	}
	if other := (&agent.Agent{IdentityKey: []byte("another host's key, 32 bytes!!!!")}).SiloToken("ua"); other == tokA {
		t.Fatal("two hosts give a silo the same token")
	}
	ep.RegisterToken(tokA, agentA)
	ep.RegisterToken(tokB, agentB)
	srv := httptest.NewServer(ep)
	t.Cleanup(srv.Close)
	do := func(path, token string) (int, string) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Host = "10.66.0.1:15443"
		req.Header.Set(v1.EndpointHeader, "1")
		if token != "" {
			req.Header.Set(v1.TokenHeader, token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	if code, body := do("/v1/secrets/db/password", tokA); code != 200 || body != "pw-db" {
		t.Fatalf("a's token: %d %q", code, body)
	}
	if q := cp.calls()[len(cp.calls())-1]; q.Name != "a" || q.UID != "ua" {
		t.Fatalf("asked as %s/%s", q.Name, q.UID)
	}
	for _, tok := range []string{"", "nope", "openshell:resolve:env:v123_KEVASO_TOKEN", strings.ToUpper(tokA)} {
		if code, _ := do("/v1/secrets/db/password", tok); code != http.StatusNotFound {
			t.Errorf("token %q: %d, want 404", tok, code)
		}
	}
	if code, body := do("/proxy/api.anthropic.com/v1/messages", tokB); code != 200 || body != "proxied" ||
		len(proxied) != 1 || proxied[0] != "b api.anthropic.com /v1/messages token=" {
		t.Fatalf("proxy: %d %q %v", code, body, proxied)
	}
	ep.UnregisterToken("ua")
	if code, _ := do("/v1/secrets/db/password", tokA); code != http.StatusNotFound {
		t.Fatalf("a forgotten silo's token still works: %d", code)
	}
}
