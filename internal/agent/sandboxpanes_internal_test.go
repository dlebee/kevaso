package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

// An OpenShell silo reaches only the sandbox endpoint (10.66.0.1:15443), and that endpoint, as the
// agent makes it, takes no panes: a known silo's push is answered 404 "this host takes no panes"
// (the documented refusal), for reports and bundles alike, while the endpoint does know the silo.
func TestSandboxEndpointTakesNoPanes(t *testing.T) {
	a := &Agent{Client: client.New("http://127.0.0.1:1"), HostName: "hv1", IdentityKey: []byte("0123456789abcdef0123456789abcdef")}
	ep := a.newSandboxEndpoint()
	id := kri.ID{Namespace: "dev", Name: "shell", UID: "u-shell"}
	ep.RegisterToken(a.SiloToken(id.UID), id) // what keepEndpoint does for an OpenShell silo
	srv := httptest.NewServer(ep)
	t.Cleanup(srv.Close)
	do := func(method, path, token, contentType, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Host = "10.66.0.1:15443"
		req.Header.Set(v1.EndpointHeader, "1")
		if token != "" {
			req.Header.Set(v1.TokenHeader, token)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return resp.StatusCode, e.Error
	}
	tok := a.SiloToken(id.UID)
	report := `{"panes":[{"pane":"build","kind":"status","state":"running"}]}`
	if code, msg := do(http.MethodPost, "/v1/panes", tok, "application/json", report); code != http.StatusNotFound || msg != "this host takes no panes" {
		t.Fatalf("a report from an OpenShell silo: %d %q", code, msg)
	}
	digest := "sha256:" + strings.Repeat("ab", 32)
	if code, msg := do(http.MethodPut, "/v1/panes/bundles/"+digest, tok, "", "<html></html>"); code != http.StatusNotFound || msg != "this host takes no panes" {
		t.Fatalf("a bundle from an OpenShell silo: %d %q", code, msg)
	}
	// Not the refusal for an unknown silo: the endpoint knew this one.
	if code, msg := do(http.MethodPost, "/v1/panes", "", "application/json", report); code != http.StatusNotFound || msg != "no Kevaso endpoint for this address" {
		t.Fatalf("no token: %d %q", code, msg)
	}
}
