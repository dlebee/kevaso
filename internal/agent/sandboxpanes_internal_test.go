package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

// An OpenShell silo reaches only the sandbox endpoint (10.66.0.1:15443). That endpoint, as the
// agent makes it, takes panes into the same inbox as the local endpoint: a silo with spec.panes
// pushes a status pane and an HTML bundle with its token, and they are stored. No token, an
// unswapped placeholder, and a token of a silo without spec.panes are refused. A silo can't
// push more than maxPanes. Another silo's token is that other silo, never this one.
func TestSandboxEndpointTakesPanes(t *testing.T) {
	cp := &paneCP{}
	cps := httptest.NewServer(cp)
	t.Cleanup(cps.Close)
	a := &Agent{Client: client.New(cps.URL), HostName: "hv1", IdentityKey: []byte("0123456789abcdef0123456789abcdef")}
	shell := &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: "shell", UID: "u-shell"},
		Spec: v1.SiloSpec{Runtime: "openshell", Panes: &v1.PaneConfig{Allow: []string{"status", "html"}, MaxPanes: 2}}}
	other := &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: "other", UID: "u-other"},
		Spec: v1.SiloSpec{Runtime: "openshell", Panes: &v1.PaneConfig{Allow: []string{"status"}, MaxPanes: 2}}}
	quiet := &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: "quiet", UID: "u-quiet"},
		Spec: v1.SiloSpec{Runtime: "openshell"}}
	byUID := map[string]*v1.Silo{shell.UID: shell, other.UID: other, quiet.UID: quiet}
	a.panes = &PaneInbox{Client: a.Client, HostName: a.HostName, Silo: func(id kri.ID) (*v1.Silo, bool) {
		s, ok := byUID[id.UID]
		if !ok || s.UID != id.UID || s.Name != id.Name {
			return nil, false
		}
		return s, true
	}}
	ep := a.newSandboxEndpoint()
	idOfSilo := func(s *v1.Silo) kri.ID { return kri.ID{Namespace: s.Namespace, Name: s.Name, UID: s.UID} }
	ep.RegisterToken(a.SiloToken(shell.UID), idOfSilo(shell))
	ep.RegisterToken(a.SiloToken(other.UID), idOfSilo(other))
	ep.RegisterToken(a.SiloToken(quiet.UID), idOfSilo(quiet))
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
	tok := a.SiloToken(shell.UID)
	report := `{"panes":[{"pane":"build","kind":"status","state":"running"}]}`
	if code, msg := do(http.MethodPost, "/v1/panes", tok, "application/json", report); code != http.StatusNoContent {
		t.Fatalf("a report from an OpenShell silo: %d %q", code, msg)
	}
	n, _ := cp.counts()
	if n != 1 {
		t.Fatalf("stored reports: %d", n)
	}
	got, call := cp.report(0), cp.call(0)
	if got.Pane != "build" || got.Kind != "status" || got.Silo != "" || call.Name != "shell" || call.UID != "u-shell" {
		t.Fatalf("relayed %+v as %s/%s", got, call.Name, call.UID)
	}
	bundle := []byte("<html></html>")
	sum := sha256.Sum256(bundle)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if code, msg := do(http.MethodPut, "/v1/panes/bundles/"+digest, tok, "", string(bundle)); code != http.StatusNoContent {
		t.Fatalf("a bundle from an OpenShell silo: %d %q", code, msg)
	}
	_, nb := cp.counts()
	cp.mu.Lock()
	gotBundle := append([]byte(nil), cp.bundles[0]...)
	cp.mu.Unlock()
	if nb != 1 || string(gotBundle) != string(bundle) {
		t.Fatalf("stored bundles: %d", nb)
	}
	html := `{"panes":[{"pane":"preview","kind":"html","bundle":"` + digest + `"}]}`
	if code, msg := do(http.MethodPost, "/v1/panes", tok, "application/json", html); code != http.StatusNoContent {
		t.Fatalf("an html report from an OpenShell silo: %d %q", code, msg)
	}
	for _, bad := range []string{"", "openshell:resolve:env:v123_KEVASO_TOKEN"} {
		if code, msg := do(http.MethodPost, "/v1/panes", bad, "application/json", report); code != http.StatusNotFound || msg != "no Kevaso endpoint for this address" {
			t.Errorf("token %q: %d %q", bad, code, msg)
		}
	}
	if n, _ := cp.counts(); n != 2 {
		t.Fatalf("a refused push was stored: %d reports", n)
	}
	if code, msg := do(http.MethodPost, "/v1/panes", a.SiloToken(quiet.UID), "application/json", report); code != http.StatusForbidden || !strings.Contains(msg, "spec.panes") {
		t.Fatalf("a silo without spec.panes: %d %q", code, msg)
	}
	if n, _ := cp.counts(); n != 2 {
		t.Fatalf("a silo without spec.panes stored a pane: %d reports", n)
	}
	if code, msg := do(http.MethodPost, "/v1/panes", a.SiloToken(other.UID), "application/json", report); code != http.StatusNoContent {
		t.Fatalf("the other silo's token: %d %q", code, msg)
	}
	cp.mu.Lock()
	call = cp.calls[len(cp.calls)-1]
	cp.mu.Unlock()
	if call.Name != "other" || call.UID != "u-other" {
		t.Fatalf("the other silo's token pushed as %s/%s", call.Name, call.UID)
	}
	three := `{"panes":[{"pane":"a","kind":"status"},{"pane":"b","kind":"status"},{"pane":"c","kind":"status"}]}`
	if code, msg := do(http.MethodPost, "/v1/panes", tok, "application/json", three); code != http.StatusRequestEntityTooLarge || !strings.Contains(msg, "at most 2") {
		t.Fatalf("more than maxPanes: %d %q", code, msg)
	}
}
