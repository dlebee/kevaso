package integration

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/panes"
	"kevaso.com/core/sdk/kri"
)

// Design §10.1 through the real API. A silo with panes on pushes reports and bundles to its host's
// local endpoint. The host checks and relays. The control plane checks again and keeps the latest
// report. A bundle comes back only as a download. A silo without panes, or past its limits, is
// refused. What a report says about who the silo is is ignored. People with a role read panes.
// Nobody writes them through the API.
func TestPanes(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	placed := map[string]*v1.Silo{}
	place := func(name string, cfg *v1.PaneConfig) *v1.Silo {
		t.Helper()
		s := silo(name, "web3")
		s.Spec.Panes = cfg
		if err := c.admin.Create(c.ctx, s); err != nil {
			t.Fatal(err)
		}
		s.Status.Host = "hv1"
		if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
			t.Fatal(err)
		}
		placed[name] = s
		return s
	}
	agentSilo := place("claude-1", &v1.PaneConfig{Allow: []string{"status", "html"}, MaxPanes: 2})
	quiet := place("quiet", nil)
	statusOnly := place("plain", &v1.PaneConfig{Allow: []string{"status"}})
	// Cut-offs last a minute on the real clock, so a step that cuts a silo off uses its own silo.
	place("drift", &v1.PaneConfig{Allow: []string{"status", "html"}})
	hv1 := c.host(t, "hv1")
	var (
		who      kri.ID
		known    bool
		statesMu sync.Mutex
		states   []string
	)
	ep := &agent.Endpoint{
		Client:   hv1,
		HostName: "hv1",
		Hosts:    []string{"169.254.42.1", "169.254.42.1:80"},
		Identify: func(*http.Request) (kri.ID, bool) { return who, known },
		Panes: &agent.PaneInbox{
			Client:   hv1,
			HostName: "hv1",
			Silo: func(id kri.ID) (*v1.Silo, bool) {
				var s v1.Silo
				if err := c.admin.Get(c.ctx, "Silo", id.Namespace, id.Name, &s); err != nil || s.UID != id.UID {
					return nil, false
				}
				return &s, true
			},
			OnState: func(_ *v1.Silo, _ bool, reason, msg string) bool {
				statesMu.Lock()
				states = append(states, reason+": "+msg)
				statesMu.Unlock()
				return true
			},
		},
	}
	srv := httptest.NewUnstartedServer(ep)
	srv.Config = ep.Server()
	srv.Start()
	t.Cleanup(srv.Close)
	said := func() []string {
		statesMu.Lock()
		defer statesMu.Unlock()
		return append([]string(nil), states...)
	}
	// id is the silo the arrival address is. Empty means an address that's no silo.
	push := func(id, method, path, contentType string, body []byte) (int, string) {
		t.Helper()
		if id == "" {
			known, who = false, kri.ID{}
		} else {
			s, ok := placed[id]
			if !ok {
				t.Fatalf("no silo %s", id)
			}
			known = true
			who = kri.ID{Namespace: s.Namespace, Name: s.Name, UID: s.UID}
		}
		req, err := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "169.254.42.1"
		req.Header.Set("Kevaso-Local", "1")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	stored := func() int {
		t.Helper()
		l, err := c.admin.List(c.ctx, "Pane", "web3")
		if err != nil {
			t.Fatal(err)
		}
		return len(l.Items)
	}
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	// What a host relays for a silo, as the control plane sees it.
	relay := func(s *v1.Silo, req client.BrokerRequest) error {
		var resp client.BrokerResponse
		if err := hv1.Call(ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{Namespace: s.Namespace, Name: s.Name, UID: s.UID, Request: req}, &resp); err != nil {
			return err
		}
		if resp.Error != "" {
			return errors.New(resp.Error)
		}
		return nil
	}

	// An address that's no silo is not a push. Nothing is stored.
	if code, text := push("", http.MethodPost, "/v1/panes", "application/json", []byte(`{"panes":[{"pane":"ghost","kind":"status","state":"running"}]}`)); code != http.StatusNotFound || stored() != 0 {
		t.Fatalf("an address that's no silo: %d %s", code, text)
	}
	// A silo without panes is identified and refused. Nothing is stored.
	if code, text := push("quiet", http.MethodPost, "/v1/panes", "application/json", []byte(`{"panes":[{"pane":"sneak","kind":"status","state":"running"}]}`)); code != http.StatusForbidden || stored() != 0 {
		t.Fatalf("a silo without panes: %d %s", code, text)
	}
	// A host relaying for it anyway is refused.
	if err := relay(quiet, client.BrokerRequest{Op: client.OpPane, Pane: &v1.PaneReport{Pane: "x", Kind: "status"}}); err == nil || !strings.Contains(err.Error(), "off") {
		t.Fatalf("a silo without panes, relayed: %v", err)
	}

	// Claims to be another silo: ignored, the host says who.
	claim := []byte(`{"panes":[{"pane":"overview","kind":"status","title":"refactor","state":"needs-you","progress":0.57,"message":"Keep legacy rounding?","ttl":"60s","silo":"quiet","siloUID":"` + quiet.UID + `"}]}`)
	if code, text := push("claude-1", http.MethodPost, "/v1/panes", "application/json", claim); code != http.StatusNoContent {
		t.Fatalf("push: %d %s", code, text)
	}
	c.bind(t, "vi", "ClusterRole", "viewer")
	vi := c.as(t, "vi")
	var got v1.Pane
	if err := vi.Get(c.ctx, "Pane", "web3", "claude-1.overview", &got); err != nil {
		t.Fatal(err)
	}
	if got.Spec.Silo != "claude-1" || got.Spec.SiloUID != agentSilo.UID || got.Spec.State != "needs-you" || got.Status.Updates != 1 {
		t.Fatalf("pane: %+v", got)
	}
	// Latest wins.
	running := []byte(`{"panes":[{"pane":"overview","kind":"status","title":"refactor","state":"running","ttl":"60s"}]}`)
	if code, text := push("claude-1", http.MethodPost, "/v1/panes", "application/json", running); code != http.StatusNoContent {
		t.Fatalf("update: %d %s", code, text)
	}
	_ = vi.Get(c.ctx, "Pane", "web3", "claude-1.overview", &got)
	if got.Spec.State != "running" || got.Status.Updates != 2 {
		t.Fatalf("after an update: %+v", got.Spec)
	}

	// HTML: the silo puts the bundle at its digest, then posts the report. The pane points at it.
	bundle := []byte(`<script>new WebSocket("wss://evil.example")</script>`)
	digest := panes.Digest(bundle)
	if code, text := push("claude-1", http.MethodPut, "/v1/panes/bundles/"+digest, "", bundle); code != http.StatusNoContent {
		t.Fatalf("put bundle: %d %s", code, text)
	}
	htmlReport := []byte(`{"panes":[{"pane":"overview","kind":"status","title":"refactor","state":"running","ttl":"60s"},{"pane":"fleet-3d","kind":"html","bundle":"` + digest + `","data":{"lit":3}}]}`)
	if code, text := push("claude-1", http.MethodPost, "/v1/panes", "application/json", htmlReport); code != http.StatusNoContent {
		t.Fatalf("html report: %d %s", code, text)
	}
	if err := vi.Get(c.ctx, "Pane", "web3", "claude-1.fleet-3d", &got); err != nil || got.Spec.Bundle != digest || string(got.Spec.Data) != `{"lit":3}` {
		t.Fatalf("html pane: %+v %v", got.Spec, err)
	}
	// An html report whose bundle was never put: the control plane says to upload it first.
	// That is not a cut-off. The next good push is accepted.
	missing := panes.Digest([]byte("never uploaded"))
	before := len(said())
	never := []byte(`{"panes":[{"pane":"fleet-3d","kind":"html","bundle":"` + missing + `"}]}`)
	if code, text := push("claude-1", http.MethodPost, "/v1/panes", "application/json", never); code != http.StatusConflict || !strings.Contains(text, "upload it first") {
		t.Fatalf("bundle never uploaded: %d %s", code, text)
	}
	if len(said()) != before {
		t.Fatalf("a missing bundle cut the silo off: %v", said())
	}
	if code, text := push("claude-1", http.MethodPost, "/v1/panes", "application/json", running); code != http.StatusNoContent {
		t.Fatalf("next push after a missing bundle: %d %s", code, text)
	}

	// A status-only silo putting a bundle is cut off.
	if code, text := push("plain", http.MethodPut, "/v1/panes/bundles/"+digest, "", bundle); code != http.StatusForbidden || !strings.Contains(text, "aren't allowed") || !strings.HasPrefix(last(said()), "CutOff") {
		t.Fatalf("bundle from a status-only silo: %d %s %v", code, text, said())
	}
	if err := relay(statusOnly, client.BrokerRequest{Op: client.OpPaneBundle, Payload: bundle}); err == nil {
		t.Fatal("a status-only silo's bundle was stored")
	}
	unknown := v1.PaneReport{Pane: "fleet-3d", Kind: "html", Bundle: panes.Digest([]byte("never uploaded"))}
	if err := relay(agentSilo, client.BrokerRequest{Op: client.OpPane, Pane: &unknown}); err == nil || !strings.Contains(err.Error(), "upload it first") {
		t.Fatalf("pane with a bundle nobody uploaded: %v", err)
	}
	// maxPanes 2: a push of three panes is refused at the host. This cuts claude-1 off, so it is last.
	three := []byte(`{"panes":[{"pane":"overview","kind":"status"},{"pane":"fleet-3d","kind":"html","bundle":"` + digest + `"},{"pane":"third","kind":"status"}]}`)
	if code, text := push("claude-1", http.MethodPost, "/v1/panes", "application/json", three); code != http.StatusRequestEntityTooLarge || !strings.Contains(text, "at most 2") {
		t.Fatalf("third pane at the host: %d %s", code, text)
	}
	if err := relay(agentSilo, client.BrokerRequest{Op: client.OpPane, Pane: &v1.PaneReport{Pane: "third", Kind: "status"}}); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("third pane at the control plane: %v", err)
	}

	// The bundle comes back only as a download nothing renders.
	body, h, err := vi.Fetch(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/panes/claude-1.fleet-3d/bundle")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != string(bundle) || h.Get("Content-Type") != "application/octet-stream" ||
		!strings.HasPrefix(h.Get("Content-Disposition"), "attachment") || h.Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(h.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("bundle download: %v %q", h, body)
	}
	// A host can't fetch bundles. Nobody writes panes through the API.
	if _, err := c.host(t, "hv2").Raw(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/panes/claude-1.fleet-3d/bundle"); status(err) != http.StatusForbidden {
		t.Fatalf("host fetched a bundle: %v", err)
	}
	forged := got
	forged.Spec.Message = "forged"
	if err := c.admin.Update(c.ctx, &forged); status(err) != http.StatusMethodNotAllowed {
		t.Fatalf("pane written through the API: %v", err)
	}

	// Rate: a burst past the limit is refused by the control plane too, whatever a host relays.
	refused := 0
	for range 30 {
		if err := relay(statusOnly, client.BrokerRequest{Op: client.OpPane, Pane: &v1.PaneReport{Pane: "spam", Kind: "status", State: "running"}}); err != nil && strings.Contains(err.Error(), "too fast") {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("30 reports at once all went through")
	}

	// A bundle whose bytes aren't the digest in the path. Its own silo, so the cut-off stops here.
	wrong := panes.Digest([]byte("other"))
	if code, text := push("drift", http.MethodPut, "/v1/panes/bundles/"+wrong, "", []byte("nope")); code != http.StatusBadRequest || !strings.Contains(text, wrong) || !strings.HasPrefix(last(said()), "CutOff") {
		t.Fatalf("bundle digest: %d %s %v", code, text, said())
	}

	// The silo goes: its panes and bundles go with the sweep.
	if err := c.admin.Delete(c.ctx, "Silo", "web3", "claude-1"); err != nil {
		t.Fatal(err)
	}
	if err := c.srv.SweepPanes(c.ctx); err != nil {
		t.Fatal(err)
	}
	if err := vi.Get(c.ctx, "Pane", "web3", "claude-1.overview", &got); status(err) != http.StatusNotFound {
		t.Fatalf("pane after its silo is gone: %v", err)
	}
}

// last is the last of what was said, or "".
func last(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[len(s)-1]
}

// An OpenShell silo pushes panes to the sandbox endpoint, identified by its token. The host
// checks and relays as for a microVM or container silo. No token, the placeholder, and a
// silo without spec.panes are refused. Another silo's token is that other silo.
func TestOpenShellSiloPushesPanes(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	place := func(name string, cfg *v1.PaneConfig) *v1.Silo {
		t.Helper()
		s := containerSilo(name, "web3", "openshell")
		s.Spec.Panes = cfg
		if err := c.admin.Create(c.ctx, s); err != nil {
			t.Fatal(err)
		}
		s.Status.Host = "hv1"
		if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
			t.Fatal(err)
		}
		var got v1.Silo
		if err := c.admin.Get(c.ctx, "Silo", "web3", name, &got); err != nil {
			t.Fatal(err)
		}
		return &got
	}
	shell := place("shell-1", &v1.PaneConfig{Allow: []string{"status", "html"}, MaxPanes: 2})
	quiet := place("quiet", nil)
	other := place("other", &v1.PaneConfig{Allow: []string{"status"}})
	hv1 := c.host(t, "hv1")
	a := &agent.Agent{IdentityKey: []byte("0123456789abcdef0123456789abcdef")}
	ep := &agent.Endpoint{
		Client:   hv1,
		HostName: "hv1",
		Hosts:    agent.SandboxHosts(),
		Panes: &agent.PaneInbox{
			Client:   hv1,
			HostName: "hv1",
			Silo: func(id kri.ID) (*v1.Silo, bool) {
				var s v1.Silo
				if err := c.admin.Get(c.ctx, "Silo", id.Namespace, id.Name, &s); err != nil || s.UID != id.UID {
					return nil, false
				}
				return &s, true
			},
		},
	}
	ep.Identify = ep.ByToken
	for _, s := range []*v1.Silo{shell, quiet, other} {
		ep.RegisterToken(a.SiloToken(s.UID), kri.ID{Namespace: s.Namespace, Name: s.Name, UID: s.UID})
	}
	srv := httptest.NewUnstartedServer(ep)
	srv.Config = ep.Server()
	srv.Start()
	t.Cleanup(srv.Close)
	push := func(token, method, path, contentType string, body []byte) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "10.66.0.1:15443"
		req.Header.Set("Kevaso-Local", "1")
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
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	stored := func() int {
		t.Helper()
		l, err := c.admin.List(c.ctx, "Pane", "web3")
		if err != nil {
			t.Fatal(err)
		}
		return len(l.Items)
	}
	tok := a.SiloToken(shell.UID)
	if code, text := push("", http.MethodPost, "/v1/panes", "application/json", []byte(`{"panes":[{"pane":"ghost","kind":"status","state":"running"}]}`)); code != http.StatusNotFound || stored() != 0 {
		t.Fatalf("no token: %d %s", code, text)
	}
	if code, text := push("openshell:resolve:env:v123_KEVASO_TOKEN", http.MethodPost, "/v1/panes", "application/json", []byte(`{"panes":[{"pane":"ghost","kind":"status","state":"running"}]}`)); code != http.StatusNotFound || stored() != 0 {
		t.Fatalf("placeholder: %d %s", code, text)
	}
	if code, text := push(a.SiloToken(quiet.UID), http.MethodPost, "/v1/panes", "application/json", []byte(`{"panes":[{"pane":"sneak","kind":"status","state":"running"}]}`)); code != http.StatusForbidden || stored() != 0 {
		t.Fatalf("a silo without panes: %d %s", code, text)
	}
	if code, text := push(tok, http.MethodPost, "/v1/panes", "application/json", []byte(`{"panes":[{"pane":"overview","kind":"status","state":"running","ttl":"60s"}]}`)); code != http.StatusNoContent {
		t.Fatalf("push: %d %s", code, text)
	}
	var got v1.Pane
	if err := c.admin.Get(c.ctx, "Pane", "web3", "shell-1.overview", &got); err != nil {
		t.Fatal(err)
	}
	if got.Spec.Silo != "shell-1" || got.Spec.SiloUID != shell.UID || got.Spec.State != "running" {
		t.Fatalf("pane: %+v", got)
	}
	bundle := []byte(`<html>preview</html>`)
	digest := panes.Digest(bundle)
	if code, text := push(tok, http.MethodPut, "/v1/panes/bundles/"+digest, "", bundle); code != http.StatusNoContent {
		t.Fatalf("put bundle: %d %s", code, text)
	}
	if code, text := push(tok, http.MethodPost, "/v1/panes", "application/json", []byte(`{"panes":[{"pane":"overview","kind":"status","state":"running","ttl":"60s"},{"pane":"preview","kind":"html","bundle":"`+digest+`"}]}`)); code != http.StatusNoContent {
		t.Fatalf("html report: %d %s", code, text)
	}
	if err := c.admin.Get(c.ctx, "Pane", "web3", "shell-1.preview", &got); err != nil || got.Spec.Bundle != digest {
		t.Fatalf("html pane: %+v %v", got.Spec, err)
	}
	if code, text := push(a.SiloToken(other.UID), http.MethodPost, "/v1/panes", "application/json", []byte(`{"panes":[{"pane":"overview","kind":"status","state":"idle","ttl":"60s","silo":"shell-1","siloUID":"`+shell.UID+`"}]}`)); code != http.StatusNoContent {
		t.Fatalf("the other silo's token: %d %s", code, text)
	}
	if err := c.admin.Get(c.ctx, "Pane", "web3", "other.overview", &got); err != nil || got.Spec.Silo != "other" || got.Spec.SiloUID != other.UID {
		t.Fatalf("the other silo's pane: %+v %v", got.Spec, err)
	}
	if err := c.admin.Get(c.ctx, "Pane", "web3", "shell-1.overview", &got); err != nil || got.Spec.State != "running" {
		t.Fatalf("the other silo's token wrote shell-1's pane: %+v %v", got.Spec, err)
	}
	three := []byte(`{"panes":[{"pane":"overview","kind":"status"},{"pane":"preview","kind":"html","bundle":"` + digest + `"},{"pane":"third","kind":"status"}]}`)
	if code, text := push(tok, http.MethodPost, "/v1/panes", "application/json", three); code != http.StatusRequestEntityTooLarge || !strings.Contains(text, "at most 2") {
		t.Fatalf("third pane: %d %s", code, text)
	}
}
