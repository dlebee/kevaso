package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/panes"
	"kevaso.com/core/sdk/kri"
)

// paneCP stands in for the control plane: it records relayed reports and bundles,
// and can answer with an error.
type paneCP struct {
	mu      sync.Mutex
	reports []v1.PaneReport
	bundles [][]byte
	calls   []client.AgentBrokerRequest
	err     string
}

func (c *paneCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req client.AgentBrokerRequest
	if json.NewDecoder(r.Body).Decode(&req) != nil || r.URL.Path != client.PathAgentBroker {
		http.Error(w, "no", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.calls = append(c.calls, req)
	switch req.Request.Op {
	case client.OpPane:
		if req.Request.Pane != nil {
			c.reports = append(c.reports, *req.Request.Pane)
		}
	case client.OpPaneBundle:
		c.bundles = append(c.bundles, append([]byte(nil), req.Request.Payload...))
	}
	msg := c.err
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(client.BrokerResponse{Error: msg})
}

func (c *paneCP) setErr(msg string) {
	c.mu.Lock()
	c.err = msg
	c.mu.Unlock()
}

func (c *paneCP) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.reports), len(c.bundles)
}

func (c *paneCP) report(i int) v1.PaneReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reports[i]
}

func (c *paneCP) call(i int) client.AgentBrokerRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[i]
}

type paneInboxRig struct {
	in     *PaneInbox
	cp     *paneCP
	clk    *clock.Fake
	silo   *v1.Silo
	id     kri.ID
	states []string
	known  bool
}

func newPaneInbox(t *testing.T, cfg *v1.PaneConfig) *paneInboxRig {
	t.Helper()
	r := &paneInboxRig{
		cp:    &paneCP{},
		clk:   clock.NewFake(time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)),
		id:    kri.ID{Namespace: "ux", Name: "agent", UID: "u1"},
		known: true,
	}
	r.silo = &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "ux", Name: "agent", UID: "u1"}, Spec: v1.SiloSpec{Panes: cfg}}
	srv := httptest.NewServer(r.cp)
	t.Cleanup(srv.Close)
	r.in = &PaneInbox{
		Client:   client.New(srv.URL),
		HostName: "hv1",
		Clock:    r.clk,
		Silo: func(kri.ID) (*v1.Silo, bool) {
			if !r.known {
				return nil, false
			}
			return r.silo, true
		},
		OnState: func(_ *v1.Silo, _ bool, reason, msg string) bool {
			r.states = append(r.states, reason+": "+msg)
			return true
		},
	}
	return r
}

func (r *paneInboxRig) post(body string) *httptest.ResponseRecorder {
	return r.postType(body, "application/json")
}

func (r *paneInboxRig) postType(body, contentType string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/panes", strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	r.in.ServeReports(w, req, r.id)
	return w
}

func (r *paneInboxRig) put(digest string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/v1/panes/bundles/"+digest, bytes.NewReader(body))
	w := httptest.NewRecorder()
	r.in.ServeBundle(w, req, r.id, digest)
	return w
}

func (r *paneInboxRig) last() string {
	if len(r.states) == 0 {
		return ""
	}
	return r.states[len(r.states)-1]
}

const (
	goodPane = `{"panes":[{"pane":"build","kind":"status","state":"running","silo":"someone-else","siloUID":"x"}]}`
	goodIdle = `{"panes":[{"pane":"a","kind":"status","state":"idle"}]}`
	badField = `{"panes":[{"pane":"a","kind":"status","nope":1}]}`
)

func TestPanePushAccepted(t *testing.T) {
	r := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status"}})
	w := r.post(goodPane)
	if w.Code != 204 {
		t.Fatalf("push: %d %s", w.Code, w.Body)
	}
	n, _ := r.cp.counts()
	got := r.cp.report(0)
	call := r.cp.call(0)
	if n != 1 || got.Silo != "" || got.SiloUID != "" || got.TTL != "1m0s" || got.Pane != "build" {
		t.Fatalf("relayed %+v", got)
	}
	if call.Namespace != "ux" || call.Name != "agent" || call.UID != "u1" || call.Host != "hv1" || call.Request.Op != client.OpPane {
		t.Fatalf("broker %+v", call)
	}
	if w = r.post(goodPane); w.Code != 204 {
		t.Fatalf("again: %d %s", w.Code, w.Body)
	}
	if n, _ = r.cp.counts(); n != 1 {
		t.Fatalf("unchanged report relayed again (%d)", n)
	}
	r.clk.Step(30 * time.Second)
	if w = r.post(goodPane); w.Code != 204 {
		t.Fatalf("refresh: %d %s", w.Code, w.Body)
	}
	if n, _ = r.cp.counts(); n != 2 {
		t.Fatalf("a report halfway to stale wasn't refreshed (%d)", n)
	}
	if r.last() != "Pushed: " {
		t.Fatalf("state %q", r.last())
	}
}

func TestPanePushOff(t *testing.T) {
	r := newPaneInbox(t, nil)
	w := r.post(goodPane)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "spec.panes") {
		t.Fatalf("off: %d %s", w.Code, w.Body)
	}
	if len(r.states) != 0 {
		t.Fatalf("cut off with panes off: %v", r.states)
	}
	if n, b := r.cp.counts(); n != 0 || b != 0 {
		t.Fatalf("relayed %d reports, %d bundles", n, b)
	}
	if w = r.post(goodPane); w.Code != 403 {
		t.Fatalf("still off, not cut off: %d %s", w.Code, w.Body)
	}
}

func TestPanePushUnknownSilo(t *testing.T) {
	r := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status"}})
	r.known = false
	w := r.post(goodPane)
	if w.Code != 404 || !strings.Contains(w.Body.String(), "no such silo") {
		t.Fatalf("unknown: %d %s", w.Code, w.Body)
	}
	if n, b := r.cp.counts(); n != 0 || b != 0 {
		t.Fatalf("relayed %d reports, %d bundles", n, b)
	}
}

func TestPanePushCaps(t *testing.T) {
	status := &v1.PaneConfig{Allow: []string{"status"}, MaxPanes: 2}
	over := strings.Repeat("x", int(panes.MaxPush(status, panes.Defaults))+1)
	htmlBundle := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	long := strings.Repeat("m", panes.Defaults.MaxReport+1)
	for _, c := range []struct {
		name   string
		cfg    *v1.PaneConfig
		body   string
		status int
	}{
		{"body over MaxPush", status, over, 413},
		{"more panes than maxPanes", status, `{"panes":[{"pane":"a","kind":"status"},{"pane":"b","kind":"status"},{"pane":"c","kind":"status"}]}`, 413},
		{"kind not allowed", status, `{"panes":[{"pane":"preview","kind":"html","bundle":"` + htmlBundle + `"}]}`, 403},
		{"report over MaxReport", status, `{"panes":[{"pane":"a","kind":"status","message":"` + long + `"}]}`, 413},
		{"unknown field", status, badField, 400},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newPaneInbox(t, c.cfg)
			w := r.post(c.body)
			if w.Code != c.status {
				t.Fatalf("status %d, want %d (%s)", w.Code, c.status, w.Body)
			}
			if !strings.HasPrefix(r.last(), "CutOff") {
				t.Fatalf("state %q", r.last())
			}
			w = r.post(goodIdle)
			if w.Code != 429 || w.Header().Get("Retry-After") != "60" {
				t.Fatalf("next: %d retry %q (%s)", w.Code, w.Header().Get("Retry-After"), w.Body)
			}
			if n, b := r.cp.counts(); n != 0 || b != 0 {
				t.Fatalf("relayed %d reports, %d bundles", n, b)
			}
		})
	}
}

func TestPanePushBackoff(t *testing.T) {
	r := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status"}})
	w := r.post(badField)
	if w.Code != 400 || !strings.Contains(r.last(), "refused for 1m0s") {
		t.Fatalf("first cut: %d %s", w.Code, r.last())
	}
	r.clk.Step(61 * time.Second)
	w = r.post(badField)
	if w.Code != 400 || !strings.Contains(r.last(), "refused for 2m0s") {
		t.Fatalf("second cut: %d %s", w.Code, r.last())
	}
	w = r.post(goodIdle)
	if w.Code != 429 || w.Header().Get("Retry-After") != "120" {
		t.Fatalf("while cut off: %d retry %q (%s)", w.Code, w.Header().Get("Retry-After"), w.Body)
	}
	// 2m, then 4m, 8m, and the cap of 15m held the time after that.
	for _, step := range []struct {
		wait, want string
	}{
		{"2m", "4m0s"},
		{"4m", "8m0s"},
		{"8m", "15m0s"},
		{"15m", "15m0s"},
	} {
		d, err := time.ParseDuration(step.wait)
		if err != nil {
			t.Fatal(err)
		}
		r.clk.Step(d)
		w = r.post(badField)
		if w.Code != 400 || !strings.Contains(r.last(), "refused for "+step.want) {
			t.Fatalf("after %s: %d %s", step.wait, w.Code, r.last())
		}
	}
	w = r.post(goodIdle)
	if w.Code != 429 || w.Header().Get("Retry-After") != "900" {
		t.Fatalf("capped: %d retry %q (%s)", w.Code, w.Header().Get("Retry-After"), w.Body)
	}
	r.clk.Step(15 * time.Minute)
	if w = r.post(goodIdle); w.Code != 204 {
		t.Fatalf("after the cut: %d %s", w.Code, w.Body)
	}
	w = r.post(badField)
	if w.Code != 400 || !strings.Contains(r.last(), "refused for 1m0s") {
		t.Fatalf("backoff reset: %d %s", w.Code, r.last())
	}
	w = r.post(goodIdle)
	if w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Fatalf("a minute again: %d retry %q", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestPanePushRate(t *testing.T) {
	r := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status"}})
	lim := panes.Defaults
	lim.Rate = 1
	lim.Burst = 2
	r.in.Limits = lim
	var codes []int
	for range 3 {
		codes = append(codes, r.post(goodIdle).Code)
	}
	if codes[0] != 204 || codes[1] != 204 || codes[2] != 429 {
		t.Fatalf("codes %v", codes)
	}
	if !strings.HasPrefix(r.last(), "CutOff") || !strings.Contains(r.last(), "faster than") {
		t.Fatalf("state %q", r.last())
	}
}

func TestPanePushWrongContentType(t *testing.T) {
	r := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status"}})
	w := r.postType(goodIdle, "text/plain")
	if w.Code != 415 {
		t.Fatalf("type: %d %s", w.Code, w.Body)
	}
	if len(r.states) != 0 {
		t.Fatalf("wrong type cut the silo off: %v", r.states)
	}
	if w = r.post(goodIdle); w.Code != 204 {
		t.Fatalf("then a good push: %d %s", w.Code, w.Body)
	}
}

func TestPaneBundle(t *testing.T) {
	body := []byte("<!doctype html><p>hi</p>")
	digest := panes.Digest(body)
	r := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status", "html"}})
	w := r.put(digest, body)
	if w.Code != 204 {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	_, n := r.cp.counts()
	if n != 1 || string(r.cp.bundles[0]) != string(body) || r.cp.call(0).Request.Op != client.OpPaneBundle {
		t.Fatalf("bundle relayed %d times", n)
	}
	// The control plane keeps only a few bundles per silo and deletes older ones, so a second PUT
	// of the same bundle is relayed again (it was checked, sized, hashed, and cost a token).
	if w = r.put(digest, body); w.Code != 204 {
		t.Fatalf("put again: %d %s", w.Code, w.Body)
	}
	if _, n = r.cp.counts(); n != 2 || string(r.cp.bundles[1]) != string(body) {
		t.Fatalf("a second put of the same bundle wasn't relayed (%d)", n)
	}
	if w = r.put(digest, append(append([]byte(nil), body...), 'x')); w.Code != 400 || !strings.HasPrefix(r.last(), "CutOff") {
		t.Fatalf("bad digest: %d %s state %q", w.Code, w.Body, r.last())
	}
	if !strings.Contains(w.Body.String(), "its sha256 isn't "+digest) {
		t.Fatalf("digest message: %s", w.Body)
	}
	only := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status"}})
	if w = only.put(digest, body); w.Code != 403 {
		t.Fatalf("status only: %d %s", w.Code, w.Body)
	}
	if _, n = only.cp.counts(); n != 0 {
		t.Fatal("relayed a bundle for a status-only silo")
	}
	// The bad digest cut this silo off. Once that minute passes, the report relays.
	r.clk.Step(61 * time.Second)
	report := fmt.Sprintf(`{"panes":[{"pane":"preview","kind":"html","bundle":%q,"data":{"n":1}}]}`, digest)
	if w = r.post(report); w.Code != 204 {
		t.Fatalf("html report: %d %s", w.Code, w.Body)
	}
	reports, bundles := r.cp.counts()
	if reports != 1 || bundles != 2 || r.cp.report(0).Bundle != digest {
		t.Fatalf("report %+v (reports %d bundles %d)", r.cp.report(0), reports, bundles)
	}
}

func TestPaneRelayTimeout(t *testing.T) {
	prev := paneRelayTimeout
	paneRelayTimeout = 50 * time.Millisecond
	t.Cleanup(func() { paneRelayTimeout = prev })

	// The control plane never answers until the test ends. The channel is closed in cleanup
	// before the server is, so a handler still blocked here can return and the server can shut down.
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-release
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	r := &paneInboxRig{
		clk: clock.NewFake(time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)),
		id:  kri.ID{Namespace: "ux", Name: "agent", UID: "u1"},
	}
	r.silo = &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "ux", Name: "agent", UID: "u1"}, Spec: v1.SiloSpec{Panes: &v1.PaneConfig{Allow: []string{"status"}}}}
	r.in = &PaneInbox{
		Client:   client.New(srv.URL),
		HostName: "hv1",
		Clock:    r.clk,
		Silo:     func(kri.ID) (*v1.Silo, bool) { return r.silo, true },
	}
	push := func() *httptest.ResponseRecorder {
		t.Helper()
		ch := make(chan *httptest.ResponseRecorder, 1)
		go func() { ch <- r.post(goodIdle) }()
		select {
		case w := <-ch:
			return w
		case <-time.After(time.Second):
			t.Fatal("no answer within a second")
			return nil
		}
	}
	if w := push(); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("push: %d %s", w.Code, w.Body)
	}
	if w := push(); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("second push stuck on the lock: %d %s", w.Code, w.Body)
	}
}

func TestPaneStateWriteRetried(t *testing.T) {
	r := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status"}})
	var oks []bool
	r.in.OnState = func(_ *v1.Silo, ok bool, _, _ string) bool {
		if !ok {
			return true
		}
		oks = append(oks, true)
		return len(oks) > 1
	}
	if w := r.post(goodIdle); w.Code != 204 {
		t.Fatalf("first: %d %s", w.Code, w.Body)
	}
	if w := r.post(goodIdle); w.Code != 204 {
		t.Fatalf("second: %d %s", w.Code, w.Body)
	}
	if len(oks) != 2 {
		t.Fatalf("OnState with ok=true was called %d times", len(oks))
	}
}

func TestPanePushControlPlaneRefuses(t *testing.T) {
	r := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status"}})
	r.cp.setErr("x")
	w := r.post(goodIdle)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "x") {
		t.Fatalf("refused: %d %s", w.Code, w.Body)
	}
	if strings.HasPrefix(r.last(), "CutOff") {
		t.Fatalf("a refusal cut the silo off: %q", r.last())
	}
	r.cp.setErr("")
	if w = r.post(goodIdle); w.Code != 204 {
		t.Fatalf("not cut off, but the next push: %d %s", w.Code, w.Body)
	}
}

func TestPaneTTLGoesStale(t *testing.T) {
	r := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status"}})
	if w := r.post(goodPane); w.Code != 204 {
		t.Fatalf("push: %d %s", w.Code, w.Body)
	}
	now := r.clk.Now()
	p := &v1.Pane{Spec: r.cp.report(0), Status: v1.PaneState{UpdatedAt: &now}}
	if p.Spec.TTL != "1m0s" {
		t.Fatalf("ttl %q", p.Spec.TTL)
	}
	if p.Stale(now.Add(59 * time.Second)) {
		t.Fatal("stale at 59s")
	}
	if !p.Stale(now.Add(61 * time.Second)) {
		t.Fatal("not stale at 61s")
	}
}

func TestForget(t *testing.T) {
	r := newPaneInbox(t, &v1.PaneConfig{Allow: []string{"status"}})
	if w := r.post(badField); w.Code != 400 || !strings.HasPrefix(r.last(), "CutOff") {
		t.Fatalf("cut: %d %s", w.Code, r.last())
	}
	r.in.Forget(r.id.UID)
	if w := r.post(goodIdle); w.Code != 204 {
		t.Fatalf("after forget: %d %s", w.Code, w.Body)
	}
	var none *PaneInbox
	none.Forget("x")
}
