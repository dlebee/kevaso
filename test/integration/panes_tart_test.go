package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/worker"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// macRuntime is tart as the agent sees it: a runtime whose guests it knows by their address on
// the Mac's NAT (kri.LocalAddress). Here every guest is 127.0.0.1, where this test's requests come
// from.
type macRuntime struct{ *fake.Runtime }

func (macRuntime) LocalAddress(context.Context, kri.ID) (string, error) { return "127.0.0.1", nil }

var _ kri.LocalAddress = macRuntime{}

// ADR 0012 and 0014 on a Mac, through the real agent and API: a macOS (tart) silo with spec.panes
// is registered with the local endpoint at its NAT address, and a pane it pushes to POST /v1/panes
// reaches the control plane and shows up as a Pane. The agent's Bound is the one the worker gives a
// Mac. The bridge's bindings, which a Linux worker gives it, are never loaded on a Mac and would
// refuse the guest: that was the bug (every request from a macOS guest got 404 "no Kevaso endpoint
// for this address").
func TestTartSiloPushesAPane(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("mac"))
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := l.Addr().String()
	_ = l.Close()
	ctx, cancel := context.WithTimeout(c.ctx, 30*time.Second)
	defer cancel()
	a := &agent.Agent{Client: c.host(t, "mac1"), HostName: "mac1", Clock: clock.Real{},
		Runtimes:       map[string]kri.Runtime{v1.RuntimeTart: macRuntime{fake.New()}},
		Bound:          worker.EndpointBound(true, worker.NewBindings()),
		EndpointListen: listen}
	defer runAgent(ctx, a)()

	s := containerSilo("desk", "mac", v1.RuntimeTart)
	s.Spec.Container.Image = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
	s.Spec.Panes = &v1.PaneConfig{Allow: []string{"status"}}
	if err := c.admin.Create(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Status.Host = "mac1"
	if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for !ok() {
			select {
			case <-ctx.Done():
				t.Fatalf("waiting for %s", what)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	cond := func(typ string) *meta.Condition {
		var got v1.Silo
		if err := c.admin.Get(c.ctx, "Silo", "mac", "desk", &got); err != nil {
			return nil
		}
		for i := range got.Status.Conditions {
			if got.Status.Conditions[i].Type == typ {
				return &got.Status.Conditions[i]
			}
		}
		return nil
	}
	waitFor("the silo's LocalEndpoint", func() bool {
		cd := cond("LocalEndpoint")
		return cd != nil && cd.Status == meta.ConditionTrue && cd.Reason == "Serving"
	})

	// What `curl -H 'Kevaso-Local: 1' -d @report.json http://169.254.42.1/v1/panes` sends from the guest.
	push := func(body string) (int, string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+listen+"/v1/panes", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = v1.EndpointAddress
		req.Header.Set(v1.EndpointHeader, "1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	// The endpoint listens a moment after Run starts.
	var code int
	var text string
	waitFor("the endpoint to listen", func() bool {
		code, text = push(`{"panes":[{"pane":"build","kind":"status","state":"running","message":"compiling"}]}`)
		return code != 0
	})
	if code != http.StatusNoContent {
		t.Fatalf("push from the macOS guest: %d %s", code, text)
	}
	var p v1.Pane
	waitFor("the Pane", func() bool {
		l, err := c.admin.List(c.ctx, "Pane", "mac")
		if err != nil || len(l.Items) != 1 {
			return false
		}
		return json.Unmarshal(l.Items[0], &p) == nil
	})
	if p.Spec.Silo != "desk" || p.Spec.SiloUID != s.UID || p.Spec.State != "running" || p.Spec.Message != "compiling" {
		t.Fatalf("the pane: %+v", p.Spec)
	}
	if cd := cond("Panes"); cd == nil || cd.Status != meta.ConditionTrue {
		t.Fatalf("the silo's Panes condition: %+v", cd)
	}

	// The same agent with the bridge's bindings (a Linux worker's Bound) refuses the guest: none are
	// loaded on a Mac. This is what the Mac had before EndpointBound.
	linuxBound := worker.EndpointBound(false, worker.NewBindings())
	if linuxBound == nil {
		t.Fatal("a Linux worker checks the bridge bindings")
	}
	ep := &agent.Endpoint{Bound: linuxBound}
	ep.Register(netip.MustParseAddr("127.0.0.1"), kri.ID{Namespace: "mac", Name: "desk", UID: s.UID})
	r, _ := http.NewRequest(http.MethodPost, "/v1/panes", bytes.NewReader(nil))
	r.RemoteAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(40000))
	if _, ok := ep.BySource(r); ok {
		t.Fatal("unloaded bridge bindings took the guest's address")
	}
}
