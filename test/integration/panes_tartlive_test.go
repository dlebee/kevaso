//go:build tartlive

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/hostexec"
	"kevaso.com/core/builtin/kri/tart"
	"kevaso.com/core/internal/agent"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/worker"
	"kevaso.com/core/sdk/kri"
)

// TestLiveTartSiloPushesAPane is TestTartSiloPushesAPane against the real Tart and a real macOS
// guest behind softnet: the real agent creates and starts the silo, registers it with the local
// endpoint at its NAT address (putting 169.254.42.1 on the guest's bridge), and the guest's own
// curl to http://169.254.42.1/v1/panes shows up as a Pane. As root, as kevasod runs (Tart as
// TART_USER, the image pulled by that user):
//
//	go test -tags tartlive -c -o /tmp/integration.test ./test/integration
//	sudo TART_TEST_IMAGE=ghcr.io/cirruslabs/macos-tahoe-base:latest TART_USER=$USER /tmp/integration.test -test.run TestLiveTartSiloPushesAPane -test.v
//
// KEVASO_LIVE_BOUND=bridge gives the agent what the worker gave a Mac before EndpointBound (the
// bridge's bindings, never loaded on a Mac): the same push must then be refused, 404.
// The VM is deleted at the end.
func TestLiveTartSiloPushesAPane(t *testing.T) {
	image := os.Getenv("TART_TEST_IMAGE")
	if image == "" {
		t.Skip("set TART_TEST_IMAGE to a pulled macOS image (and run as root, TART_USER the Mac's user)")
	}
	before := os.Getenv("KEVASO_LIVE_BOUND") == "bridge"
	hostexec.SetCommandParent(t.TempDir())
	state := t.TempDir() // tart's logs, root's only: printed below when the test fails
	rt := &tart.Runtime{Host: hostexec.Local{}, StateDir: state, RunAs: os.Getenv("TART_USER"), Softnet: true, PullWait: time.Minute}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if err := rt.Install(ctx, func(s string) { t.Log(s) }); err != nil {
		t.Fatal(err)
	}

	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("mac"))
	bound := worker.EndpointBound(true, worker.NewBindings())
	if before {
		bound = worker.NewBindings().Port
	}
	a := &agent.Agent{Client: c.host(t, "mac1"), HostName: "mac1", Clock: clock.Real{}, Log: t.Logf,
		Runtimes:       map[string]kri.Runtime{v1.RuntimeTart: rt},
		Bound:          bound,
		EndpointListen: net.JoinHostPort(v1.EndpointAddress, strconv.Itoa(v1.EndpointPort))}
	defer runAgent(ctx, a)()

	s := containerSilo("desk", "mac", v1.RuntimeTart)
	s.Spec.Container.Image = image
	s.Spec.Resources.Requests = v1.ResourceList{CPU: "4", Memory: "8Gi"}
	s.Spec.Panes = &v1.PaneConfig{Allow: []string{"status"}}
	if err := c.admin.Create(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Status.Host = "mac1"
	if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	id := kri.ID{Namespace: "mac", Name: "desk", UID: s.UID}
	t.Cleanup(func() {
		if err := rt.Delete(context.Background(), id); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	t.Cleanup(func() { // runs before the delete, which removes the log
		if !t.Failed() {
			return
		}
		logs, _ := filepath.Glob(filepath.Join(state, "*.log"))
		for _, l := range logs {
			b, err := os.ReadFile(l)
			if err != nil {
				t.Logf("%s: %v", l, err)
				continue
			}
			if len(b) > 16<<10 {
				b = b[len(b)-16<<10:]
			}
			t.Logf("tart's log %s (its end):\n%s", filepath.Base(l), b)
		}
	})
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
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for !ok() {
			select {
			case <-ctx.Done():
				t.Fatalf("waiting for %s", what)
			case <-time.After(time.Second):
			}
		}
	}
	waitFor("the silo's LocalEndpoint", func() bool {
		cd := cond("LocalEndpoint")
		return cd != nil && cd.Status == meta.ConditionTrue && cd.Reason == "Serving"
	})
	addr, err := rt.LocalAddress(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the guest is %s on the Mac's NAT", netip.MustParseAddr(addr))

	in := func(script string) string {
		var out bytes.Buffer
		_, _ = rt.Exec(ctx, id, kri.ExecRequest{Command: []string{"sh", "-c", script}, Stdout: &out, Stderr: &out})
		return strings.TrimSpace(out.String())
	}
	// curl ends its output with HTTP=CODE (a 204 has no body: nothing comes before it).
	push := `curl -s -m 10 -w 'HTTP=%{http_code}' -H 'Kevaso-Local: 1' -H 'Content-Type: application/json' ` +
		`-d '{"panes":[{"pane":"build","kind":"status","state":"running","message":"from a macOS guest"}]}' http://169.254.42.1/v1/panes`
	var got string
	waitFor("the endpoint to answer the guest", func() bool { // it listens once the alias is up
		got = in(push)
		return strings.HasSuffix(got, "HTTP=204") || strings.HasSuffix(got, "HTTP=404") || strings.HasSuffix(got, "HTTP=403")
	})
	t.Logf("the guest's push: %s", got)
	if before {
		if !strings.Contains(got, "no Kevaso endpoint for this address") || !strings.HasSuffix(got, "HTTP=404") {
			t.Fatalf("with the bridge's bindings the push should be refused: %q", got)
		}
		return
	}
	if got != "HTTP=204" {
		t.Fatalf("the guest's push: %q", got)
	}
	var p v1.Pane
	waitFor("the Pane", func() bool {
		l, err := c.admin.List(c.ctx, "Pane", "mac")
		if err != nil || len(l.Items) != 1 {
			return false
		}
		return json.Unmarshal(l.Items[0], &p) == nil
	})
	t.Logf("the Pane: %s/%s silo=%s state=%s message=%q", p.Namespace, p.Name, p.Spec.Silo, p.Spec.State, p.Spec.Message)
	if p.Spec.Silo != "desk" || p.Spec.SiloUID != s.UID || p.Spec.State != "running" || p.Spec.Message != "from a macOS guest" {
		t.Fatalf("the pane: %+v", p.Spec)
	}
	if cd := cond("Panes"); cd == nil || cd.Status != meta.ConditionTrue {
		t.Fatalf("the silo's Panes condition: %+v", cd)
	}
}
