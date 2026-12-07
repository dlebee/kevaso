package agent

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// countedInit is bootInit that counts its init steps: they run the silo's own code.
type countedInit struct {
	*bootInit
	inits atomic.Int32
}

func (c *countedInit) RunInit(ctx context.Context, id kri.ID, step kri.InitStep, out io.Writer) (int, error) {
	c.inits.Add(1)
	return c.bootInit.RunInit(ctx, id, step, out)
}

// Rule 1 (K-015): a crash restart claims its start before any of the silo's code runs, its
// every-boot init steps included, not only before the main process. A handoff that lands right
// after the restart's own status write makes that claim fail: no init step runs here, and nothing
// starts.
func TestACrashRestartRunsNoEveryBootInitWithoutItsClaim(t *testing.T) {
	inner := fake.New()
	rt := &countedInit{bootInit: &bootInit{Runtime: inner}}
	g := newGuardRig(t, rt, func(a *Agent) { a.ClaimRefresh = time.Hour })
	s := g.create(guardSilo("web", func(s *v1.Silo) {
		s.Spec.Init = &v1.Init{When: "everyBoot", Steps: []v1.InitStep{{Name: "boot", Run: "true"}}}
	}), "hv1", "")
	if err := inner.Create(g.ctx, kri.Spec{ID: idOf(s), Image: "ubuntu-24.04"}); err != nil {
		t.Fatal(err)
	}
	var flipped atomic.Bool
	ac := client.New(g.ts.URL)
	ac.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body []byte
		if r.Body != nil {
			body, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err == nil && resp != nil && resp.StatusCode < 300 && r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/status") &&
			bytes.Contains(body, []byte(`"phase":"Starting"`)) && !flipped.Swap(true) {
			g.setPlacement(s, "hv1", "hv0") // right after the restart's write: hv1 may no longer start it
		}
		return resp, err
	})}
	g.a.Client = ac
	g.cacheIs(g.stored("web"))

	if _, err := g.reconcile("web"); err != nil {
		t.Fatal(err)
	}
	if !flipped.Load() {
		t.Fatal("the restart wrote no Starting status: the test proves nothing")
	}
	if n := rt.inits.Load(); n != 0 {
		t.Fatalf("%d every-boot init steps ran on a restart whose claim could not apply", n)
	}
	if n := rt.starts.Load(); n != 0 {
		t.Fatalf("the main process was started %d times after a handoff began", n)
	}
}
