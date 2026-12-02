package hostops_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/hostops"
	"kevaso.com/core/internal/store"
)

// kvoadm host drain against a host whose agent keeps writing its status: its cordon conflicts
// again and again (CI, TestDrainingAHost: 409 at 82, expected 79, after its tries back to back).
// The write is tried again, spaced out (client.BackOff), until it lands; more conflicts than one
// heartbeat's worth don't fail it.
func TestDrainCordonsThroughConflicts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	var refused atomic.Int32
	var times []time.Time
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The first 7 writes of the Host conflict, as the agent's status writes would make them:
		// more than the 7 tries drain had back to back.
		if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/hosts/w1") {
			times = append(times, time.Now())
			if refused.Add(1) <= 7 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"kind":"Status","code":409,"reason":"Conflict","message":"Host/w1 at 82, expected 79: conflict: the object was modified"}`))
				return
			}
		}
		srv.ServeHTTP(w, r)
	}))
	defer ts.Close()
	c := client.New(ts.URL)
	h := &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: "w1"},
		Spec: v1.HostSpec{InternalIP: "10.0.0.5", Components: v1.HostComponents{Worker: &v1.WorkerSpec{Runtimes: []v1.RuntimeSpec{{Name: "docker"}}}}}}
	if err := c.Create(ctx, h); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := hostops.Drain(ctx, c, "w1", false, &out); err != nil {
		t.Fatalf("drain: %v\n%s", err, out.String())
	}
	var got v1.Host
	if err := c.Get(ctx, "Host", "", "w1", &got); err != nil || !got.Spec.Unschedulable {
		t.Fatalf("not cordoned: %+v %v", got.Spec, err)
	}
	if n := refused.Load(); n != 8 {
		t.Errorf("%d writes, want 7 refused and the 8th through", n)
	}
	if len(times) >= 2 && times[len(times)-1].Sub(times[0]) < 500*time.Millisecond {
		t.Errorf("8 tries in %s: not spaced out", times[len(times)-1].Sub(times[0]))
	}
}
