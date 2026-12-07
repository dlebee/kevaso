package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// The delete watch on its own (watchDeletes), against one store whose answers are stamped as the
// test says. What it saw as a delete is read from the agent (seenDeleted), not from a copy being
// removed: a copy the control plane doesn't have is removed either way (whyGone), so a removal
// says nothing about whether the delete was seen.

// stampedCP stamps every answer with seen, and answers 410 to a watch from the revision gone.
type stampedCP struct {
	mu   sync.Mutex
	to   http.Handler
	seen client.ControlPlaneSeen
	gone string
}

func (c *stampedCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	seen, gone := c.seen, c.gone
	c.mu.Unlock()
	client.SetControlPlane(w.Header(), seen)
	if gone != "" && r.URL.Query().Get("watch") == "true" && r.URL.Query().Get("resourceVersion") == gone {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte(`{"code":410,"reason":"Expired","message":"revision compacted"}`))
		return
	}
	c.to.ServeHTTP(w, r)
}

func (c *stampedCP) set(f func(*stampedCP)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(c)
}

type watchRig struct {
	t    *testing.T
	ctx  context.Context
	cp   *stampedCP
	c    *client.Client // direct to the store, unjudged
	a    *Agent
	file string // the watermark
}

var (
	watchSeenH1 = client.ControlPlaneSeen{ClusterID: "c1", History: "h1", Epoch: 1, Revision: 100}
	watchSeenH2 = client.ControlPlaneSeen{ClusterID: "c1", History: "h2", Epoch: 2, Revision: 10} // a restore
)

func newWatchRig(t *testing.T) *watchRig {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	srv, _ := apiserver.New(store.NewMemory(0), clock.Real{})
	r := &watchRig{t: t, ctx: ctx, cp: &stampedCP{to: srv, seen: watchSeenH1}}
	ts := httptest.NewServer(r.cp)
	t.Cleanup(ts.Close)
	r.c = client.New(ts.URL)
	if err := r.c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "dev"}}); err != nil {
		t.Fatal(err)
	}
	r.file = filepath.Join(t.TempDir(), "control-plane-watermark.json")
	cl := client.New(ts.URL)
	r.a = &Agent{Client: cl, HostName: "hv1", Runtimes: map[string]kri.Runtime{"docker": fake.New()}, Clock: clock.Real{},
		Log: t.Logf, WatermarkFile: r.file}
	cl.ControlPlane = r.a.ControlPlaneJudge()
	if _, err := cl.List(ctx, "Silo", ""); err != nil { // first contact: history c1/h1 accepted
		t.Fatal(err)
	}
	if h := r.a.watermark().history(); h != "c1/h1" {
		t.Fatalf("history after first contact: %q", h)
	}
	return r
}

// silo creates silo name in dev, placed on hv1, and returns it as stored.
func (r *watchRig) silo(name string) *v1.Silo {
	r.t.Helper()
	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "busybox"}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}}}
	if err := r.c.Create(r.ctx, s); err != nil {
		r.t.Fatal(err)
	}
	if err := r.c.Get(r.ctx, "Silo", "dev", name, s); err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *watchRig) del(name string) {
	r.t.Helper()
	if err := r.c.Delete(r.ctx, "Silo", "dev", name); err != nil {
		r.t.Fatal(err)
	}
}

// rev is the store's revision now (a list's).
func (r *watchRig) rev() string {
	r.t.Helper()
	l, err := r.c.List(r.ctx, "Silo", "")
	if err != nil {
		r.t.Fatal(err)
	}
	return l.Metadata.ResourceVersion
}

// stored writes the delete watch's file as an earlier run of this host left it.
func (r *watchRig) stored(hist, rev string) {
	r.t.Helper()
	b, _ := json.Marshal(deleteWatchFile{History: hist, Revision: rev})
	if err := os.WriteFile(filepath.Join(filepath.Dir(r.file), DeleteWatchFile), b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// watch runs watchDeletes until the test ends.
func (r *watchRig) watch() {
	ctx, cancel := context.WithCancel(r.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.a.watchDeletes(ctx, engine.New(clock.Real{}))
	}()
	r.t.Cleanup(func() { cancel(); <-done })
}

func (r *watchRig) seen(uid string) bool {
	_, ok := r.a.seenDeleted.Load(uid)
	return ok
}

func (r *watchRig) waitFor(what string, cond func() bool) {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			r.t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (r *watchRig) savedWatch() deleteWatchFile {
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(r.file), DeleteWatchFile))
	var f deleteWatchFile
	_ = json.Unmarshal(b, &f)
	return f
}

// G-641: the watch resumes from the revision this host stored, so a delete made while it was away
// (between that revision and the list) is seen as a delete.
func TestTheDeleteWatchResumesFromTheStoredRevision(t *testing.T) {
	r := newWatchRig(t)
	gone := r.silo("away")
	r.stored("c1/h1", r.rev())
	r.del("away") // while this host was away
	r.silo("other")
	r.watch()
	r.waitFor("the delete while this host was away is seen", func() bool { return r.seen(gone.UID) })
	if h, _ := r.a.seenDeleted.Load(gone.UID); h != "c1/h1" {
		t.Fatalf("seen under history %v, want c1/h1", h)
	}
}

// G-642: the stored revision was compacted. The watch starts at the list's revision: the delete in
// the gap is not seen as one (its copy is removed as one the control plane doesn't have), and the
// watch never replays from the beginning. A delete after the list is seen.
func TestACompactedDeleteWatchStartsAtTheListNotTheBeginning(t *testing.T) {
	r := newWatchRig(t)
	gap := r.silo("gap")
	stored := r.rev()
	r.stored("c1/h1", stored)
	r.del("gap") // in the compacted gap
	r.cp.set(func(c *stampedCP) { c.gone = stored })
	r.watch()
	r.waitFor("the watch to start at the list", func() bool {
		f := r.savedWatch()
		n, _ := strconv.Atoi(f.Revision)
		m, _ := strconv.Atoi(stored)
		return f.History == "c1/h1" && n > m
	})
	next := r.silo("next")
	r.del("next")
	r.waitFor("a delete after the list is seen", func() bool { return r.seen(next.UID) })
	if r.seen(gap.UID) {
		t.Fatal("the delete in the compacted gap was taken as seen: the watch replayed from the beginning")
	}
}

// G-322: once another history is accepted (a restore), the stream opened under the old one stops:
// a delete it still hands over is of the old history and is not recorded as seen here.
func TestTheDeleteWatchStopsWhenANewHistoryIsAccepted(t *testing.T) {
	r := newWatchRig(t)
	old := r.silo("old")
	r.watch()
	r.waitFor("the watch to open under c1/h1", func() bool { return r.savedWatch().History == "c1/h1" })
	// A restore: the next answer is of history h2, and the worker accepts it. The stream open
	// under h1 stays connected.
	r.cp.set(func(c *stampedCP) { c.seen = watchSeenH2 })
	var probe v1.Silo
	if err := r.a.Client.Get(r.ctx, "Silo", "dev", "old", &probe); err != nil {
		t.Fatal(err)
	}
	if h := r.a.watermark().history(); h != "c1/h2" {
		t.Fatalf("history after the restore's answer: %q", h)
	}
	r.del("old") // handed over on the stream opened under h1
	r.waitFor("the watch reopened under c1/h2, or the old stream's delete recorded", func() bool {
		return r.seen(old.UID) || r.savedWatch().History == "c1/h2"
	})
	if h, ok := r.a.seenDeleted.Load(old.UID); ok {
		t.Fatalf("a delete from the stream of the old history was recorded as seen (under %v)", h)
	}
}
