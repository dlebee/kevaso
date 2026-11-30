package apiserver

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/store"
)

func httpCode(err error) int {
	var e *client.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return 0
}

func hostDaemon(provider, side, host string) *v1.HostDaemon {
	return &v1.HostDaemon{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "HostDaemon"}, ObjectMeta: meta.ObjectMeta{Name: v1.HostDaemonName(provider, side, host)},
		Spec: v1.HostDaemonSpec{Provider: provider, Side: side, Host: host, Runtime: v1.RuntimeProcess, Version: "1"}}
}

// HostDaemons are written by Kevaso only: a worker its own host's, never another's and never the
// active flag (the leader's); a person, cluster-admin included, not at all. A worker reads its own
// host's only; a cluster-admin reads them all.
func TestHostDaemonsAreKevasosToWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ca, err := pki.NewCA("test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewWithAuth(store.NewMemory(0), clock.Real{}, &Auth{CA: ca})
	if err != nil {
		t.Fatal(err)
	}
	cp, done := srv.InProcess() // the control plane's own controllers
	defer done()
	as := func(id pki.Identity) *client.Client {
		c, done := srv.InProcessAs(id)
		t.Cleanup(done)
		return c
	}
	w1 := as(pki.Identity{Type: "host", Name: "hv1", Role: "worker"})
	w2 := as(pki.Identity{Type: "host", Name: "hv2", Role: "worker"})
	david := as(pki.Identity{Type: "user", Name: "david", Role: "cluster-admin"})
	e := struct{ ctx context.Context }{ctx}

	mine := hostDaemon("acme", v1.SideController, "hv1")
	if err := w1.Create(e.ctx, mine); err != nil {
		t.Fatalf("a worker making its own: %v", err)
	}
	mine.Status.State = v1.HostDaemonRunning
	if err := w1.UpdateStatus(e.ctx, mine); err != nil {
		t.Fatalf("its own status: %v", err)
	}
	theirs := hostDaemon("acme", v1.SideNode, "hv2")
	if err := w1.Create(e.ctx, theirs); httpCode(err) != http.StatusForbidden || !strings.Contains(err.Error(), "writes its own host daemons only") {
		t.Fatalf("a worker making another host's: %v", err)
	}
	mine.Status.Active = true
	if err := w1.UpdateStatus(e.ctx, mine); httpCode(err) != http.StatusForbidden || !strings.Contains(err.Error(), "can't mark a side active") {
		t.Fatalf("a worker marking itself active: %v", err)
	}

	// The control plane marks it active; the host keeps it.
	var cur v1.HostDaemon
	if err := cp.Get(e.ctx, "HostDaemon", "", mine.Name, &cur); err != nil {
		t.Fatal(err)
	}
	cur.Status.Active = true
	if err := cp.UpdateStatus(e.ctx, &cur); err != nil {
		t.Fatalf("the control plane marking it active: %v", err)
	}
	if err := w1.Get(e.ctx, "HostDaemon", "", mine.Name, &cur); err != nil || !cur.Status.Active {
		t.Fatalf("read back: %+v %v", cur.Status, err)
	}
	cur.Status.Message = "still here"
	if err := w1.UpdateStatus(e.ctx, &cur); err != nil {
		t.Fatalf("the host's next write, active as it read it: %v", err)
	}

	// hv2 can't touch hv1's, or read it.
	if err := w2.Delete(e.ctx, "HostDaemon", "", mine.Name); httpCode(err) != http.StatusForbidden {
		t.Fatalf("another host deleting it: %v", err)
	}
	if err := w2.Get(e.ctx, "HostDaemon", "", mine.Name, &cur); httpCode(err) != http.StatusForbidden {
		t.Fatalf("another host reading it: %v", err)
	}
	if l, err := w2.List(e.ctx, "HostDaemon", ""); err != nil || len(l.Items) != 0 {
		t.Fatalf("another host's list: %v %d", err, len(l.Items))
	}

	// A person: no writes at all, reads with cluster-admin.
	if err := david.Create(e.ctx, hostDaemon("acme", v1.SideNode, "hv1")); httpCode(err) != http.StatusMethodNotAllowed || !strings.Contains(err.Error(), "nobody writes them through the API") {
		t.Fatalf("a cluster-admin making one: %v", err)
	}
	if err := david.Delete(e.ctx, "HostDaemon", "", mine.Name); httpCode(err) != http.StatusMethodNotAllowed {
		t.Fatalf("a cluster-admin deleting one: %v", err)
	}
	if l, err := david.List(e.ctx, "HostDaemon", ""); err != nil || len(l.Items) != 1 {
		t.Fatalf("a cluster-admin's list: %v", err)
	}

	// Its name says what it is.
	bad := hostDaemon("acme", v1.SideNode, "hv1")
	bad.Name = "acme-node-hv1"
	if err := w1.Create(e.ctx, bad); err == nil || !strings.Contains(err.Error(), "named PROVIDER.SIDE.HOST") {
		t.Fatalf("a misnamed one: %v", err)
	}
	if err := w1.Delete(e.ctx, "HostDaemon", "", mine.Name); err != nil {
		t.Fatalf("a worker removing its own: %v", err)
	}
}
