package supervisor

import (
	"context"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/store"
)

// A host publishes a HostDaemon per side it runs, owned by the Provider: made, updated when it
// changes (and only then), the leader's active flag kept, and removed when it stops running it.
func TestPublishWritesThisHostsDaemons(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ca, err := pki.NewCA("test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := apiserver.NewWithAuth(store.NewMemory(0), clock.Real{}, &apiserver.Auth{CA: ca})
	if err != nil {
		t.Fatal(err)
	}
	cp, done := srv.InProcess()
	defer done()
	w1, done1 := srv.InProcessAs(pki.Identity{Type: "host", Name: "w1", Role: "worker"})
	defer done1()

	p := juicefs()
	p.TypeMeta = meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Provider"}
	if err := cp.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := cp.Get(ctx, "Provider", "", p.Name, p); err != nil {
		t.Fatal(err)
	}
	s := &Supervisor{Client: w1, Host: "w1", Log: t.Logf}
	node := NewHostDaemon(p, v1.SideNode, "w1")
	node.Status = v1.HostDaemonStatus{State: v1.HostDaemonRunning, Drivers: map[string]string{"ksi.node": "v1"}}
	ctl := NewHostDaemon(p, v1.SideController, "w1")
	ctl.Status = v1.HostDaemonStatus{State: v1.HostDaemonRunning, Drivers: map[string]string{"ksi": "v1"}}
	s.publish(ctx, map[string]*v1.HostDaemon{node.Name: node, ctl.Name: ctl})

	get := func(name string) *v1.HostDaemon {
		t.Helper()
		var hd v1.HostDaemon
		if err := cp.Get(ctx, "HostDaemon", "", name, &hd); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return &hd
	}
	got := get("juicefs.node.w1")
	if got.Status.State != v1.HostDaemonRunning || got.Labels[v1.LabelDaemonSide] != v1.SideNode || len(got.OwnerReferences) != 1 || got.OwnerReferences[0].UID != p.UID {
		t.Fatalf("made: %+v %+v", got.ObjectMeta, got.Status)
	}

	// The leader marks the controller side active; the host's next look keeps it, and writes
	// nothing when nothing changed.
	c := get("juicefs.controller.w1")
	c.Status.Active = true
	if err := cp.UpdateStatus(ctx, c); err != nil {
		t.Fatal(err)
	}
	rv := get("juicefs.controller.w1").ResourceVersion
	ctl2 := NewHostDaemon(p, v1.SideController, "w1")
	ctl2.Status = ctl.Status
	node2 := NewHostDaemon(p, v1.SideNode, "w1")
	node2.Status = node.Status
	s.publish(ctx, map[string]*v1.HostDaemon{node2.Name: node2, ctl2.Name: ctl2})
	if after := get("juicefs.controller.w1"); after.ResourceVersion != rv || !after.Status.Active {
		t.Fatalf("an unchanged side was written again, or lost active: rv %s → %s, active %v", rv, after.ResourceVersion, after.Status.Active)
	}

	// It stops running the controller side: that one goes.
	s.publish(ctx, map[string]*v1.HostDaemon{node2.Name: node2})
	var hd v1.HostDaemon
	if err := cp.Get(ctx, "HostDaemon", "", "juicefs.controller.w1", &hd); !client.IsNotFound(err) {
		t.Fatalf("a side it stopped running is left: %v", err)
	}
	get("juicefs.node.w1")
}
