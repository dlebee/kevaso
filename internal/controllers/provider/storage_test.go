package provider_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/controllers/provider"
	"kevaso.com/core/internal/providers"
	"kevaso.com/core/internal/store"
)

// The volume controller asks for a volume through its Volume object, and its provisioner answers
// in the object's status: create, attach, detach, delete. Nothing calls the provisioner.
func TestObjectVolumesTalkThroughTheVolumeObject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c := client.New(ts.URL)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(c.Create(ctx, &v1.Namespace{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Namespace"}, ObjectMeta: meta.ObjectMeta{Name: "dev"}}))
	s := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "dev", UID: "u-1"}}
	b := &provider.ObjectVolumes{Client: c}
	inProgress := func(err error) {
		t.Helper()
		if !errors.Is(err, providers.ErrInProgress) {
			t.Fatalf("want in progress, got %v", err)
		}
	}
	read := func() *v1.VolumeObject {
		t.Helper()
		var vo v1.VolumeObject
		must(c.Get(ctx, "Volume", "dev", v1.VolumeObjectName("db", "data", "u-1/data"), &vo))
		return &vo
	}
	answer := func(f func(st *v1.VolumeObjectStatus)) {
		t.Helper()
		vo := read()
		f(&vo.Status)
		vo.Status.ObservedGeneration = vo.Generation
		must(c.UpdateStatus(ctx, vo))
	}
	want := providers.Volume{Class: "blk", ID: provider.VolumeID(s, "data"), Name: "kvo-dev-db-data-u-1", SizeBytes: 10 << 30, Region: "us-ord"}

	_, err = b.EnsureVolume(ctx, s, "data", want)
	inProgress(err)
	vo := read()
	if vo.Spec.ID != "u-1/data" || vo.Spec.Class != "blk" || vo.Spec.SizeBytes != 10<<30 || vo.Spec.Region != "us-ord" || vo.Spec.Silo != "db" || len(vo.Finalizers) != 1 {
		t.Fatalf("made %+v", vo)
	}
	_, err = b.EnsureVolume(ctx, s, "data", want)
	inProgress(err) // no answer yet
	answer(func(st *v1.VolumeObjectStatus) {
		st.Handle, st.Region, st.SizeBytes, st.SizeEnforced, st.Phase = "vol-1", "us-ord", 10<<30, true, v1.VolumeReady
	})
	st, err := b.EnsureVolume(ctx, s, "data", want)
	if err != nil || st.Handle != "vol-1" || !st.SizeEnforced {
		t.Fatalf("Ensure after the answer: %+v %v", st, err)
	}

	// Grown: the spec follows; the old answer no longer counts.
	bigger := want
	bigger.SizeBytes = 20 << 30
	_, err = b.EnsureVolume(ctx, s, "data", bigger)
	inProgress(err)
	if read().Spec.SizeBytes != 20<<30 {
		t.Fatal("not grown")
	}
	_, err = b.EnsureVolume(ctx, s, "data", bigger)
	inProgress(err)
	answer(func(st *v1.VolumeObjectStatus) { st.SizeBytes = 20 << 30 })

	host := providers.HostInfo{Name: "w1", ID: "lin-1"}
	_, err = b.AttachVolume(ctx, s, "data", providers.Attachment{Class: "blk", Handle: "vol-1", Host: host})
	inProgress(err)
	if vo := read(); vo.Spec.AttachTo != "w1" || vo.Spec.AttachToID != "lin-1" {
		t.Fatalf("attachTo %+v", vo.Spec)
	}
	answer(func(st *v1.VolumeObjectStatus) {
		st.AttachedTo, st.Device = "w1", "/dev/disk/by-id/scsi-0Linode_Volume_x"
	})
	at, err := b.AttachVolume(ctx, s, "data", providers.Attachment{Class: "blk", Handle: "vol-1", Host: host})
	if err != nil || at.Device != "/dev/disk/by-id/scsi-0Linode_Volume_x" {
		t.Fatalf("attached: %+v %v", at, err)
	}
	if _, err := b.AttachVolume(ctx, s, "data", providers.Attachment{Class: "blk", Handle: "vol-1", Host: providers.HostInfo{Name: "w2"}}); !errors.Is(err, providers.ErrConflict) {
		t.Fatalf("attach elsewhere while attached: %v", err)
	}

	inProgress(b.DetachVolume(ctx, s, "data", providers.Attachment{Host: host}))
	if read().Spec.AttachTo != "" {
		t.Fatal("still asked to be attached")
	}
	inProgress(b.DetachVolume(ctx, s, "data", providers.Attachment{Host: host}))
	answer(func(st *v1.VolumeObjectStatus) { st.AttachedTo, st.Device = "", "" })
	must(b.DetachVolume(ctx, s, "data", providers.Attachment{Host: host}))

	// A later silo of the same name waits for this one's volume to go.
	later := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "dev", UID: "u-2"}}
	_, err = b.EnsureVolume(ctx, later, "data", providers.Volume{Class: "blk", ID: provider.VolumeID(later, "data"), SizeBytes: 1 << 30})
	inProgress(err)

	inProgress(b.DeleteVolume(ctx, s, "data", providers.VolumeRef{Class: "blk", Handle: "vol-1"}))
	if read().DeletionTimestamp == nil {
		t.Fatal("not being deleted")
	}
	inProgress(b.DeleteVolume(ctx, s, "data", providers.VolumeRef{Class: "blk", Handle: "vol-1"}))
	answer(func(st *v1.VolumeObjectStatus) { st.Phase = v1.VolumeDeleted })
	must(b.DeleteVolume(ctx, s, "data", providers.VolumeRef{Class: "blk", Handle: "vol-1"}))
	var gone v1.VolumeObject
	if err := c.Get(ctx, "Volume", "dev", v1.VolumeObjectName("db", "data", "u-1/data"), &gone); !client.IsNotFound(err) {
		t.Fatalf("the object stayed: %v", err)
	}
	if err := b.DeleteVolume(ctx, s, "data", providers.VolumeRef{}); !errors.Is(err, providers.ErrNotFound) {
		t.Fatalf("deleted again: %v", err)
	}
}
