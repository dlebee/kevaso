package worker

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/drivers/juicefs"
	"kevaso.com/core/internal/kms"
	"kevaso.com/core/internal/secrets"
	"kevaso.com/core/internal/store"
)

// jfsFake plays the juicefs command for the worker's storage tests.
type jfsFake struct {
	mu        sync.Mutex
	formatted bool
	down      bool
	mounts    map[string]string
	quotas    map[string]int64
	env       []string
}

func (f *jfsFake) Status(_ context.Context, fs juicefs.FS) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.env = fs.Env
	if f.down {
		return false, errors.New("dial tcp: connection refused")
	}
	return f.formatted, nil
}
func (f *jfsFake) Format(context.Context, juicefs.FS) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.formatted = true
	return nil
}
func (f *jfsFake) Mount(_ context.Context, _ juicefs.FS, dir string, o juicefs.MountOptions) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mounts[dir] = o.Subdir
	return nil
}
func (f *jfsFake) Umount(_ context.Context, dir string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.mounts, dir)
	return nil
}
func (f *jfsFake) Mounted(dir string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.mounts[dir]
	return ok, nil
}
func (f *jfsFake) SetQuota(_ context.Context, _ juicefs.FS, dir string, gib int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.quotas[dir] = gib
	return nil
}

// The JuiceFS driver switches on by itself once a JuiceFS class exists and its file system
// answers with the class's keys; one worker provisions the class's volumes, and deletes them.
func TestStorageSwitchesOnAndProvisions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	st := store.NewMemory(0)
	srv, err := apiserver.New(st, clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	k, err := kms.OpenLocal(t.TempDir() + "/k.json")
	if err != nil {
		t.Fatal(err)
	}
	srv.SetVault(&secrets.Vault{Store: st, KMS: k, Now: time.Now})
	ts := httptest.NewServer(srv)
	defer func() { cancel(); ts.Close() }() // the informers' watches end first
	c := client.New(ts.URL)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tm := func(kind string) meta.TypeMeta { return meta.TypeMeta{APIVersion: v1.APIVersion, Kind: kind} }
	for _, n := range []string{v1.SystemNamespace, "dev"} {
		must(c.Create(ctx, &v1.Namespace{TypeMeta: tm("Namespace"), ObjectMeta: meta.ObjectMeta{Name: n}}))
	}
	must(c.Create(ctx, &v1.Secret{TypeMeta: tm("Secret"), ObjectMeta: meta.ObjectMeta{Name: "jfs-keys", Namespace: v1.SystemNamespace},
		Spec: v1.SecretSpec{Data: map[string][]byte{v1.JuiceFSAccessKey: []byte("ak"), v1.JuiceFSSecretKey: []byte("sk")}}}))
	must(c.Create(ctx, &v1.StorageClass{TypeMeta: tm("StorageClass"), ObjectMeta: meta.ObjectMeta{Name: "shared"},
		Spec: v1.StorageClassSpec{Driver: v1.StorageDriverJuiceFS, JuiceFS: &v1.JuiceFSClass{MetadataURL: "redis://10.0.0.9:6379/1", Bucket: "https://s3.example.test/b",
			SecretRef: v1.ClassSecretRef{Name: "jfs-keys"}}}}))
	run := &jfsFake{mounts: map[string]string{}, quotas: map[string]int64{}}
	changed := 0
	s := &Storage{Client: c, HostName: "w1", Classes: informer.New(c, "StorageClass"), Volumes: informer.New(c, "Volume"), Hosts: informer.New(c, "Host"),
		JuiceFS:   &juicefs.Driver{Run: run, StateDir: t.TempDir(), VolumesDir: t.TempDir(), DeleteWait: time.Second},
		Fetch:     func(context.Context, string) error { return nil },
		CheckFUSE: func() string { return "" },
		OnChange:  func() { changed++ }}
	for _, inf := range []*informer.Informer{s.Classes, s.Volumes, s.Hosts} {
		go inf.Run(ctx)
		inf.WaitSynced(ctx)
	}
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for ctx.Err() == nil {
			s.Sync(ctx)
			if ok() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s: never", what)
	}

	// The file system doesn't answer: the class isn't ready, and says why.
	run.down = true
	eventually("not ready while its file system is down", func() bool { return s.NotReady()["shared"] != "" })
	if len(s.MountClasses()) != 0 {
		t.Fatal("ready while its file system is down")
	}
	run.down = false
	eventually("ready", func() bool { return slices.Equal(s.MountClasses(), []string{"shared"}) })
	if changed == 0 {
		t.Fatal("OnChange never called: the Host would not report the class")
	}
	if !slices.Contains(run.env, "ACCESS_KEY=ak") || !slices.Contains(run.env, "SECRET_KEY=sk") {
		t.Fatalf("the class's keys didn't reach juicefs's environment: %v", run.env)
	}
	if _, ok := s.Mounter("shared"); !ok {
		t.Fatal("no mounter for a ready class")
	}

	// w1 provisions: it is the first Ready host reporting the class.
	h := &v1.Host{TypeMeta: tm("Host"), ObjectMeta: meta.ObjectMeta{Name: "w1"}, Spec: v1.HostSpec{ExternalIP: "198.51.100.1", Components: v1.HostComponents{Worker: &v1.WorkerSpec{}}}}
	must(c.Create(ctx, h))
	h.Status.MountClasses = []string{"shared"}
	meta.SetCondition(&h.Status.Conditions, meta.Condition{Type: "Ready", Status: meta.ConditionTrue, Reason: "WorkerUp"}, time.Now())
	must(c.UpdateStatus(ctx, h))
	vo := &v1.VolumeObject{TypeMeta: tm("Volume"), ObjectMeta: meta.ObjectMeta{Name: v1.VolumeObjectName("db", "data", "u1/data"), Namespace: "dev", Finalizers: []string{v1.FinalizerVolume}},
		Spec: v1.VolumeObjectSpec{Class: "shared", ID: "u1/data", Silo: "db", Name: "data", SizeBytes: 3 << 30}}
	must(c.Create(ctx, vo))
	read := func() *v1.VolumeObject {
		var x v1.VolumeObject
		must(c.Get(ctx, "Volume", "dev", vo.Name, &x))
		return &x
	}
	eventually("provisioned", func() bool {
		x := read()
		return x.Status.Phase == v1.VolumeReady && x.Status.Handle == "volumes/u1/data" && x.Status.SizeEnforced && x.Status.ObservedGeneration == x.Generation
	})
	if run.quotas["/volumes/u1/data"] != 3 {
		t.Fatalf("quota %v", run.quotas)
	}

	// Another host first by name takes over provisioning: w1 leaves it alone.
	w0 := &v1.Host{TypeMeta: tm("Host"), ObjectMeta: meta.ObjectMeta{Name: "w0"}, Spec: v1.HostSpec{ExternalIP: "198.51.100.2", Components: v1.HostComponents{Worker: &v1.WorkerSpec{}}}}
	must(c.Create(ctx, w0))
	w0.Status.MountClasses = []string{"shared"}
	meta.SetCondition(&w0.Status.Conditions, meta.Condition{Type: "Ready", Status: meta.ConditionTrue, Reason: "WorkerUp"}, time.Now())
	must(c.UpdateStatus(ctx, w0))
	eventually("w1 sees w0", func() bool { return s.provisioner("shared") == "w0" })
	x := read()
	x.Spec.SizeBytes = 5 << 30
	must(c.Update(ctx, x))
	time.Sleep(100 * time.Millisecond)
	s.Sync(ctx)
	if read().Status.ObservedGeneration == read().Generation {
		t.Fatal("w1 provisioned although w0 is the class's provisioner")
	}
	must(c.Delete(ctx, "Host", "", "w0"))
	eventually("grown once w1 provisions again", func() bool {
		x := read()
		return x.Status.ObservedGeneration == x.Generation && x.Status.SizeBytes == 5<<30
	})

	// Deleted: the folder goes, and status says so (the control plane then lets the object go).
	must(c.Delete(ctx, "Volume", "dev", vo.Name))
	eventually("deleted", func() bool { return read().Status.Phase == v1.VolumeDeleted })
}
