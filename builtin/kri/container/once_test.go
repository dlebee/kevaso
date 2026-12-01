package container

import (
	"context"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// A read-once file (deliver: once): written by the host like any file, removed by the host at its
// first read, not written again by a later delivery (a rotation, another secret changing) until
// the silo stops, and written afresh for the next start.
func TestReadOnceFile(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := runtime(t, f)
	if err := r.Create(ctx, kri.Spec{ID: silo, Image: "ubuntu-24.04"}); err != nil {
		t.Fatal(err)
	}
	reads := map[string]func(){}
	old := firstRead
	firstRead = func(p string, gone func()) error {
		if _, ok := reads[p]; !ok { // one watch per file
			reads[p] = gone
		}
		return nil
	}
	defer func() { firstRead = old }()
	_, files, _ := SecretsPaths(silo)
	seed := func(v string, ver int64) kri.SecretFile {
		return kri.SecretFile{Secret: "seed", Path: "/run/secrets/seed/value", Value: []byte(v), Version: ver, Once: true}
	}
	plain := kri.SecretFile{Secret: "tls", Path: "/run/secrets/tls/crt", Value: []byte("CRT")}
	set := func(fs ...kri.SecretFile) {
		t.Helper()
		if _, err := r.SetSecrets(ctx, silo, kri.Secrets{Files: fs}); err != nil {
			t.Fatal(err)
		}
	}
	p := files + "/run/secrets/seed/value"
	set(seed("S-1", 1), plain)
	if string(f.files[p]) != "S-1" || reads[p] == nil {
		t.Fatalf("written %q, watched %v", f.files[p], reads[p] != nil)
	}
	if _, ok := reads[files+"/run/secrets/tls/crt"]; ok {
		t.Fatal("a plain file is watched for its read")
	}
	// Another delivery before it's read: not written again, still there, the same watch.
	set(seed("S-2", 2), plain)
	if string(f.files[p]) != "S-1" {
		t.Fatalf("rewritten before its read: %q", f.files[p])
	}
	// Its first read: the host removes it. A later delivery leaves it gone.
	reads[p]()
	delete(reads, p)
	if _, ok := f.files[p]; ok {
		t.Fatal("still there after its first read")
	}
	set(seed("S-2", 2), plain)
	if _, ok := f.files[p]; ok || reads[p] != nil {
		t.Fatal("written again after its read, before the next start")
	}
	if string(f.files[files+"/run/secrets/tls/crt"]) != "CRT" {
		t.Fatal("the plain file went with it")
	}
	// A stop takes the values out; the delivery before the next start writes it afresh.
	if err := r.Stop(ctx, silo); err != nil {
		t.Fatal(err)
	}
	set(seed("S-2", 2), plain)
	if string(f.files[p]) != "S-2" || reads[p] == nil {
		t.Fatalf("after a stop: %q, watched %v", f.files[p], reads[p] != nil)
	}
	// No longer delivered: removed like any file.
	set(plain)
	if _, ok := f.files[p]; ok {
		t.Fatal("kept after it is no longer delivered")
	}
}

// The silo's intercept CAs (TrustCAs) join its CA bundle, in the mounted folder, and leave it when
// it intercepts nothing.
func TestTrustCAsJoinTheBundle(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := runtime(t, f)
	r.CABundle = []byte("HOST-CAS\n")
	if err := r.Create(ctx, kri.Spec{ID: silo, Image: "ubuntu-24.04"}); err != nil {
		t.Fatal(err)
	}
	p := NamesFor(silo).Dir + "/ca/ca-bundle.crt"
	if string(f.files[p]) != "HOST-CAS\n" {
		t.Fatalf("at create: %q", f.files[p])
	}
	if _, err := r.SetSecrets(ctx, silo, kri.Secrets{TrustCAs: []byte("SILO-CA-1\nSILO-CA-2\n")}); err != nil {
		t.Fatal(err)
	}
	if string(f.files[p]) != "HOST-CAS\nSILO-CA-1\nSILO-CA-2\n" {
		t.Fatalf("with the silo's CAs: %q", f.files[p])
	}
	if _, err := r.SetSecrets(ctx, silo, kri.Secrets{}); err != nil {
		t.Fatal(err)
	}
	if string(f.files[p]) != "HOST-CAS\n" {
		t.Fatalf("without: %q", f.files[p])
	}
}
