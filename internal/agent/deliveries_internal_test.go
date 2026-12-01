package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
	"kevaso.com/core/sdk/kri/fake"
)

// shSilo is a fake runtime whose exec runs the command with the real sh, in a folder standing in
// for the silo's root, with a mount table of its own.
type shSilo struct {
	*fake.Runtime
	root, mounts string
	execs        [][]string
	stdins       [][]byte
}

func newShSilo(t *testing.T, runFS string) (*shSilo, kri.ID) {
	t.Helper()
	root := t.TempDir()
	mounts := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(mounts, []byte("/dev/vda1 / ext4 rw 0 0\nnone /run "+runFS+" rw 0 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &shSilo{Runtime: fake.New(), root: root, mounts: mounts}
	s.Program = func(ctx context.Context, _ kri.ID, req kri.ExecRequest) int {
		var in []byte
		if req.Stdin != nil {
			in, _ = io.ReadAll(req.Stdin)
		}
		s.execs = append(s.execs, req.Command)
		s.stdins = append(s.stdins, in)
		cmd := exec.CommandContext(ctx, req.Command[0], req.Command[1:]...)
		cmd.Env = append(os.Environ(), "KEVASO_TEST_ROOT="+root, "KEVASO_TEST_MOUNTS="+mounts, "PATH=/usr/bin:/bin")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), req.Stdout, req.Stderr
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return ee.ExitCode()
			}
			return 127
		}
		return 0
	}
	id := kri.ID{Namespace: "web3", Name: "node", UID: "u1"}
	ctx := context.Background()
	if err := s.Create(ctx, kri.Spec{ID: id}); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(ctx, id); err != nil {
		t.Fatal(err)
	}
	return s, id
}

func (s *shSilo) read(t *testing.T, p string) (string, os.FileMode) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.root, p))
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	fi, _ := os.Stat(filepath.Join(s.root, p))
	return string(b), fi.Mode().Perm()
}

func (s *shSilo) gone(p string) bool {
	_, err := os.Stat(filepath.Join(s.root, p))
	return os.IsNotExist(err)
}

// values answers delivery-values with ds.
func values(ds ...client.Delivery) func(string) (client.BrokerResponse, error) {
	return func(op string) (client.BrokerResponse, error) {
		if op != client.OpDeliveryValues {
			return client.BrokerResponse{}, errors.New("unexpected op " + op)
		}
		out := make([]client.Delivery, len(ds))
		for i, d := range ds {
			d.Value = append([]byte(nil), d.Value...)
			out[i] = d
		}
		return client.BrokerResponse{Deliveries: out}, nil
	}
}

func TestHostWrittenDeliveries(t *testing.T) {
	ctx := context.Background()
	s, id := newShSilo(t, "tmpfs")
	a := &Agent{}
	tls := client.Delivery{Name: "tls-key", Mode: v1.DeliverFile, Path: "/run/secrets/tls.pem", Version: 1, Value: []byte("-----BEGIN KEY-----")}
	legacy := client.Delivery{Name: "legacy-token", Mode: v1.DeliverEnv, Env: "LEGACY_TOKEN", Version: 1, Value: []byte("tok'en")}
	note, err := a.writeDeliveries(ctx, s, id, "/run", []client.Delivery{tls, legacy}, values(tls, legacy))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(note, "1 files, 1 environment variables") {
		t.Errorf("note %q", note)
	}
	// 0444 in a 0755 folder (as Kubernetes does): an image that runs as a user other than root
	// reads it.
	if v, mode := s.read(t, "/run/secrets/tls.pem"); v != "-----BEGIN KEY-----" || mode != 0o444 {
		t.Fatalf("file delivery: %q %v", v, mode)
	}
	if fi, err := os.Stat(s.root + "/run/secrets"); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("the file's folder: %v %v", fi, err)
	}
	// The env file too (0444): a login shell of a user other than root sources it.
	if v, mode := s.read(t, EnvFile); v != "LEGACY_TOKEN='tok'\\''en'\n" || mode != 0o444 {
		t.Fatalf("env delivery: %q %v", v, mode)
	}
	if v, mode := s.read(t, EnvProfile); !strings.Contains(v, ". "+EnvFile) || mode != 0o644 || strings.Contains(v, "tok") {
		t.Fatalf("profile: %q %v", v, mode)
	}
	// Values only ever went on stdin, never in argv.
	for _, c := range s.execs {
		if strings.Contains(strings.Join(c, " "), "BEGIN KEY") || strings.Contains(strings.Join(c, " "), "tok'en") {
			t.Fatalf("a secret in argv: %q", c)
		}
	}

	// Rotation rewrites; a delivery that's gone is removed (and the profile with the last env var).
	tls.Version, tls.Value = 2, []byte("-----BEGIN KEY v2-----")
	if _, err := a.writeDeliveries(ctx, s, id, "/run", []client.Delivery{tls}, values(tls)); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.read(t, "/run/secrets/tls.pem"); v != "-----BEGIN KEY v2-----" {
		t.Fatalf("after rotation: %q", v)
	}
	if !s.gone(EnvFile) || !s.gone(EnvProfile) {
		t.Fatal("env file or profile kept after the env delivery went")
	}
	if v, _ := s.read(t, DeliveredFile); v != "/run/secrets/tls.pem\n" {
		t.Fatalf("delivered list: %q", v)
	}
	// The secret goes from the silo's spec: nothing is left.
	if _, err := a.writeDeliveries(ctx, s, id, "/run", nil, values()); err != nil {
		t.Fatal(err)
	}
	if !s.gone("/run/secrets/tls.pem") {
		t.Fatal("file kept after the silo stopped using it")
	}
	// Not under /run: refused before anything runs.
	bad := client.Delivery{Name: "x", Mode: v1.DeliverFile, Path: "/etc/x", Version: 1, Value: []byte("v")}
	if _, err := a.writeDeliveries(ctx, s, id, "/run", []client.Delivery{bad}, values(bad)); err == nil || !strings.Contains(err.Error(), "under /run") || !s.gone("/etc/x") {
		t.Fatalf("outside /run: %v", err)
	}
	// A list a hostile silo edited never makes the host remove anything outside /run.
	keep := filepath.Join(s.root, "etc/keep")
	_ = os.MkdirAll(filepath.Dir(keep), 0o755)
	_ = os.WriteFile(keep, []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(s.root, DeliveredFile), []byte("/etc/keep\n"), 0o600)
	if _, err := a.writeDeliveries(ctx, s, id, "/run", nil, values()); err != nil || s.gone("/etc/keep") {
		t.Fatalf("removed outside /run: %v", err)
	}
}

// A secret is never written onto a disk: /run that isn't tmpfs is refused, and the reason says so.
func TestDeliveriesOnlyOnTmpfs(t *testing.T) {
	s, id := newShSilo(t, "ext4")
	tls := client.Delivery{Name: "tls-key", Mode: v1.DeliverFile, Path: "/run/secrets/tls.pem", Version: 1, Value: []byte("k")}
	_, err := (&Agent{}).writeDeliveries(context.Background(), s, id, "/run", []client.Delivery{tls}, values(tls))
	if err == nil || !strings.Contains(err.Error(), "not tmpfs") {
		t.Fatalf("on ext4: %v", err)
	}
	if !s.gone("/run/secrets/tls.pem") && !s.gone("/run/secrets/tls.pem.kvo-tmp") {
		t.Fatal("written onto a disk")
	}
}

func TestDeliveriesKey(t *testing.T) {
	d := []client.Delivery{{Name: "a", Mode: "file", Path: "/run/secrets/a", Version: 1}}
	k := deliveriesKey(d)
	d2 := []client.Delivery{{Name: "a", Mode: "file", Path: "/run/secrets/a", Version: 2}}
	d3 := []client.Delivery{{Name: "a", Mode: "once", Path: "/run/secrets/a", Version: 1}}
	if k == deliveriesKey(d2) || k == deliveriesKey(d3) || k == deliveriesKey(nil) || k != deliveriesKey(d) {
		t.Fatal("the key doesn't follow versions, modes or paths")
	}
}

// A read-once file in a VM (deliver: once, written through exec): the first reader gets the
// value, then the path is gone; a later delivery (a rotation) doesn't give it again until the
// silo starts afresh (its /run, with the marker, is cleared); no longer delivered, it goes, unread.
func TestReadOnceDeliveryInVM(t *testing.T) {
	if _, err := exec.LookPath("mkfifo"); err != nil {
		t.Skip("no mkfifo here")
	}
	ctx := context.Background()
	s, id := newShSilo(t, "tmpfs")
	a := &Agent{}
	seed := client.Delivery{Name: "seed", Key: "value", Mode: v1.DeliverOnce, Path: "/run/secrets/seed/value", Version: 1, Value: []byte("S-1")}
	if _, err := a.writeDeliveries(ctx, s, id, "/run", []client.Delivery{seed}, values(seed)); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(s.root, "run/secrets/seed/value")
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("not a FIFO at the path: %v %v", fi, err)
	}
	for _, c := range s.execs {
		if strings.Contains(strings.Join(c, " "), "S-1") {
			t.Fatalf("the value in argv: %q", c)
		}
	}
	got := make(chan string, 1)
	go func() { b, _ := os.ReadFile(p); got <- string(b) }()
	select {
	case v := <-got:
		if v != "S-1" {
			t.Fatalf("first read: %q", v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first read got nothing")
	}
	waitGone := func(what string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, err := os.Lstat(p); os.IsNotExist(err) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: still at the path", what)
			}
		}
	}
	waitGone("after its first read")
	// A rotation: not given again.
	seed.Version, seed.Value = 2, []byte("S-2")
	if _, err := a.writeDeliveries(ctx, s, id, "/run", []client.Delivery{seed}, values(seed)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatal("given again before the silo started afresh")
	}
	// The silo starts afresh (/run cleared): given again, and taken away unread when no longer delivered.
	_ = os.RemoveAll(filepath.Join(s.root, "run/kevaso"))
	if _, err := a.writeDeliveries(ctx, s, id, "/run", []client.Delivery{seed}, values(seed)); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(p); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("after a fresh start: %v %v", fi, err)
	}
	if _, err := a.writeDeliveries(ctx, s, id, "/run", nil, values()); err != nil {
		t.Fatal(err)
	}
	waitGone("no longer delivered")
}

// On an OpenShell sandbox the agent writes as the sandbox's own user, whose /run is root's: file and
// once secrets (and the agent's own list) go on /dev/shm instead, the same scripts, nothing in /run.
func TestDeliveriesOnDevShm(t *testing.T) {
	if _, err := exec.LookPath("mkfifo"); err != nil {
		t.Skip("no mkfifo here")
	}
	ctx := context.Background()
	s, id := newShSilo(t, "tmpfs")
	_ = os.WriteFile(s.mounts, []byte("/dev/vda1 / ext4 rw 0 0\nnone /dev/shm tmpfs rw 0 0\n"), 0o644)
	a := &Agent{}
	tls := client.Delivery{Name: "tls", Key: "crt", Mode: v1.DeliverFile, Path: "/dev/shm/secrets/tls/crt", Version: 1, Value: []byte("CRT")}
	seed := client.Delivery{Name: "seed", Key: "v", Mode: v1.DeliverOnce, Path: "/dev/shm/secrets/seed/v", Version: 1, Value: []byte("S")}
	if _, err := a.writeDeliveries(ctx, s, id, "/dev/shm", []client.Delivery{tls, seed}, values(tls, seed)); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.read(t, "/dev/shm/secrets/tls/crt"); v != "CRT" {
		t.Fatalf("file: %q", v)
	}
	if fi, err := os.Lstat(filepath.Join(s.root, "dev/shm/secrets/seed/v")); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("once: %v %v", fi, err)
	}
	if v, _ := s.read(t, "/dev/shm/kevaso/delivered"); !strings.Contains(v, "/dev/shm/secrets/tls/crt") {
		t.Fatalf("the list: %q", v)
	}
	if _, err := os.Stat(filepath.Join(s.root, "run")); err == nil {
		t.Fatal("something was written under /run")
	}
	// /run is refused there.
	bad := client.Delivery{Name: "x", Mode: v1.DeliverFile, Path: "/run/secrets/x", Version: 1, Value: []byte("v")}
	if _, err := a.writeDeliveries(ctx, s, id, "/dev/shm", []client.Delivery{bad}, values(bad)); err == nil || !strings.Contains(err.Error(), "isn't under /dev/shm") {
		t.Fatalf("a /run path on /dev/shm: %v", err)
	}
	// Taken away: the FIFO's server gets an end, the path goes.
	if _, err := a.writeDeliveries(ctx, s, id, "/dev/shm", nil, values()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(s.root, "dev/shm/secrets/seed/v")); !os.IsNotExist(err) {
		t.Fatalf("once kept: %v", err)
	}
}

// A macOS silo (tart): its RAM disk is made before anything is written, paths and lists are under
// v1.TartRoot, and env secrets get a hook in the guest user's login profiles, not /etc/profile.d.
func TestDeliveriesOnTart(t *testing.T) {
	ctx := context.Background()
	rt := fake.New()
	var scripts []string
	rt.Program = func(_ context.Context, _ kri.ID, req kri.ExecRequest) int {
		if len(req.Command) > 2 {
			scripts = append(scripts, req.Command[2])
		}
		return 0
	}
	id := kri.ID{Namespace: "n", Name: "mac", UID: "u"}
	_ = rt.Create(ctx, kri.Spec{ID: id})
	_ = rt.Start(ctx, id)
	f := client.Delivery{Name: "tls", Key: "crt", Mode: v1.DeliverFile, Path: v1.TartRoot + "/secrets/tls/crt", Version: 1, Value: []byte("CRT")}
	e := client.Delivery{Name: "db", Key: "pw", Mode: v1.DeliverEnv, Env: "DB_PW", Version: 1, Value: []byte("pw")}
	if _, err := (&Agent{}).writeDeliveries(ctx, rt, id, v1.TartRoot, []client.Delivery{f, e}, values(f, e)); err != nil {
		t.Fatal(err)
	}
	if len(scripts) == 0 || !strings.Contains(scripts[0], "hdiutil attach") {
		t.Fatalf("the RAM disk isn't made first: %q", scripts)
	}
	all := strings.Join(scripts, "\n")
	for _, want := range []string{"case \"$p\" in " + v1.TartRoot + "/*)", ".zprofile", v1.TartRoot + "/kevaso/delivered"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(all, EnvProfile) && !strings.Contains(all, "rm -f \"$R"+EnvProfile) {
		t.Error("env's /etc/profile.d script written on macOS")
	}
	if got := (v1.SiloSecret{Name: "tls", Key: "crt"}).FilePathOn(v1.RuntimeTart, "crt"); got != v1.TartRoot+"/secrets/tls/crt" {
		t.Errorf("default path on tart: %s", got)
	}
}
