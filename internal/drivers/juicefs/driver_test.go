package juicefs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/providers"
)

const testMeta = "postgres://juicefs@10.63.0.1:5432/juicefs"

func testClass() *v1.StorageClass {
	return &v1.StorageClass{ObjectMeta: meta.ObjectMeta{Name: "shared"}, Spec: v1.StorageClassSpec{Driver: v1.StorageDriverJuiceFS,
		JuiceFS: &v1.JuiceFSClass{MetadataURL: testMeta, Bucket: "https://s3.example.com/acme-volumes", SecretRef: v1.ClassSecretRef{Name: "juicefs-shared"}, CacheSizeMiB: 512}}}
}

var testKeys = map[string][]byte{v1.JuiceFSAccessKey: []byte("ak"), v1.JuiceFSSecretKey: []byte("sk"), v1.JuiceFSMetaPassword: []byte("pw")}

func testDriver(t *testing.T, run Runner) *Driver {
	t.Helper()
	d := &Driver{Run: run, StateDir: t.TempDir(), VolumesDir: t.TempDir(), CacheDir: t.TempDir(), DeleteWait: time.Second}
	c, err := ClassOf(testClass(), testKeys)
	if err != nil {
		t.Fatal(err)
	}
	d.SetClass(c)
	return d
}

func TestClassOf(t *testing.T) {
	c, err := ClassOf(testClass(), testKeys)
	if err != nil {
		t.Fatal(err)
	}
	if c.FS.Name != v1.DefaultJuiceFSName || c.FS.Storage != "s3" || c.FS.Metadata != testMeta || c.CacheSizeMiB != 512 {
		t.Fatalf("defaults: %+v", c)
	}
	if want := []string{"ACCESS_KEY=ak", "SECRET_KEY=sk", "META_PASSWORD=pw"}; !slices.Equal(c.FS.Env, want) {
		t.Fatalf("env %v, want %v", c.FS.Env, want)
	}
	if c, _ := ClassOf(testClass(), map[string][]byte{v1.JuiceFSAccessKey: []byte("ak")}); len(c.FS.Env) != 1 {
		t.Fatalf("only the keys there are: %v", c.FS.Env)
	}
	block := &v1.StorageClass{Spec: v1.StorageClassSpec{Driver: v1.StorageDriverBlock}}
	if _, err := ClassOf(block, nil); err == nil {
		t.Fatal("a block class is not the driver's")
	}
}

// The file system is formatted the first time a class is used, and never again; the keys go in
// the command's environment, never its arguments.
func TestFormatsOnlyOnceAndKeysStayOutOfArgs(t *testing.T) {
	run := newFakeRunner()
	d := testDriver(t, run)
	ctx := context.Background()
	for _, id := range []string{"u1/data", "u2/data"} {
		if _, _, err := d.Ensure(ctx, "shared", id, 1<<30); err != nil {
			t.Fatal(err)
		}
	}
	d2 := testDriver(t, run) // another worker, the same file system
	if _, _, err := d2.Ensure(ctx, "shared", "u3/data", 1<<30); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range run.calls {
		if strings.HasPrefix(c, "format") {
			n++
		}
		for _, secret := range []string{"ak", "sk", "pw"} {
			if slices.Contains(strings.Fields(c), secret) {
				t.Errorf("a key in the command's arguments: %s", c)
			}
		}
	}
	if n != 1 {
		t.Fatalf("formatted %d times, want once: %v", n, run.calls)
	}
}

func TestEnsureMakesTheFolderWithAQuota(t *testing.T) {
	run := newFakeRunner()
	d := testDriver(t, run)
	ctx := context.Background()
	h, size, err := d.Ensure(ctx, "shared", "u1/data", 1<<30+1)
	if err != nil || h != "volumes/u1/data" || size != 2<<30 {
		t.Fatalf("Ensure: %q %d %v", h, size, err)
	}
	fi, err := os.Stat(filepath.Join(d.StateDir, "mnt", "shared", "volumes", "u1", "data"))
	if err != nil || fi.Mode().Perm() != volumeDirMode {
		t.Fatalf("the folder: %v %v", fi, err)
	}
	if got := run.quota("/volumes/u1/data"); got != 2 {
		t.Fatalf("quota %d GiB, want 2 (rounded up)", got)
	}
	// It grows online.
	if _, size, err := d.Ensure(ctx, "shared", "u1/data", 5<<30); err != nil || size != 5<<30 || run.quota("/volumes/u1/data") != 5 {
		t.Fatalf("grown: %d %v %v", size, err, run.quotas)
	}
	// K-050: a size is required.
	if _, _, err := d.Ensure(ctx, "shared", "u1/other", 0); err == nil || !strings.Contains(err.Error(), "needs a size") {
		t.Fatalf("no size: %v", err)
	}
	for _, id := range []string{"u1", "../x/data", "u1/../../etc", "u1/da ta"} {
		if _, _, err := d.Ensure(ctx, "shared", id, 1<<30); err == nil {
			t.Errorf("Ensure(%q) was taken", id)
		}
	}
	if _, _, err := d.Ensure(ctx, "nope", "u1/data", 1<<30); !errors.Is(err, providers.ErrUnsupported) {
		t.Fatalf("unknown class: %v", err)
	}
}

func TestDeleteLeavesNothing(t *testing.T) {
	run := newFakeRunner()
	d := testDriver(t, run)
	ctx := context.Background()
	h, _, err := d.Ensure(ctx, "shared", "u1/data", 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.StateDir, "mnt", "shared", h, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		err := d.Delete(ctx, "shared", h)
		if err == nil {
			break
		}
		if !errors.Is(err, providers.ErrInProgress) || i > 10 {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(d.StateDir, "mnt", "shared", "volumes", "u1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the silo's folder is left: %v", err)
	}
	if err := d.Delete(ctx, "shared", h); err != nil {
		t.Fatalf("deleting it again: %v", err)
	}
	if err := d.Delete(ctx, "shared", "/etc"); err != nil {
		t.Fatalf("a handle that was never one of ours is nothing to delete: %v", err)
	}
}

func TestMountOnlyBelowTheVolumesFolder(t *testing.T) {
	run := newFakeRunner()
	d := testDriver(t, run)
	ctx := context.Background()
	if _, _, err := d.Ensure(ctx, "shared", "u1/data", 1<<30); err != nil { // provisioned first, as the API orders it
		t.Fatal(err)
	}
	path := filepath.Join(d.VolumesDir, "u1", "data")
	m := providers.NodeMount{Class: "shared", Handle: "volumes/u1/data", ID: "u1/data", Path: path}
	if err := d.MountVolume(ctx, m); err != nil {
		t.Fatal(err)
	}
	if run.mounts[path] != "volumes/u1/data" {
		t.Fatalf("mounts %v", run.mounts)
	}
	if err := d.MountVolume(ctx, m); err != nil { // mounted already: done
		t.Fatal(err)
	}
	if err := d.UnmountVolume(ctx, m); err != nil || run.mounts[path] != "" {
		t.Fatalf("unmount: %v %v", err, run.mounts)
	}
	for _, bad := range []providers.NodeMount{
		{Class: "shared", Handle: "volumes/u1/data", Path: "/etc"},
		{Class: "shared", Handle: "volumes/u1/data", Path: d.VolumesDir + "/../x"},
		{Class: "shared", Handle: "../../etc", Path: path},
	} {
		if err := d.MountVolume(ctx, bad); err == nil {
			t.Errorf("mounted %+v", bad)
		}
	}
}

func TestArgs(t *testing.T) {
	fs := FS{Name: "kevaso", Metadata: testMeta, Storage: "s3", Bucket: "https://b/x", Env: []string{"META_PASSWORD=p"}}
	// No trash: a deleted volume's objects would otherwise stay in the bucket a day.
	if got := strings.Join(FormatArgs(fs), " "); got != "format --no-update --trash-days 0 --storage s3 --bucket https://b/x "+testMeta+" kevaso" {
		t.Fatalf("format: %s", got)
	}
	got := strings.Join(MountArgs(fs, "/var/lib/kevaso/volumes/u/home", MountOptions{Subdir: "volumes/u/home", CacheDir: "/var/cache/j", CacheSizeMiB: 1024}), " ")
	// A volume's mount hides JuiceFS's own files from the silo (K-052).
	if got != "mount -d --subdir volumes/u/home --prefix-internal --hide-internal --cache-dir /var/cache/j --cache-size 1024 "+testMeta+" /var/lib/kevaso/volumes/u/home" {
		t.Fatalf("mount: %s", got)
	}
	var gotArgs, gotEnv []string
	e := Exec{Command: func(_ context.Context, name string, args, env []string) ([]byte, int, error) {
		gotArgs, gotEnv = append([]string{name}, args...), env
		return []byte("2026/11/13 juicefs[1] <FATAL>: load setting: database is not formatted"), 1, nil
	}}
	formatted, err := e.Status(context.Background(), fs)
	if err != nil || formatted || gotArgs[0] != "juicefs" || !slices.Equal(gotEnv, fs.Env) || slices.Contains(gotArgs, "p") {
		t.Fatalf("status: %v %v %v %v", formatted, err, gotArgs, gotEnv)
	}
}

func TestMountedIn(t *testing.T) {
	table := `22 1 0:21 / /proc rw,nosuid shared:5 - proc proc rw
101 30 0:52 / /var/lib/kevaso/volumes/u1/home rw,relatime shared:60 - fuse.juicefs JuiceFS:kevaso rw,user_id=0
102 30 0:53 / /var/lib/kevaso/volumes/u2/my\040data rw,relatime - fuse.juicefs JuiceFS:kevaso rw
103 30 8:16 / /var/lib/kevaso/volumes/u3/data rw - ext4 /dev/sdb rw
`
	for dir, want := range map[string]bool{
		"/var/lib/kevaso/volumes/u1/home":    true,
		"/var/lib/kevaso/volumes/u2/my data": true,
		"/var/lib/kevaso/volumes/u3/data":    false,
		"/var/lib/kevaso/volumes/u4/data":    false,
	} {
		if got, err := MountedIn(strings.NewReader(table), dir); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", dir, got, err, want)
		}
	}
}
