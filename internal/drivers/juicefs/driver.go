// Package juicefs is the worker's built-in JuiceFS driver (ADR 0013). A JuiceFS StorageClass is
// one JuiceFS file system; every volume of it is a folder (volumes/UID/NAME) held to its size by a
// directory quota. On every worker the driver mounts the class's root (formatting the file system
// the first time: never again), makes, grows and deletes volumes' folders, and mounts a volume's
// folder where the agent asks, for the silo on this host. The class's keys reach only the juicefs
// command's environment (ACCESS_KEY, SECRET_KEY, META_PASSWORD), never its arguments.
//
// It came from provider-juicefs (its controller and node sides), which no longer exists apart.
package juicefs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/providers"
)

// Defaults on a worker.
const (
	DefaultStateDir   = "/var/lib/kevaso/juicefs"   // the classes' root mounts, their logs and caches
	DefaultVolumesDir = "/var/lib/kevaso/volumes"   // the agent's volume paths: the only place a volume is mounted
	DefaultCacheDir   = "/var/cache/kevaso-juicefs" // a volume mount's cache, per class
)

// Class is one JuiceFS class as the driver mounts it: its file system with the keys, read from the
// class's secret.
type Class struct {
	Name         string
	FS           FS
	CacheSizeMiB int
}

// ClassOf is a StorageClass as the driver needs it, with its secret's keys. ok is false for a
// class that isn't a JuiceFS one.
func ClassOf(sc *v1.StorageClass, keys map[string][]byte) (Class, error) {
	j := sc.Spec.JuiceFS
	if sc.Spec.Driver != v1.StorageDriverJuiceFS || j == nil {
		return Class{}, fmt.Errorf("class %s isn't a JuiceFS class", sc.Name)
	}
	fs := FS{Name: j.FileSystem, Metadata: j.MetadataURL, Storage: j.Storage, Bucket: j.Bucket}
	if fs.Name == "" {
		fs.Name = v1.DefaultJuiceFSName
	}
	if fs.Storage == "" {
		fs.Storage = "s3"
	}
	for _, k := range []struct{ env, key string }{{"ACCESS_KEY", v1.JuiceFSAccessKey}, {"SECRET_KEY", v1.JuiceFSSecretKey}, {"META_PASSWORD", v1.JuiceFSMetaPassword}} {
		if v, ok := keys[k.key]; ok {
			fs.Env = append(fs.Env, k.env+"="+string(v))
		}
	}
	return Class{Name: sc.Name, FS: fs, CacheSizeMiB: j.CacheSizeMiB}, nil
}

// Driver is the JuiceFS driver on one worker.
type Driver struct {
	Run        Runner
	StateDir   string // default DefaultStateDir
	VolumesDir string // default DefaultVolumesDir
	CacheDir   string // default DefaultCacheDir
	// CallTimeout bounds each juicefs command (default DefaultCallTimeout): past it the command is
	// killed and the call fails, saying so (K-041).
	CallTimeout time.Duration
	// DeleteWait is how long Delete waits for a folder to go before answering ErrInProgress
	// (default 5s): a big folder takes a while.
	DeleteWait time.Duration
	Log        func(string, ...any)

	mu      sync.Mutex // the maps below only: never held across a command
	classes map[string]Class
	classMu map[string]*sync.Mutex // one root mount at a time per class
	roots   map[string]string      // class → its mounted root
	// deleting: handle → closed when its folder is gone; delErr its error.
	deleting map[string]chan struct{}
	delErr   map[string]error
}

// DefaultCallTimeout is how long one juicefs command may take before it is killed.
const DefaultCallTimeout = 2 * time.Minute

func (d *Driver) logf(f string, a ...any) {
	if d.Log != nil {
		d.Log(f, a...)
	}
}

// SetClass gives the driver a class (or new keys for it). The root mount, if any, stays: a key
// change applies to the next mount.
func (d *Driver) SetClass(c Class) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.classes == nil {
		d.classes = map[string]Class{}
	}
	d.classes[c.Name] = c
}

// DropClass forgets a class. Its mounts stay until unmounted.
func (d *Driver) DropClass(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.classes, name)
}

// Classes are the classes the driver has, sorted.
func (d *Driver) Classes() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.classes))
	for n := range d.classes {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func (d *Driver) class(name string) (Class, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, ok := d.classes[name]
	return c, ok
}

func (d *Driver) stateDir() string   { return or(d.StateDir, DefaultStateDir) }
func (d *Driver) volumesDir() string { return or(d.VolumesDir, DefaultVolumesDir) }
func (d *Driver) cacheDir() string   { return or(d.CacheDir, DefaultCacheDir) }

func or(s, def string) string {
	if s != "" {
		return s
	}
	return def
}

func (d *Driver) bound(ctx context.Context) (context.Context, context.CancelFunc) {
	t := d.CallTimeout
	if t <= 0 {
		t = DefaultCallTimeout
	}
	return context.WithTimeout(ctx, t)
}

// timedOut says what a command killed by its deadline was.
func timedOut(ctx context.Context, what string, err error) error {
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("%s: gave up, juicefs didn't finish within this call's deadline: %w", what, err)
	}
	return err
}

func (d *Driver) classLock(name string) *sync.Mutex {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.classMu == nil {
		d.classMu = map[string]*sync.Mutex{}
	}
	if d.classMu[name] == nil {
		d.classMu[name] = &sync.Mutex{}
	}
	return d.classMu[name]
}

// Check reaches the class's file system: formatted or not, the metadata engine answers with its
// keys. A worker reports the class ready only once this passes.
func (d *Driver) Check(ctx context.Context, name string) error {
	cl, ok := d.class(name)
	if !ok {
		return fmt.Errorf("storage class %s: %w", name, providers.ErrUnsupported)
	}
	ctx, cancel := d.bound(ctx)
	defer cancel()
	_, err := d.Run.Status(ctx, cl.FS)
	return timedOut(ctx, "juicefs status", err)
}

// root is the class's root, mounted: the file system is formatted first if it never was, and only
// then (a file system that's there is never formatted again).
func (d *Driver) root(ctx context.Context, name string) (string, error) {
	cl, ok := d.class(name)
	if !ok {
		return "", fmt.Errorf("storage class %s: %w", name, providers.ErrUnsupported)
	}
	ctx, cancel := d.bound(ctx)
	defer cancel()
	l := d.classLock(cl.Name)
	l.Lock()
	defer l.Unlock()
	dir := filepath.Join(d.stateDir(), "mnt", cl.Name)
	d.mu.Lock()
	known := d.roots[cl.Name] == dir
	d.mu.Unlock()
	if known {
		if m, err := d.Run.Mounted(dir); err == nil && m {
			return dir, nil
		}
	}
	formatted, err := d.Run.Status(ctx, cl.FS)
	if err != nil {
		return "", timedOut(ctx, "juicefs status", err)
	}
	if !formatted {
		if err := d.Run.Format(ctx, cl.FS); err != nil {
			return "", timedOut(ctx, "juicefs format", err)
		}
		d.logf("class %s: formatted JuiceFS file system %s (it was new)", cl.Name, cl.FS.Name)
	}
	if m, err := d.Run.Mounted(dir); err != nil || !m {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		o := MountOptions{CacheDir: filepath.Join(d.stateDir(), "cache", cl.Name), Log: filepath.Join(d.stateDir(), cl.Name+".log")}
		if err := d.Run.Mount(ctx, cl.FS, dir, o); err != nil {
			return "", timedOut(ctx, "juicefs mount", err)
		}
	}
	d.mu.Lock()
	if d.roots == nil {
		d.roots = map[string]string{}
	}
	d.roots[cl.Name] = dir
	d.mu.Unlock()
	return dir, nil
}

// volumeDirMode is the mode of every folder made for a volume's path: traverse for anyone, so
// kevaso-vmm can open a file it owns inside; no read or write for anyone but root.
const volumeDirMode os.FileMode = 0o711

var idPart = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// HandleFor is a volume's folder in its class's file system, from its ID (SILO-UID/VOLUME):
// volumes/UID/NAME.
func HandleFor(id string) (string, error) {
	parts := strings.Split(id, "/")
	if len(parts) != 2 || !idPart.MatchString(parts[0]) || !idPart.MatchString(parts[1]) {
		return "", fmt.Errorf("volume ID %q: want UID/NAME", id)
	}
	return "volumes/" + id, nil
}

// checkHandle accepts only handles HandleFor makes.
func checkHandle(h string) error {
	id, ok := strings.CutPrefix(h, "volumes/")
	if !ok {
		return fmt.Errorf("handle %q isn't a JuiceFS volume's: %w", h, providers.ErrNotFound)
	}
	if _, err := HandleFor(id); err != nil {
		return fmt.Errorf("handle %q: %w", h, providers.ErrNotFound)
	}
	return nil
}

// QuotaGiB is a size as juicefs quota takes it: whole GiB, rounded up.
func QuotaGiB(size int64) int64 { return (size + 1<<30 - 1) >> 30 }

// Ensure makes the volume's folder (once) and holds it to size (a quota: asked again bigger, it
// grows at once, on every host). It answers the handle and the size the quota holds.
func (d *Driver) Ensure(ctx context.Context, class, id string, size int64) (handle string, sizeBytes int64, err error) {
	h, err := HandleFor(id)
	if err != nil {
		return "", 0, err
	}
	if size <= 0 {
		// Without a size there is no quota, and nothing stops one volume filling the class's
		// bucket for everyone (K-050).
		return "", 0, fmt.Errorf("volume %s needs a size: give it one in the silo's volumes[].size (e.g. 10Gi); a volume on class %s is held to it by a quota", h, class)
	}
	cl, ok := d.class(class)
	if !ok {
		return "", 0, fmt.Errorf("storage class %s: %w", class, providers.ErrUnsupported)
	}
	root, err := d.root(ctx, class)
	if err != nil {
		return "", 0, err
	}
	d.mu.Lock()
	_, busy := d.deleting[h]
	d.mu.Unlock()
	if busy {
		return "", 0, fmt.Errorf("volume %s is being deleted: %w", h, providers.ErrInProgress)
	}
	// Each new folder of the volume's path, and not a folder that was already there. The
	// cloud-hypervisor VMM runs as kevaso-vmm and opens disk.root/root.raw by that name: it needs
	// the other-execute bit to walk in, and nothing more. The mode is set after the folder is
	// made, so no umask turns 0711 into 0700.
	if err := mkdirAllMode(filepath.Join(root, filepath.FromSlash(h)), volumeDirMode); err != nil {
		return "", 0, err
	}
	gib := QuotaGiB(size)
	qctx, cancel := d.bound(ctx)
	defer cancel()
	if err := d.Run.SetQuota(qctx, cl.FS, "/"+h, gib); err != nil {
		return "", 0, timedOut(qctx, "juicefs quota set", err)
	}
	return h, gib << 30, nil
}

// Delete removes the volume's folder in the background (a big one takes a while), answering
// providers.ErrInProgress until it's gone, then nil (and nil again: it is gone).
func (d *Driver) Delete(ctx context.Context, class, handle string) error {
	if err := checkHandle(handle); err != nil {
		if errors.Is(err, providers.ErrNotFound) {
			return nil // never one of ours: nothing to remove
		}
		return err
	}
	root, err := d.root(ctx, class)
	if err != nil {
		return err
	}
	dir := filepath.Join(root, filepath.FromSlash(handle))
	d.mu.Lock()
	done, busy := d.deleting[handle]
	if !busy {
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
			err := d.delErr[handle]
			delete(d.delErr, handle)
			d.mu.Unlock()
			return err
		}
		if d.deleting == nil {
			d.deleting, d.delErr = map[string]chan struct{}{}, map[string]error{}
		}
		done = make(chan struct{})
		d.deleting[handle] = done
		go func() {
			err := os.RemoveAll(dir)
			if err == nil {
				// The silo's folder goes with its last volume (it holds others while they're there).
				_ = os.Remove(filepath.Dir(dir))
			}
			d.mu.Lock()
			delete(d.deleting, handle)
			if err != nil {
				d.delErr[handle] = err
			}
			d.mu.Unlock()
			close(done)
			d.logf("class %s: deleted %s", class, handle)
		}()
	}
	d.mu.Unlock()
	wait := d.DeleteWait
	if wait <= 0 {
		wait = 5 * time.Second
	}
	select {
	case <-done:
	case <-time.After(wait):
		return fmt.Errorf("deleting %s: %w", handle, providers.ErrInProgress)
	case <-ctx.Done():
		return ctx.Err()
	}
	d.mu.Lock()
	err = d.delErr[handle]
	delete(d.delErr, handle)
	d.mu.Unlock()
	return err
}

// checkPath accepts only a folder below the volumes folder: the driver mounts as root, so it never
// mounts over anything else.
func (d *Driver) checkPath(p string) (string, error) {
	base := filepath.Clean(d.volumesDir())
	c := filepath.Clean(p)
	if !filepath.IsAbs(p) || c != p || !strings.HasPrefix(c, base+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q: not below %s", p, base)
	}
	return c, nil
}

// MountVolume mounts a volume's folder of its class at m.Path, below the volumes folder (the agent
// hands that folder to the silo; nothing else crosses into it).
func (d *Driver) MountVolume(ctx context.Context, m providers.NodeMount) error {
	cl, ok := d.class(m.Class)
	if !ok {
		return fmt.Errorf("storage class %s: %w", m.Class, providers.ErrUnsupported)
	}
	if err := checkHandle(m.Handle); err != nil {
		return err
	}
	dir, err := d.checkPath(m.Path)
	if err != nil {
		return err
	}
	if mounted, err := d.Run.Mounted(dir); err != nil {
		return err
	} else if mounted {
		return nil
	}
	// The mount point, and the silo's folder above it. Once mounted, the mode of that path is
	// the volume folder's in the file system (volumeDirMode), which is what kevaso-vmm walks.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	ctx, cancel := d.bound(ctx)
	defer cancel()
	o := MountOptions{Subdir: m.Handle, CacheDir: filepath.Join(d.cacheDir(), cl.Name), CacheSizeMiB: cl.CacheSizeMiB}
	if err := d.Run.Mount(ctx, cl.FS, dir, o); err != nil {
		return timedOut(ctx, "juicefs mount", err)
	}
	d.logf("class %s: mounted %s at %s", cl.Name, m.Handle, dir)
	return nil
}

// UnmountVolume unmounts what MountVolume mounted at m.Path (nothing there: done).
func (d *Driver) UnmountVolume(ctx context.Context, m providers.NodeMount) error {
	dir, err := d.checkPath(m.Path)
	if err != nil {
		return err
	}
	if mounted, err := d.Run.Mounted(dir); err != nil || !mounted {
		return err
	}
	ctx, cancel := d.bound(ctx)
	defer cancel()
	if err := d.Run.Umount(ctx, dir); err != nil {
		return timedOut(ctx, "juicefs umount", err)
	}
	d.logf("unmounted %s", dir)
	return nil
}

// mkdirAllMode creates path and any missing parent, and sets mode on each folder it creates. A
// folder that already exists is left as it is, mode included.
func mkdirAllMode(path string, mode os.FileMode) error {
	path = filepath.Clean(path)
	var missing []string
	for cur := path; ; {
		fi, err := os.Lstat(cur)
		if err == nil {
			if !fi.IsDir() {
				return fmt.Errorf("%s exists and is not a directory", cur)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(missing[i], mode); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err
			}
			fi, statErr := os.Lstat(missing[i])
			if statErr != nil {
				return statErr
			}
			if !fi.IsDir() {
				return fmt.Errorf("%s exists and is not a directory", missing[i])
			}
			continue // whoever created it sets its mode
		}
		if err := os.Chmod(missing[i], mode); err != nil {
			return err
		}
	}
	return nil
}

var _ providers.Node = (*Driver)(nil)
