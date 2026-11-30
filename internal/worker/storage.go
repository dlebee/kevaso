package worker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/drivers/juicefs"
	"kevaso.com/core/internal/providers"
)

// Storage is this worker's built-in storage drivers (ADR 0013). The JuiceFS driver switches on by
// itself once a JuiceFS StorageClass exists: the worker fetches the pinned juicefs build, reads the
// class's secret from kevaso-system, checks the file system answers, and only then reports the
// class in status.mountClasses (so only then is a silo with such a volume placed here). It mounts
// those volumes for the agent, and one worker per class (the first Ready one by name that reports
// it) provisions them: makes each Volume's folder and quota, grows it, and deletes it.
type Storage struct {
	Client   *client.Client
	HostName string
	Classes  *informer.Informer // StorageClass
	Volumes  *informer.Informer // Volume
	Hosts    *informer.Informer // Host
	JuiceFS  *juicefs.Driver
	// Binary is where juicefs is kept (default juicefs.DefaultBinary); Fetch gets the pinned build
	// there (default juicefs.EnsureBinary). Tests replace it.
	Binary string
	Fetch  func(ctx context.Context, dst string) error
	// CheckFUSE says why this host can't mount FUSE ("": it can). Default: Linux, with /dev/fuse.
	CheckFUSE func() string
	// Every is how often it looks again with nothing changed (default 15s).
	Every time.Duration
	// OnChange is called when the classes this host can mount change (its Host status reports them).
	OnChange func()
	Log      func(string, ...any)

	mu      sync.Mutex
	ready   []string            // JuiceFS classes this host mounts now
	why     map[string]string   // a class that isn't ready: why
	keysFor map[string]keysRead // class → when its keys were read, for which version of the class
	binOK   bool
	wake    chan struct{}
}

func (s *Storage) logf(f string, a ...any) {
	if s.Log != nil {
		s.Log(f, a...)
	}
}

// MountClasses are the classes this host mounts now (Host status.mountClasses), sorted.
func (s *Storage) MountClasses() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ready)
}

// NotReady says, per JuiceFS class this host does not mount, why.
func (s *Storage) NotReady() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	for k, v := range s.why {
		out[k] = v
	}
	return out
}

// Mounter implements agent.Drivers: the driver that mounts a class's volumes on this host.
func (s *Storage) Mounter(class string) (providers.Node, bool) {
	if s == nil {
		return nil, false
	}
	s.mu.Lock()
	ok := slices.Contains(s.ready, class)
	s.mu.Unlock()
	if !ok {
		return nil, false
	}
	return s.JuiceFS, true
}

// DevicePrefixes implements agent.Drivers: where a block class's devices may be (its StorageClass's
// devicePrefix, K-038). checked is false for a class that isn't a block one.
func (s *Storage) DevicePrefixes(class string) ([]string, bool, error) {
	sc, ok := s.class(class)
	if !ok {
		return nil, true, fmt.Errorf("no StorageClass %s", class)
	}
	if sc.Spec.Block == nil {
		return nil, false, nil
	}
	return []string{sc.Spec.Block.DevicePrefix}, true, nil
}

func (s *Storage) class(name string) (*v1.StorageClass, bool) {
	if s == nil || s.Classes == nil {
		return nil, false
	}
	o, ok := s.Classes.Get("", name)
	if !ok {
		return nil, false
	}
	sc, ok := o.(*v1.StorageClass)
	return sc, ok
}

func (s *Storage) every() time.Duration {
	if s.Every > 0 {
		return s.Every
	}
	return 15 * time.Second
}

// Run keeps the classes and provisions volumes until ctx ends. The informers must be running.
func (s *Storage) Run(ctx context.Context) {
	s.mu.Lock()
	s.wake = make(chan struct{}, 1)
	s.mu.Unlock()
	poke := func(informer.Key) {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	s.Classes.AddHandler(poke)
	s.Volumes.AddHandler(poke)
	s.Hosts.AddHandler(poke)
	t := time.NewTicker(s.every())
	defer t.Stop()
	for {
		s.Sync(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

// Sync looks once: the classes, then the volumes this host provisions.
func (s *Storage) Sync(ctx context.Context) {
	s.syncClasses(ctx)
	s.provision(ctx)
}

func (s *Storage) syncClasses(ctx context.Context) {
	var classes []*v1.StorageClass
	for _, o := range s.Classes.List() {
		if sc := o.(*v1.StorageClass); sc.Spec.Driver == v1.StorageDriverJuiceFS && sc.Spec.JuiceFS != nil {
			classes = append(classes, sc)
		}
	}
	sort.Slice(classes, func(i, j int) bool { return classes[i].Name < classes[j].Name })
	var ready []string
	why := map[string]string{}
	for _, sc := range classes {
		if reason := s.classReady(ctx, sc); reason != "" {
			why[sc.Name] = reason
			continue
		}
		ready = append(ready, sc.Name)
	}
	for _, name := range s.JuiceFS.Classes() {
		if _, ok := s.class(name); !ok {
			s.JuiceFS.DropClass(name)
		}
	}
	s.mu.Lock()
	changed := !slices.Equal(ready, s.ready)
	for name, r := range why {
		if s.why[name] != r {
			s.logf("storage class %s: not mounted here: %s", name, r)
		}
	}
	s.ready, s.why = ready, why
	s.mu.Unlock()
	if changed {
		s.logf("storage classes this host mounts: %s", strings.Join(append([]string{}, ready...), ", "))
		if s.OnChange != nil {
			s.OnChange()
		}
	}
}

// classReady makes one JuiceFS class usable here and says why not ("": it is).
func (s *Storage) classReady(ctx context.Context, sc *v1.StorageClass) string {
	check := s.CheckFUSE
	if check == nil {
		check = func() string {
			if runtime.GOOS != "linux" {
				return "the JuiceFS driver runs on Linux workers only"
			}
			if _, err := os.Stat("/dev/fuse"); err != nil {
				return "no /dev/fuse on this host (load the fuse module)"
			}
			return ""
		}
	}
	if r := check(); r != "" {
		return r
	}
	if !s.binaryReady(ctx) {
		return "juicefs " + juicefs.Version + " isn't there yet (fetching the pinned build)"
	}
	secret := sc.Spec.JuiceFS.SecretRef.Name
	s.mu.Lock()
	k, have := s.keysFor[sc.Name]
	have = have && k.class == sc.ResourceVersion && time.Since(k.at) < keysEvery
	s.mu.Unlock()
	if !have {
		p, err := client.Path("Secret", v1.SystemNamespace, secret)
		if err != nil {
			return err.Error()
		}
		var val client.SecretValue
		if err := s.Client.Call(ctx, http.MethodGet, p+"/value?key=*", nil, &val); err != nil {
			return fmt.Sprintf("its secret %s/%s: %v", v1.SystemNamespace, secret, err)
		}
		for _, k := range []string{v1.JuiceFSAccessKey, v1.JuiceFSSecretKey} {
			if _, ok := val.Data[k]; !ok {
				return fmt.Sprintf("its secret %s/%s has no key %s", v1.SystemNamespace, secret, k)
			}
		}
		cl, err := juicefs.ClassOf(sc, val.Data)
		for k := range val.Data {
			clear(val.Data[k])
		}
		if err != nil {
			return err.Error()
		}
		s.JuiceFS.SetClass(cl)
		s.mu.Lock()
		if s.keysFor == nil {
			s.keysFor = map[string]keysRead{}
		}
		s.keysFor[sc.Name] = keysRead{class: sc.ResourceVersion, at: time.Now()}
		s.mu.Unlock()
	}
	if err := s.JuiceFS.Check(ctx, sc.Name); err != nil {
		s.mu.Lock()
		delete(s.keysFor, sc.Name) // read the keys again next time: they may be what's wrong
		s.mu.Unlock()
		return "its file system doesn't answer: " + err.Error()
	}
	return ""
}

func (s *Storage) binaryReady(ctx context.Context) bool {
	s.mu.Lock()
	ok := s.binOK
	s.mu.Unlock()
	if ok {
		return true
	}
	dst := s.Binary
	if dst == "" {
		dst = juicefs.DefaultBinary
	}
	fetch := s.Fetch
	if fetch == nil {
		fetch = func(ctx context.Context, dst string) error { return juicefs.EnsureBinary(ctx, dst, nil) }
	}
	if err := fetch(ctx, dst); err != nil {
		s.logf("juicefs %s: %v", juicefs.Version, err)
		return false
	}
	s.mu.Lock()
	s.binOK = true
	s.mu.Unlock()
	return true
}

// provisioner is the host that provisions a class's volumes: the first Ready host, by name, that
// reports the class mounted. Every worker decides the same from the same Hosts; for a moment
// two may both act, which is harmless (each step is idempotent).
func (s *Storage) provisioner(class string) string {
	var names []string
	for _, o := range s.Hosts.List() {
		h := o.(*v1.Host)
		c := meta.FindCondition(h.Status.Conditions, "Ready")
		if c != nil && c.Status == meta.ConditionTrue && slices.Contains(h.Status.MountClasses, class) {
			names = append(names, h.Name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

func (s *Storage) provision(ctx context.Context) {
	ready := s.MountClasses()
	mine := map[string]bool{}
	for _, c := range ready {
		mine[c] = s.provisioner(c) == s.HostName
	}
	for _, o := range s.Volumes.List() {
		vo := o.(*v1.VolumeObject)
		if !mine[vo.Spec.Class] {
			continue
		}
		if err := s.provisionOne(ctx, vo); err != nil && ctx.Err() == nil {
			s.logf("volume %s/%s: %v", vo.Namespace, vo.Name, err)
		}
	}
}

// provisionOne acts on one Volume of a JuiceFS class and writes what it did in its status.
func (s *Storage) provisionOne(ctx context.Context, vo *v1.VolumeObject) error {
	next := vo.Status
	switch {
	case vo.DeletionTimestamp != nil:
		if vo.Status.Phase == v1.VolumeDeleted {
			return nil
		}
		err := error(nil)
		if vo.Status.Handle != "" {
			err = s.JuiceFS.Delete(ctx, vo.Spec.Class, vo.Status.Handle)
		}
		switch {
		case errors.Is(err, providers.ErrInProgress):
			next.Phase, next.Message = v1.VolumeDeleting, "removing its folder"
		case err != nil:
			next.Phase, next.Message = v1.VolumeDeleting, err.Error()
		default:
			next.Phase, next.Message = v1.VolumeDeleted, ""
		}
	case vo.Status.ObservedGeneration >= vo.Generation && vo.Status.Phase == v1.VolumeReady:
		return nil // answered already
	default:
		h, size, err := s.JuiceFS.Ensure(ctx, vo.Spec.Class, vo.Spec.ID, vo.Spec.SizeBytes)
		if err != nil {
			next.Phase, next.Message = v1.VolumePending, err.Error()
			if strings.Contains(err.Error(), "needs a size") {
				next.Phase = v1.VolumeFailed
			}
			break
		}
		next = v1.VolumeObjectStatus{Handle: h, SizeBytes: size, SizeEnforced: true, Phase: v1.VolumeReady, ObservedGeneration: vo.Generation}
	}
	if next == vo.Status {
		return nil
	}
	cur := *vo
	cur.Status = next
	return s.Client.UpdateStatus(ctx, &cur)
}

// keysRead is when a class's keys were read. A class's secret is read again every keysEvery (a
// rotated key reaches the next mount), and at once when the class changes or its file system
// stops answering.
type keysRead struct {
	class string
	at    time.Time
}

const keysEvery = 5 * time.Minute

// StorageReport is what a worker says on its Host about its storage drivers: the classes it mounts
// (status.mountClasses) and, per JuiceFS class it doesn't, why (the StorageReady condition).
type StorageReport struct {
	Classes  []string
	NotReady map[string]string
}

// Report is this worker's StorageReport now.
func (s *Storage) Report() StorageReport {
	if s == nil {
		return StorageReport{}
	}
	return StorageReport{Classes: s.MountClasses(), NotReady: s.NotReady()}
}

// condition sets StorageReady: True when the driver mounts every JuiceFS class, False naming each
// class it doesn't and why; none at all while there is no JuiceFS class.
func (r StorageReport) condition(conds *[]meta.Condition, clk clock.Clock) {
	now := time.Now()
	if clk != nil {
		now = clk.Now()
	}
	if len(r.Classes) == 0 && len(r.NotReady) == 0 {
		*conds = slices.DeleteFunc(*conds, func(c meta.Condition) bool { return c.Type == CondStorageReady })
		return
	}
	if len(r.NotReady) == 0 {
		meta.SetCondition(conds, meta.Condition{Type: CondStorageReady, Status: meta.ConditionTrue, Reason: "ClassesReady",
			Message: "mounts " + strings.Join(r.Classes, ", ")}, now.UTC())
		return
	}
	names := make([]string, 0, len(r.NotReady))
	for n := range r.NotReady {
		names = append(names, n)
	}
	sort.Strings(names)
	var parts []string
	for _, n := range names {
		parts = append(parts, "class "+n+": "+r.NotReady[n])
	}
	meta.SetCondition(conds, meta.Condition{Type: CondStorageReady, Status: meta.ConditionFalse, Reason: "ClassNotReady",
		Message: strings.Join(parts, "; ") + " (silos with its volumes aren't placed here until it is)"}, now.UTC())
}

// CondStorageReady is the Host condition about the worker's storage drivers.
const CondStorageReady = "StorageReady"
