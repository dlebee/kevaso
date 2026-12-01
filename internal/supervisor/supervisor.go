// Package supervisor runs the providers' sides on a host (tools-and-extensions, "Interfaces,
// drivers and providers"). For each Provider whose side this host should run, kevasod fetches the
// side's binary for its OS and CPU, checks its sha256 (a mismatch is refused, and said in the
// Provider's status), writes its config and (controller side only) its secret, and runs it as a
// hardened systemd unit (Unit). When the Provider changes, the unit follows; when it goes, or the
// host stops being picked, the unit and its files go. Each host writes its own entries of the
// Provider's status: the phase, and the interfaces that registered.
//
// Which host runs what:
//   - the node side: every worker its hostSelector picks;
//   - the controller side, placed on workers (the default): the first placement.copies (default 1)
//     ready workers by name that its selectors pick; the leader reaches it through the worker's
//     tunnel;
//   - placed on systemNodes: every system node, the leader using its own.
package supervisor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// Cache is what the supervisor reads Providers and Hosts from (an informer).
type Cache interface {
	List() []meta.Object
	AddHandler(func(informer.Key))
	Synced() bool
}

// Supervisor runs this host's provider sides.
type Supervisor struct {
	Client    *client.Client
	Host      string // this host's name
	Worker    bool   // it runs silos (node sides; controller sides placed on workers)
	System    bool   // it is a system node (controller sides placed on systemNodes)
	Providers Cache
	Hosts     Cache
	// Registered says which interfaces of provider's side registered on this host, at which
	// version (nil: none yet). kevasod's registries answer it.
	Registered func(provider, side string) map[string]string
	// Secret reads a Secret of kevaso-system (default: through Client).
	Secret func(ctx context.Context, name string) (map[string][]byte, error)
	// Fetch gets a source URL (default: HTTP GET, 10 minutes at most).
	Fetch func(ctx context.Context, url string) (io.ReadCloser, error)
	// Systemctl runs systemctl with args (default: the host's).
	Systemctl func(ctx context.Context, args ...string) error
	Root      string // prefix of every path it writes (tests); "" is /
	OS, Arch  string // default this binary's
	Every     time.Duration
	Log       func(string, ...any)

	mu        sync.Mutex
	installed map[string]string    // unit name → the state it was started with
	started   map[string]time.Time // unit name → when this process last (re)started it
	kick      chan struct{}
}

func (s *Supervisor) logf(f string, a ...any) {
	if s.Log != nil {
		s.Log(f, a...)
	}
}

func (s *Supervisor) path(p string) string { return filepath.Join(s.Root, p) }

// Run reconciles until ctx ends: at once, whenever a Provider or Host changes, and every Every.
func (s *Supervisor) Run(ctx context.Context) {
	every := s.Every
	if every <= 0 {
		every = 10 * time.Second
	}
	s.mu.Lock()
	s.kick = make(chan struct{}, 1)
	s.mu.Unlock()
	poke := func(informer.Key) {
		select {
		case s.kick <- struct{}{}:
		default:
		}
	}
	s.Providers.AddHandler(poke)
	if s.Hosts != nil {
		s.Hosts.AddHandler(poke)
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if s.Providers.Synced() {
			s.Reconcile(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

// Reconcile looks once.
func (s *Supervisor) Reconcile(ctx context.Context) {
	want := map[string]bool{}
	daemons := map[string]*v1.HostDaemon{}
	for _, o := range s.Providers.List() {
		p, ok := o.(*v1.Provider)
		if !ok {
			continue
		}
		for _, side := range []string{v1.SideNode, v1.SideController} {
			if !s.wants(p, side) {
				continue
			}
			want[UnitName(p.Name, side)] = true
			hd := s.ensure(ctx, p, side)
			daemons[hd.Name] = hd
		}
	}
	s.removeUnwanted(ctx, want)
	s.publish(ctx, daemons)
}

// wants reports whether this host runs p's side.
func (s *Supervisor) wants(p *v1.Provider, side string) bool {
	sd := p.Side(side)
	if sd == nil || p.DeletionTimestamp != nil {
		return false
	}
	switch side {
	case v1.SideNode:
		return s.Worker && selects(sd.HostSelector, s.labels(s.Host))
	case v1.SideController:
		if sd.PlacedOn() == v1.PlacementSystemNodes {
			return s.System && selects(sd.HostSelector, s.labels(s.Host))
		}
		if !s.Worker {
			return false
		}
		for _, h := range ControllerHosts(p, s.hosts()) {
			if h == s.Host {
				return true
			}
		}
	}
	return false
}

func (s *Supervisor) hosts() []*v1.Host {
	if s.Hosts == nil {
		return nil
	}
	var out []*v1.Host
	for _, o := range s.Hosts.List() {
		if h, ok := o.(*v1.Host); ok {
			out = append(out, h)
		}
	}
	return out
}

func (s *Supervisor) labels(host string) map[string]string {
	for _, h := range s.hosts() {
		if h.Name == host {
			return v1.HostLabels(h)
		}
	}
	return map[string]string{}
}

// ControllerHosts are the workers that run p's controller side when it is placed on workers: the
// first placement.copies (default 1) ready workers, by name, that its selectors pick. Every host
// works it out the same from the Hosts, so no one has to hand out the places.
func ControllerHosts(p *v1.Provider, hosts []*v1.Host) []string {
	cs := p.Spec.ControllerSide
	if cs == nil || cs.PlacedOn() != v1.PlacementWorkers {
		return nil
	}
	copies := 1
	var placeSel map[string]string
	if cs.Placement != nil {
		placeSel = cs.Placement.HostSelector
		if cs.Placement.Copies > 0 {
			copies = cs.Placement.Copies
		}
	}
	var names []string
	for _, h := range hosts {
		if h.Spec.Components.Worker == nil || h.DeletionTimestamp != nil {
			continue
		}
		if r := meta.FindCondition(h.Status.Conditions, "Ready"); r == nil || r.Status != meta.ConditionTrue {
			continue
		}
		l := v1.HostLabels(h)
		if selects(cs.HostSelector, l) && selects(placeSel, l) {
			names = append(names, h.Name)
		}
	}
	sort.Strings(names)
	if len(names) > copies {
		names = names[:copies]
	}
	return names
}

func selects(sel, labels map[string]string) bool {
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// ensure runs p's side here, and says how it is: its HostDaemon as this host writes it.
func (s *Supervisor) ensure(ctx context.Context, p *v1.Provider, side string) *v1.HostDaemon {
	hd := NewHostDaemon(p, side, s.Host)
	st := &hd.Status
	fail := func(state, reason, f string, a ...any) *v1.HostDaemon {
		st.State, st.Reason, st.Message = state, reason, fmt.Sprintf(f, a...)
		return hd
	}
	goos, arch := s.OS, s.Arch
	if goos == "" {
		goos, arch = runtime.GOOS, runtime.GOARCH
	}
	src, ok := p.Side(side).Source(goos, arch)
	if !ok {
		return fail(v1.HostDaemonRefused, "NoSource", "no %s side for %s/%s in its sources", side, goos, arch)
	}
	hd.Spec.SHA256, hd.Spec.Source = src.SHA256, src.URL
	if rt := p.Side(side).Runtime; rt != v1.RuntimeProcess {
		return fail(v1.HostDaemonRefused, "Runtime", "%s", runtimeRefusal(rt))
	}
	bin := Binary(p.Name, side, src.SHA256)
	if err := s.fetch(ctx, src, s.path(bin)); err != nil {
		var bad *shaMismatch
		if errors.As(err, &bad) {
			return fail(v1.HostDaemonRefused, "ShaMismatch", "%v", err)
		}
		return fail(v1.HostDaemonFetching, "FetchFailed", "%v", err)
	}
	st.ObservedSHA256 = src.SHA256 // fetch checked it: the file is named by it
	cfg, err := json.Marshal(p.Spec.Config)
	if err != nil {
		return fail(v1.HostDaemonFailed, "Config", "config: %v", err)
	}
	if p.Spec.Config == nil {
		cfg = []byte("{}")
	}
	if err := writeFile(s.path(ConfigFile(p.Name)), cfg, 0o600); err != nil {
		return fail(v1.HostDaemonFailed, "Config", "config: %v", err)
	}
	var keys []string
	sum := sha256.New()
	sum.Write(cfg)
	if side == v1.SideController && p.Spec.SecretRef != nil && p.Spec.SecretRef.Name != "" {
		data, err := s.secret(ctx, p.Spec.SecretRef.Name)
		if err != nil {
			return fail(v1.HostDaemonFailed, "Secret", "secret %s: %v", p.Spec.SecretRef.Name, err)
		}
		if keys, err = s.writeSecret(p.Name, data, sum); err != nil {
			return fail(v1.HostDaemonFailed, "Secret", "secret %s: %v", p.Spec.SecretRef.Name, err)
		}
	}
	for _, w := range p.Side(side).Needs.WritePaths {
		if _, _, ok := systemdDir(w); ok {
			continue // systemd makes those itself
		}
		if err := writeFolder(s.path(w)); err != nil {
			return fail(v1.HostDaemonFailed, "WritePath", "write path: %v", err)
		}
	}
	unit, err := Unit(p, side, bin, keys)
	if err != nil {
		return fail(v1.HostDaemonRefused, "Needs", "%v", err)
	}
	sum.Write([]byte(unit))
	state := hex.EncodeToString(sum.Sum(nil))
	name := UnitName(p.Name, side)
	s.mu.Lock()
	if s.installed == nil {
		s.installed = map[string]string{}
	}
	same := s.installed[name] == state
	s.mu.Unlock()
	if !same {
		// The config and secret are part of the state: a rotated secret restarts the side.
		body := unit + "# kevaso-provider-state " + state + "\n"
		old, _ := os.ReadFile(s.path(filepath.Join(UnitDir, name)))
		if !bytes.Equal(old, []byte(body)) {
			if err := writeFile(s.path(filepath.Join(UnitDir, name)), []byte(body), 0o644); err != nil {
				return fail(v1.HostDaemonFailed, "UnitFailed", "unit: %v", err)
			}
			if err := s.systemctl(ctx, "daemon-reload"); err != nil {
				return fail(v1.HostDaemonFailed, "UnitFailed", "%v", err)
			}
			if err := s.systemctl(ctx, "enable", name); err != nil {
				return fail(v1.HostDaemonFailed, "UnitFailed", "%v", err)
			}
			if err := s.systemctl(ctx, "restart", name); err != nil {
				return fail(v1.HostDaemonFailed, "UnitFailed", "%v", err)
			}
			s.logf("provider %s %s: %s side started (%s)", p.Name, p.Spec.Version, side, src.URL)
			s.mu.Lock()
			if s.started == nil {
				s.started = map[string]time.Time{}
			}
			s.started[name] = time.Now().UTC().Truncate(time.Second)
			s.mu.Unlock()
		}
		s.mu.Lock()
		s.installed[name] = state
		s.mu.Unlock()
	}
	s.mu.Lock()
	if t, ok := s.started[name]; ok {
		st.LastStart = &t
	}
	s.mu.Unlock()
	if s.Registered != nil {
		if d := s.Registered(p.Name, side); len(d) > 0 {
			st.State, st.Drivers = v1.HostDaemonRunning, d
			return hd
		}
	}
	st.State, st.Reason = v1.HostDaemonStarting, "NotRegistered"
	st.Message = "started: its interfaces haven't registered yet"
	if side == v1.SideController && p.Spec.ControllerSide.PlacedOn() == v1.PlacementWorkers {
		st.Message = "started: the leader registers it through this host's tunnel"
	}
	return hd
}

// runtimeRefusal says why a side can't run in runtime rt on this kevasod (only process does).
func runtimeRefusal(rt string) string {
	if rt == v1.RuntimeOpenShell {
		return "runtime openshell isn't supported yet: an OpenShell sandbox can't serve the unix socket kevasod dials " +
			"(it forwards TCP only), has no /dev/fuse or mount rights and shares no mount with the host, and keeps its " +
			"audit log in memory or a tmpfs. Use runtime: process"
	}
	return fmt.Sprintf("runtime %q: provider sides run as %s (or, later, %s)", rt, v1.RuntimeProcess, v1.RuntimeOpenShell)
}

// NewHostDaemon is the HostDaemon of p's side on host, with its spec and labels and owned by p.
func NewHostDaemon(p *v1.Provider, side, host string) *v1.HostDaemon {
	hd := &v1.HostDaemon{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "HostDaemon"},
		ObjectMeta: meta.ObjectMeta{Name: v1.HostDaemonName(p.Name, side, host),
			OwnerReferences: []meta.OwnerReference{{APIVersion: v1.APIVersion, Kind: "Provider", Name: p.Name, UID: p.UID, Controller: true}}},
		Spec: v1.HostDaemonSpec{Provider: p.Name, Side: side, Host: host, Version: p.Spec.Version}}
	hd.Labels = v1.HostDaemonLabels(hd)
	if sd := p.Side(side); sd != nil {
		hd.Spec.Runtime = sd.Runtime
	}
	return hd
}

// shaMismatch: the source isn't the binary the Provider names.
type shaMismatch struct{ url, got, want string }

func (e *shaMismatch) Error() string {
	return fmt.Sprintf("%s has sha256 %s, but the Provider says %s: refused (is the url or the sha256 wrong?)", e.url, e.got, e.want)
}

// fetch puts the source's binary at dst once: it is named by its sha256, so a file already there
// is that binary.
func (s *Supervisor) fetch(ctx context.Context, src v1.ProviderSource, dst string) error {
	if fi, err := os.Stat(dst); err == nil && fi.Mode().IsRegular() {
		return nil
	}
	get := s.Fetch
	if get == nil {
		get = httpGet
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	// A side that isn't root execs its binary as a dynamic user: the provider's folder and BinDir
	// must be traversable whatever made them (an older kevasod, a umask).
	for _, d := range []string{filepath.Dir(filepath.Dir(dst)), filepath.Dir(dst)} {
		if err := os.Chmod(d, 0o755); err != nil {
			return err
		}
	}
	body, err := get(ctx, src.URL)
	if err != nil {
		return fmt.Errorf("fetching %s: %w", src.URL, err)
	}
	defer func() { _ = body.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".fetch-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), body); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fetching %s: %w", src.URL, err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != src.SHA256 {
		return &shaMismatch{url: src.URL, got: got, want: src.SHA256}
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func httpGet(ctx context.Context, url string) (io.ReadCloser, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	return struct {
		io.Reader
		io.Closer
	}{resp.Body, closer(func() error { defer cancel(); return resp.Body.Close() })}, nil
}

type closer func() error

func (c closer) Close() error { return c() }

func (s *Supervisor) secret(ctx context.Context, name string) (map[string][]byte, error) {
	if s.Secret != nil {
		return s.Secret(ctx, name)
	}
	p, err := client.Path("Secret", v1.SystemNamespace, name)
	if err != nil {
		return nil, err
	}
	var v client.SecretValue
	if err := s.Client.Call(ctx, http.MethodGet, p+"/value?key="+v1.AllKeys, nil, &v); err != nil {
		return nil, err
	}
	return v.Data, nil
}

// writeSecret puts each key in SecretDir (root's, 0600), removes keys no longer there, and returns
// the keys; their values go into sum.
func (s *Supervisor) writeSecret(name string, data map[string][]byte, sum io.Writer) ([]string, error) {
	dir := s.path(SecretDir(name))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var keys []string
	for k := range data {
		if !credKey.MatchString(k) || k == "config" {
			return nil, fmt.Errorf("key %q can't be a credential's name (letters, digits, . _ -; not config)", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := writeFile(filepath.Join(dir, k), data[k], 0o600); err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(sum, "%s=%x;", k, sha256.Sum256(data[k]))
	}
	have, _ := os.ReadDir(dir)
	for _, e := range have {
		if _, ok := data[e.Name()]; !ok {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return keys, nil
}

// removeUnwanted stops and removes the provider units this host has that it shouldn't run, and
// each provider's files once neither of its sides is left.
func (s *Supervisor) removeUnwanted(ctx context.Context, want map[string]bool) {
	units, _ := filepath.Glob(s.path(filepath.Join(UnitDir, "kevaso-provider-*.service")))
	left := map[string]bool{}
	for u := range want {
		left[providerOfUnit(u)] = true
	}
	for _, u := range units {
		name := filepath.Base(u)
		if want[name] {
			continue
		}
		if err := s.systemctl(ctx, "disable", "--now", name); err != nil {
			s.logf("provider unit %s: %v", name, err)
			continue
		}
		_ = os.Remove(u)
		_ = s.systemctl(ctx, "daemon-reload")
		s.mu.Lock()
		delete(s.installed, name)
		s.mu.Unlock()
		s.logf("provider unit %s stopped and removed", name)
	}
	for _, d := range []string{EtcDir, BinDir} {
		dirs, _ := os.ReadDir(s.path(d))
		for _, e := range dirs {
			if e.IsDir() && !left[e.Name()] {
				_ = os.RemoveAll(s.path(filepath.Join(d, e.Name())))
			}
		}
	}
}

// providerOfUnit is the provider of a unit name kevaso-provider-NAME-SIDE.service.
func providerOfUnit(u string) string {
	n := strings.TrimSuffix(strings.TrimPrefix(u, "kevaso-provider-"), ".service")
	for _, side := range []string{"-" + v1.SideNode, "-" + v1.SideController} {
		if strings.HasSuffix(n, side) {
			return strings.TrimSuffix(n, side)
		}
	}
	return n
}

func (s *Supervisor) systemctl(ctx context.Context, args ...string) error {
	if s.Systemctl != nil {
		return s.Systemctl(ctx, args...)
	}
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// publish makes this host's HostDaemons say what it runs: it creates and updates those of want
// (each only when it changed: a write wakes every watcher), keeping the active flag the leader
// wrote, and deletes the ones of sides it no longer runs.
func (s *Supervisor) publish(ctx context.Context, want map[string]*v1.HostDaemon) {
	if s.Client == nil {
		return
	}
	list, err := s.Client.List(ctx, "HostDaemon", "")
	if err != nil {
		s.logf("host daemons: %v", err)
		return
	}
	have := map[string]*v1.HostDaemon{}
	for _, raw := range list.Items {
		var hd v1.HostDaemon
		if json.Unmarshal(raw, &hd) == nil && hd.Spec.Host == s.Host {
			have[hd.Name] = &hd
		}
	}
	for name, w := range want {
		cur, ok := have[name]
		switch {
		case !ok:
			st := w.Status
			if err := s.Client.Create(ctx, w); err != nil && !client.IsAlreadyExists(err) {
				s.logf("host daemon %s: %v", name, err)
				continue
			}
			w.Status = st
			if err := s.Client.UpdateStatus(ctx, w); err != nil {
				s.logf("host daemon %s: status: %v", name, err)
			}
			continue
		case !reflect.DeepEqual(cur.Spec, w.Spec) || !reflect.DeepEqual(cur.Labels, w.Labels) || !reflect.DeepEqual(cur.OwnerReferences, w.OwnerReferences):
			cur.Spec, cur.Labels, cur.OwnerReferences = w.Spec, w.Labels, w.OwnerReferences
			if err := s.Client.Update(ctx, cur); err != nil {
				s.logf("host daemon %s: %v", name, err)
				continue
			}
		}
		next := w.Status
		next.Active = cur.Status.Active // the leader's
		if next.LastStart == nil {
			next.LastStart = cur.Status.LastStart // started before this kevasod did
		}
		if SameStatus(cur.Status, next) {
			continue // writing it again would wake every watcher, which would look again
		}
		cur.Status = next
		if err := s.Client.UpdateStatus(ctx, cur); err != nil && !client.IsConflict(err) {
			s.logf("host daemon %s: status: %v", name, err)
		}
	}
	for name := range have {
		if _, ok := want[name]; !ok {
			if err := s.Client.Delete(ctx, "HostDaemon", "", name); err != nil && !client.IsNotFound(err) {
				s.logf("host daemon %s: %v", name, err)
			}
		}
	}
}

func writeFile(p string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if old, err := os.ReadFile(p); err == nil && bytes.Equal(old, b) {
		return os.Chmod(p, mode)
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// writeFolder makes sure p is a real folder before a unit is granted it: no part of it a symlink
// (systemd would grant where it points), not something else; made 0700 only when missing.
func writeFolder(p string) error {
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(p), "/"), "/")
	cur := "/"
	for _, c := range parts {
		cur = filepath.Join(cur, c)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink: refusing to grant it", cur)
		}
	}
	fi, err := os.Stat(p)
	switch {
	case err == nil && !fi.IsDir():
		return fmt.Errorf("%s is not a folder: refusing to grant it", p)
	case err == nil:
		return nil
	}
	return os.MkdirAll(p, 0o700)
}

// SameStatus reports whether two HostDaemon statuses say the same (nil and empty alike).
func SameStatus(a, b v1.HostDaemonStatus) bool {
	if len(a.Drivers) == 0 && len(b.Drivers) == 0 {
		a.Drivers, b.Drivers = nil, nil
	}
	if a.LastStart != nil && b.LastStart != nil && a.LastStart.Equal(*b.LastStart) {
		a.LastStart = b.LastStart
	}
	return reflect.DeepEqual(a, b)
}
