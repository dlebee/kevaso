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
	installed map[string]string // unit name → the state it was started with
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
	for _, o := range s.Providers.List() {
		p, ok := o.(*v1.Provider)
		if !ok {
			continue
		}
		var mine []v1.ProviderHostStatus
		for _, side := range []string{v1.SideNode, v1.SideController} {
			if !s.wants(p, side) {
				continue
			}
			want[UnitName(p.Name, side)] = true
			st := s.ensure(ctx, p, side)
			mine = append(mine, st)
		}
		s.report(ctx, p, mine)
	}
	s.removeUnwanted(ctx, want)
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

// ensure runs p's side here, and says how it is.
func (s *Supervisor) ensure(ctx context.Context, p *v1.Provider, side string) v1.ProviderHostStatus {
	st := v1.ProviderHostStatus{Host: s.Host, Side: side}
	fail := func(phase, f string, a ...any) v1.ProviderHostStatus {
		st.Phase, st.Message = phase, fmt.Sprintf(f, a...)
		return st
	}
	goos, arch := s.OS, s.Arch
	if goos == "" {
		goos, arch = runtime.GOOS, runtime.GOARCH
	}
	src, ok := p.Side(side).Source(goos, arch)
	if !ok {
		return fail(v1.ProviderRefused, "no %s side for %s/%s in its sources", side, goos, arch)
	}
	bin := Binary(p.Name, side, src.SHA256)
	if err := s.fetch(ctx, src, s.path(bin)); err != nil {
		var bad *shaMismatch
		if errors.As(err, &bad) {
			return fail(v1.ProviderRefused, "%v", err)
		}
		return fail(v1.ProviderFetching, "%v", err)
	}
	cfg, err := json.Marshal(p.Spec.Config)
	if err != nil {
		return fail(v1.ProviderFailed, "config: %v", err)
	}
	if p.Spec.Config == nil {
		cfg = []byte("{}")
	}
	if err := writeFile(s.path(ConfigFile(p.Name)), cfg, 0o600); err != nil {
		return fail(v1.ProviderFailed, "config: %v", err)
	}
	var keys []string
	sum := sha256.New()
	sum.Write(cfg)
	if side == v1.SideController && p.Spec.SecretRef != nil && p.Spec.SecretRef.Name != "" {
		data, err := s.secret(ctx, p.Spec.SecretRef.Name)
		if err != nil {
			return fail(v1.ProviderFailed, "secret %s: %v", p.Spec.SecretRef.Name, err)
		}
		if keys, err = s.writeSecret(p.Name, data, sum); err != nil {
			return fail(v1.ProviderFailed, "secret %s: %v", p.Spec.SecretRef.Name, err)
		}
	}
	for _, w := range p.Side(side).Needs.WritePaths {
		if _, _, ok := systemdDir(w); ok {
			continue // systemd makes those itself
		}
		if err := writeFolder(s.path(w)); err != nil {
			return fail(v1.ProviderFailed, "write path: %v", err)
		}
	}
	unit, err := Unit(p, side, bin, keys)
	if err != nil {
		return fail(v1.ProviderRefused, "%v", err)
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
				return fail(v1.ProviderFailed, "unit: %v", err)
			}
			if err := s.systemctl(ctx, "daemon-reload"); err != nil {
				return fail(v1.ProviderFailed, "%v", err)
			}
			if err := s.systemctl(ctx, "enable", name); err != nil {
				return fail(v1.ProviderFailed, "%v", err)
			}
			if err := s.systemctl(ctx, "restart", name); err != nil {
				return fail(v1.ProviderFailed, "%v", err)
			}
			s.logf("provider %s %s: %s side started (%s)", p.Name, p.Spec.Version, side, src.URL)
		}
		s.mu.Lock()
		s.installed[name] = state
		s.mu.Unlock()
	}
	if s.Registered != nil {
		if d := s.Registered(p.Name, side); len(d) > 0 {
			st.Phase, st.Drivers = v1.ProviderRegistered, d
			return st
		}
	}
	st.Phase = v1.ProviderStarting
	if side == v1.SideController && p.Spec.ControllerSide.PlacedOn() == v1.PlacementWorkers {
		st.Message = "running: the leader registers it through this host's tunnel"
	}
	return st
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

// report writes this host's entries of p's status when they changed: its sides' entries, and none
// for a side it no longer runs.
func (s *Supervisor) report(ctx context.Context, p *v1.Provider, mine []v1.ProviderHostStatus) {
	if s.unchanged(p, mine) {
		return // writing it again would wake every host's supervisor, which would look again
	}
	if s.Client == nil {
		return
	}
	for attempt := 0; attempt < 3; attempt++ {
		var fresh v1.Provider
		if err := s.Client.Get(ctx, "Provider", "", p.Name, &fresh); err != nil {
			s.logf("provider %s status: %v", p.Name, err)
			return
		}
		var hosts []v1.ProviderHostStatus
		active := map[string]bool{}
		for _, h := range fresh.Status.Hosts {
			if h.Host != s.Host {
				hosts = append(hosts, h)
			} else if h.Active {
				active[h.Side] = true
			}
		}
		for _, m := range mine {
			m.Active = active[m.Side] && m.Phase == v1.ProviderRegistered
			hosts = append(hosts, m)
		}
		sort.Slice(hosts, func(i, j int) bool {
			if hosts[i].Host != hosts[j].Host {
				return hosts[i].Host < hosts[j].Host
			}
			return hosts[i].Side < hosts[j].Side
		})
		fresh.Status.Hosts = hosts
		err := s.Client.UpdateStatus(ctx, &fresh)
		if err == nil {
			return
		}
		if !client.IsConflict(err) {
			s.logf("provider %s status: %v", p.Name, err)
			return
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

// Same reports whether two lists of a host's entries say the same (nil and empty alike).
func Same(a, b []v1.ProviderHostStatus) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if len(x.Drivers) == 0 && len(y.Drivers) == 0 {
			x.Drivers, y.Drivers = nil, nil
		}
		if !reflect.DeepEqual(x, y) {
			return false
		}
	}
	return true
}

// unchanged reports whether p's status already has mine as this host's entries.
func (s *Supervisor) unchanged(p *v1.Provider, mine []v1.ProviderHostStatus) bool {
	mine = append([]v1.ProviderHostStatus(nil), mine...)
	sort.Slice(mine, func(i, j int) bool { return mine[i].Side < mine[j].Side }) // as the status keeps them
	var cur []v1.ProviderHostStatus
	for _, h := range p.Status.Hosts {
		if h.Host == s.Host {
			h.Active = false // the control plane's, not ours to compare
			cur = append(cur, h)
		}
	}
	return Same(cur, mine)
}
