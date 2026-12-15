// Package providers is core's registry of providers' driver sides (tools-and-extensions,
// "Interfaces, drivers and providers"; brainstorm §6, registration copied from the kubelet's provider
// watcher). A side puts its socket in driver.Dir/PROVIDER/{controller,node}.sock; the registry
// connects, asks GetInfo (which interfaces, which versions) and each interface's own GetInfo
// (classes, networking, DNS names), answers NotifyRegistrationStatus, and from then on routes
// load-balancer classes, storage classes and DNS names to the side that serves them. A controller
// side that runs on a worker is reached through that worker's tunnel (Remote). A side that stops
// answering keeps its last answer for Hold, ten minutes by default (K-040), unless another copy of
// the same provider answers: then that one is used at once.
package plugins

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/klbi"
	"kevaso.com/core/sdk/ksi"
)

// Provider is one registered provider side.
type Plugin struct {
	Info Info
	Conn Conn
}

// Away says since when the side hasn't answered the registry, and why (zero: it answers).
func (p *Plugin) Away() (since time.Time, why string) {
	c := p.Conn
	if b, ok := c.(*bound); ok {
		c = b.Conn
	}
	if g, ok := c.(*guarded); ok {
		return g.away()
	}
	return time.Time{}, ""
}

// DefaultHold is how long a side that stops answering keeps what it serves (K-040).
const DefaultHold = 10 * time.Minute

// Remote is a provider's controller side on a worker, reached through the worker's tunnel.
type Remote struct {
	Provider string
	Host     string
	Conn     Conn // DialThrough: kept by the caller across scans
}

// Registry is the registered sides.
type Registry struct {
	Dir      string        // default driver.Dir
	Socket   string        // the socket's name in Dir/PROVIDER (default driver.ControllerSocket)
	Every    time.Duration // how often to look (default 2s)
	Log      func(string, ...any)
	OnChange func() // after a side is added or removed
	// Limits bound every call to a registered side (deadlines, calls in flight); zero: defaults.
	Limits Limits
	// Hold is how long a side that stops answering keeps its last answer before it is dropped
	// (default DefaultHold).
	Hold time.Duration
	// Remote lists the controller sides on workers (the providers whose controllerSide is placed
	// on workers); nil: none.
	Remote func() []Remote
	// DevicePrefixes are where a provider's attached devices may be (its Provider's
	// spec.devicePrefixes, K-038); nil: not checked (tests).
	DevicePrefixes func(provider string) (prefixes []string, ok bool)
	// StorageClasses are the cluster's StorageClasses (a silo's volume names one); nil: a silo's
	// class is the driver's own name (tests).
	StorageClasses func() []*v1.StorageClass
	// LocalClass is the local class's object, if any (it sets only its reclaimPolicy); nil: none.
	LocalClass func() *v1.StorageClass
	// Secret reads a Secret in kevaso-system that a StorageClass names (its keys and values), for
	// the storage calls of that class; nil: none can be read.
	Secret func(ctx context.Context, name string) (map[string][]byte, error)

	mu      sync.RWMutex
	plugins map[string]*Plugin // by provider name
	keys    map[string]string  // key (socket path, or relay:HOST/PROVIDER) → provider name it serves
	standby map[string]Conn    // key → a further copy of an already registered provider
	refused map[string]string  // key → why it isn't registered (said once)
}

// Add registers a side directly (built-in drivers, tests).
func (r *Registry) Add(ctx context.Context, c Conn) error {
	info, err := c.Info(ctx)
	if err != nil {
		return err
	}
	if why := r.claimed(info, ""); why != "" {
		return fmt.Errorf("provider %s %s refused: %s", info.Name, info.Version, why)
	}
	r.put(&Plugin{Info: info, Conn: c}, "")
	return nil
}

// claimed says why a side answering info at key ("": in core's process) may not register, or ""
// (K-042): a socket answers under the name of its folder (its Provider's name); and no class
// (load-balancer and storage drivers share their names) or DNS name is served by two providers.
// The one registered first keeps it.
func (r *Registry) claimed(info Info, key string) string {
	if folder := providerOf(key); folder != "" && info.Name != folder {
		return fmt.Sprintf("it answers as provider %s, but its socket is %s's: a side answers under its Provider's name", info.Name, folder)
	}
	if err := info.Networking.Check(); err != nil {
		return "it declares networking Kevaso can't check (" + strings.ReplaceAll(err.Error(), "\n", "; ") + "): fix the driver (its conformance tests fail too)"
	}
	type claim struct{ what, kind string }
	mine := map[string]claim{}
	for _, c := range info.LoadBalancers {
		mine["class "+c.Name] = claim{"load-balancer class " + c.Name, "a load-balancer class"}
	}
	for _, c := range info.Storage {
		mine["class "+c.Name] = claim{"storage driver " + c.Name, "a storage driver"}
	}
	for _, d := range info.DNS {
		mine["dns "+d] = claim{"dns provider " + d, "a dns provider"}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	var why []string
	for name, p := range r.plugins {
		if name == info.Name {
			continue // itself (restarted, or another copy)
		}
		theirs := map[string]string{}
		for _, c := range p.Info.LoadBalancers {
			theirs["class "+c.Name] = "a load-balancer class"
		}
		for _, c := range p.Info.Storage {
			theirs["class "+c.Name] = "a storage driver"
		}
		for _, d := range p.Info.DNS {
			theirs["dns "+d] = "a dns provider"
		}
		for k, c := range mine {
			kind, ok := theirs[k]
			if !ok {
				continue
			}
			w := fmt.Sprintf("%s: provider %s serves it already", c.what, name)
			if kind != c.kind {
				w += " (" + kind + ")"
			}
			why = append(why, w)
		}
	}
	if len(why) == 0 {
		return ""
	}
	sort.Strings(why)
	return strings.Join(why, "; ") + ": remove one of the two Providers, or give the class another name"
}

// providerOf is the provider a key is for: its socket's folder, or a relay's provider.
func providerOf(key string) string {
	switch {
	case key == "":
		return ""
	case strings.HasPrefix(key, "relay:"):
		_, p, _ := strings.Cut(strings.TrimPrefix(key, "relay:"), "/")
		return p
	}
	return filepath.Base(filepath.Dir(key))
}

func (r *Registry) put(p *Plugin, key string) {
	g := guard(p.Info.Name, p.Conn, r.Limits)
	if r.DevicePrefixes != nil {
		name := p.Info.Name
		g.setPrefixes(func() ([]string, bool) { return r.DevicePrefixes(name) })
	}
	p.Conn = g
	r.mu.Lock()
	if r.plugins == nil {
		r.plugins, r.keys = map[string]*Plugin{}, map[string]string{}
	}
	for k, n := range r.keys { // one key per provider: a copy taking over replaces the old one's
		if n == p.Info.Name && k != key {
			delete(r.keys, k)
		}
	}
	r.plugins[p.Info.Name] = p
	if key != "" {
		r.keys[key] = p.Info.Name
	}
	r.mu.Unlock()
	r.logf("provider %s %s registered (%s)", p.Info.Name, p.Info.Version, describe(p.Info))
	if r.OnChange != nil {
		r.OnChange()
	}
}

func (r *Registry) drop(key string) {
	r.mu.Lock()
	name, ok := r.keys[key]
	var p *Plugin
	if ok {
		p = r.plugins[name]
		delete(r.keys, key)
		delete(r.plugins, name)
	}
	r.mu.Unlock()
	if p != nil && !strings.HasPrefix(key, "relay:") {
		closeConn(p.Conn)
	}
	if ok {
		r.logf("provider %s gone (%s)", name, key)
		if r.OnChange != nil {
			r.OnChange()
		}
	}
}

func (r *Registry) logf(f string, a ...any) {
	if r.Log != nil {
		r.Log(f, a...)
	}
}

func describe(i Info) string {
	var parts []string
	for _, c := range i.LoadBalancers {
		parts = append(parts, "load balancer "+c.Name)
	}
	for _, c := range i.Storage {
		parts = append(parts, "storage "+c.Name)
	}
	for _, d := range i.DNS {
		parts = append(parts, "dns "+d)
	}
	if i.Hosts {
		parts = append(parts, "hosts")
	}
	if i.Serves(driver.KAINode) {
		parts = append(parts, "announce")
	}
	if n := i.Networking; n != nil {
		var can []string
		if n.ProviderIPs {
			can = append(can, "provider IPs")
		}
		if n.ProviderIPv6 {
			can = append(can, "provider IPv6 IPs")
		}
		if n.LoadBalancers {
			can = append(can, "load balancers")
		}
		reach := n.Reach
		if reach == "" {
			reach = klbi.FollowsRegion
		}
		parts = append(parts, fmt.Sprintf("networking: %s, %d annotations", strings.Join(append(can, "reach "+reach), ", "), len(n.Annotations)))
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, ", ")
}

// Run watches the socket folder (and the remote sides) until ctx ends.
func (r *Registry) Run(ctx context.Context) {
	dir, every := r.Dir, r.Every
	if dir == "" {
		dir = driver.Dir
	}
	if every <= 0 {
		every = 2 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		r.scan(ctx, dir)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Scan looks once (tests).
func (r *Registry) Scan(ctx context.Context) {
	dir := r.Dir
	if dir == "" {
		dir = driver.Dir
	}
	r.scan(ctx, dir)
}

// candidate is one side the scan found.
type candidate struct {
	key  string
	conn Conn // nil: dial the socket
}

func (r *Registry) scan(ctx context.Context, dir string) {
	name := r.Socket
	if name == "" {
		name = driver.ControllerSocket
	}
	found, _ := filepath.Glob(filepath.Join(dir, "*", name))
	var all []candidate
	for _, sock := range found {
		all = append(all, candidate{key: sock})
	}
	if r.Remote != nil {
		rs := r.Remote()
		sort.Slice(rs, func(i, j int) bool { return rs[i].Host < rs[j].Host })
		for _, rm := range rs {
			all = append(all, candidate{key: "relay:" + rm.Host + "/" + rm.Provider, conn: rm.Conn})
		}
	}
	seen := map[string]bool{}
	for _, cand := range all {
		seen[cand.key] = true
		r.look(ctx, cand)
	}
	r.mu.Lock()
	for k := range r.refused {
		if !seen[k] {
			delete(r.refused, k) // gone: say it again if it comes back refused
		}
	}
	for k := range r.standby {
		if !seen[k] {
			delete(r.standby, k)
		}
	}
	gone := map[string]*Plugin{}
	for k, n := range r.keys {
		if !seen[k] {
			gone[k] = r.plugins[n]
		}
	}
	r.mu.Unlock()
	for k, p := range gone {
		r.missed(k, p, "its socket is gone")
	}
}

// look registers, keeps or refreshes one side.
func (r *Registry) look(ctx context.Context, cand candidate) {
	r.mu.RLock()
	var cur *Plugin
	if n, ok := r.keys[cand.key]; ok {
		cur = r.plugins[n]
	}
	sb := r.standby[cand.key]
	r.mu.RUnlock()
	// A known side keeps its connection (gRPC reconnects by itself after a restart); a new one gets
	// one, closed again unless it registers.
	var c Conn
	switch {
	case cur != nil:
		c = cur.Conn
	case sb != nil:
		c = sb
	case cand.conn != nil:
		c = cand.conn
	default:
		c = Dial(cand.key)
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if cur != nil {
		info, err := c.Info(cctx)
		if err != nil {
			r.missed(cand.key, cur, err.Error())
			return
		}
		r.answered(cur)
		if !reflect.DeepEqual(cur.Info, info) { // restarted as something else: register again
			r.drop(cand.key)
			r.look(ctx, cand)
		}
		return
	}
	s, ok := unwrap(c).(*side)
	if !ok {
		return
	}
	info, err := s.register(cctx, func(i Info) string { return r.claimed(i, cand.key) })
	if err != nil {
		if strings.HasPrefix(err.Error(), "refused: ") {
			r.refuse(cand.key, fmt.Sprintf("provider %s %s at %s refused: %s", info.Name, info.Version, cand.key, strings.TrimPrefix(err.Error(), "refused: ")))
		}
		if cand.conn == nil && sb == nil {
			closeConn(c) // not up yet, or refused
		}
		return
	}
	r.refuse(cand.key, "")
	r.mu.Lock()
	active, have := r.plugins[info.Name]
	if have {
		if r.standby == nil {
			r.standby = map[string]Conn{}
		}
		r.standby[cand.key] = c
	}
	r.mu.Unlock()
	if have {
		if since, _ := active.Away(); !since.IsZero() { // the active copy is away: this one takes over
			r.logf("provider %s: the copy at %s takes over (the active one isn't answering)", info.Name, cand.key)
			r.mu.Lock()
			delete(r.standby, cand.key)
			r.mu.Unlock()
			r.put(&Plugin{Info: info, Conn: c}, cand.key)
		}
		return
	}
	r.put(&Plugin{Info: info, Conn: c}, cand.key)
}

func unwrap(c Conn) Conn {
	if g, ok := c.(*guarded); ok {
		return g.conn
	}
	return c
}

func (r *Registry) hold() time.Duration {
	if r.Hold > 0 {
		return r.Hold
	}
	return DefaultHold
}

// missed: side p at key didn't answer. The first time it is marked away and kept, with what it
// serves; once it has been away for the hold it is dropped. A standby copy that answers takes over
// at the next scan.
func (r *Registry) missed(key string, p *Plugin, why string) {
	g, ok := p.Conn.(*guarded)
	if !ok {
		r.drop(key)
		return
	}
	since, first := g.setAway(why, r.hold())
	switch {
	case first:
		r.logf("provider %s %s not answering (%s): %s; what it serves (%s) is kept until %s, dropped then unless it answers",
			p.Info.Name, p.Info.Version, key, why, describe(p.Info), since.Add(r.hold()).Format(time.RFC3339))
	case time.Since(since) >= r.hold():
		r.drop(key)
		r.logf("provider %s: no answer for %s (%s): dropped", p.Info.Name, r.hold(), why)
	}
}

// answered: a side that was away answers again.
func (r *Registry) answered(p *Plugin) {
	if g, ok := p.Conn.(*guarded); ok {
		if since, was := g.clearAway(); was {
			r.logf("provider %s answering again (after %s)", p.Info.Name, time.Since(since).Round(time.Second))
		}
	}
}

// refuse says why the side at key isn't registered, once per reason ("" forgets it).
func (r *Registry) refuse(key, why string) {
	r.mu.Lock()
	if r.refused == nil {
		r.refused = map[string]string{}
	}
	said := r.refused[key] == why
	if why == "" {
		delete(r.refused, key)
	} else {
		r.refused[key] = why
	}
	r.mu.Unlock()
	if why != "" && !said {
		r.logf("%s", why)
	}
}

// Refused are the sides found but not registered, and why, by key.
func (r *Registry) Refused() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := map[string]string{}
	for k, v := range r.refused {
		out[k] = v
	}
	return out
}

func closeConn(c Conn) {
	if cl, ok := unwrap(c).(interface{ Close() error }); ok {
		_ = cl.Close()
	}
}

// All returns the registered sides, by provider name.
func (r *Registry) All() []*Plugin {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Plugin, 0, len(r.plugins))
	for _, p := range r.plugins {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Info.Name < out[j].Info.Name })
	return out
}

// ServedFrom is where the registered side of provider name is: the worker whose controller side is
// reached through its tunnel (remote), or this process's own socket folder (remote false). ok is
// false when none is registered, or it was added directly (built-in drivers, tests).
func (r *Registry) ServedFrom(name string) (host string, remote, ok bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for k, n := range r.keys {
		if n != name {
			continue
		}
		if rest, isRelay := strings.CutPrefix(k, "relay:"); isRelay {
			h, _, _ := strings.Cut(rest, "/")
			return h, true, true
		}
		return "", false, true
	}
	return "", false, false
}

// Provider is the registered side of provider name.
func (r *Registry) Provider(name string) (*Plugin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.plugins[name]
	return p, ok
}

// LoadBalancer is the side serving a load-balancer class.
func (r *Registry) LoadBalancer(class string) (*Plugin, klbi.Class, bool) {
	for _, p := range r.All() {
		for _, c := range p.Info.LoadBalancers {
			if c.Name == class {
				return p, c, true
			}
		}
	}
	return nil, klbi.Class{}, false
}

// Driver is how a silo's volume class reaches its driver: the provider, the driver's name there,
// the StorageClass's parameters and the name of its secret in kevaso-system ("": none).
type Driver struct {
	Provider   string
	Driver     string
	Parameters v1.ClassParameters // as the class has them: secretRefs, resolved on each call (bound)
}

// Resolve is the driver behind a volume class (a StorageClass's name). Without a StorageClass
// lookup (tests), the class is the driver's own name.
func (r *Registry) Resolve(class string) (Driver, bool) {
	if r == nil {
		return Driver{}, false
	}
	if r.StorageClasses == nil {
		return Driver{Driver: class}, true
	}
	var sc *v1.StorageClass
	for _, c := range r.StorageClasses() {
		if c.Name == class {
			sc = c
		}
	}
	if sc == nil {
		return Driver{}, false
	}
	return Driver{Provider: sc.Spec.Provider, Driver: sc.Spec.Driver, Parameters: sc.Spec.Parameters}, true
}

// Reclaim is class's reclaimPolicy, as its StorageClass says: Retain unless Delete (no object
// found, or no lookup at all: Retain, the data is kept where it lives).
func (r *Registry) Reclaim(class string) string {
	if r != nil && class == v1.VolumeLocal && r.LocalClass != nil {
		if sc := r.LocalClass(); sc != nil {
			return sc.Reclaim()
		}
		return v1.ReclaimRetain
	}
	if r == nil || r.StorageClasses == nil {
		return v1.ReclaimRetain
	}
	for _, c := range r.StorageClasses() {
		if c.Name == class {
			return c.Reclaim()
		}
	}
	return v1.ReclaimRetain
}

// Storage is the side serving a volume class (a StorageClass's name), with its driver's class
// (named as the silo names it). Its Conn is bound to the StorageClass: KSI calls name the driver
// and carry the class's parameters and secret.
func (r *Registry) Storage(class string) (*Plugin, ksi.Class, bool) {
	d, ok := r.Resolve(class)
	if !ok {
		return nil, ksi.Class{}, false
	}
	for _, p := range r.All() {
		if d.Provider != "" && p.Info.Name != d.Provider {
			continue
		}
		for _, c := range p.Info.Storage {
			if c.Name == d.Driver {
				c.Name = class // as the silo names it
				return &Plugin{Info: p.Info, Conn: r.bind(p.Conn, d)}, c, true
			}
		}
	}
	return nil, ksi.Class{}, false
}

// VolumeDevicePrefixes are where the devices of class's provider may be (K-038). checked is false
// when there is nothing to check against (no Provider lookup: tests).
func (r *Registry) VolumeDevicePrefixes(class string) (prefixes []string, checked bool, err error) {
	if r == nil || class == "" || r.DevicePrefixes == nil {
		return nil, false, nil
	}
	p, _, ok := r.Storage(class)
	if !ok || p == nil {
		return nil, false, nil
	}
	pfx, ok := r.DevicePrefixes(p.Info.Name)
	return pfx, ok, nil
}

// StorageClassNames are the volume classes a silo may name: the StorageClasses, or without them
// (tests) every registered driver's name.
func (r *Registry) StorageClassNames() []string {
	var out []string
	if r.StorageClasses != nil {
		for _, sc := range r.StorageClasses() {
			out = append(out, sc.Name)
		}
	} else {
		for _, p := range r.All() {
			for _, c := range p.Info.Storage {
				out = append(out, c.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// MountDrivers are the storage drivers the registered node sides mount, as PROVIDER/DRIVER,
// sorted: on a worker's registry, what this host can mount (its Host's status.mountDrivers).
func (r *Registry) MountDrivers() []string {
	var out []string
	for _, p := range r.All() {
		for _, c := range p.Info.Storage {
			if c.Mounted() {
				out = append(out, p.Info.Name+"/"+c.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Announcer is the side announcing addresses of a load-balancer class's provider on this host
// (KAI's node side), if any.
func (r *Registry) Announcer(provider string) (Conn, bool) {
	p, ok := r.Provider(provider)
	if !ok || !p.Info.Serves(driver.KAINode) {
		return nil, false
	}
	return p.Conn, true
}

// DNS is the side serving a DNS provider name.
func (r *Registry) DNS(name string) (*Plugin, bool) {
	for _, p := range r.All() {
		for _, d := range p.Info.DNS {
			if d == name {
				return p, true
			}
		}
	}
	return nil, false
}
