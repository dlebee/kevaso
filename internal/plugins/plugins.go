// Package plugins is the control plane's view of the providers (ADR 0013): what each provider's
// controller declared with LoadBalancerClass and DNSProvider objects, and a connection that asks it
// for things through request objects (LoadBalancer, AddressClaim, DNSRecord) it answers in their
// status. Nothing is called: a provider's controller is a silo that watches its requests. The
// balancer, IP and DNS controllers decide when to ask, as they always did.
package plugins

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/providers"
)

// Conn is what the controllers ask a provider. A provider connection (Requests) answers through
// request objects; tests register fakes.
type Conn interface {
	providers.Plugin
	providers.LoadBalancers
	providers.Addresses
	providers.DNS
}

// Plugin is one provider: what it declared, and its connection.
type Plugin struct {
	Info providers.Info
	Conn Conn
}

// Registry is the providers, from their LoadBalancerClass and DNSProvider objects.
type Registry struct {
	Client      *client.Client
	Classes     *informer.Informer // LoadBalancerClass
	DNSServices *informer.Informer // DNSProvider
	Log         func(string, ...any)

	mu       sync.RWMutex
	onChange func()             // after a provider's declarations change
	fixed    map[string]*Plugin // Add's (tests)
	plugins  map[string]*Plugin // by provider name
	key      string
}

// Add registers a provider directly, with its own connection (tests).
func (r *Registry) Add(ctx context.Context, c Conn) error {
	info, err := c.Info(ctx)
	if err != nil {
		return err
	}
	if err := info.Networking.Check(); err != nil {
		return fmt.Errorf("provider %s refused: it declares networking Kevaso can't check (%s)", info.Name, strings.ReplaceAll(err.Error(), "\n", "; "))
	}
	r.mu.Lock()
	if r.fixed == nil {
		r.fixed = map[string]*Plugin{}
	}
	r.fixed[info.Name] = &Plugin{Info: info, Conn: c}
	r.mu.Unlock()
	r.Sync()
	return nil
}

// SetOnChange sets what is called after a provider's declarations change.
func (r *Registry) SetOnChange(f func()) {
	r.mu.Lock()
	r.onChange = f
	r.mu.Unlock()
}

// Run follows the providers' objects until ctx ends. The informers must be running.
func (r *Registry) Run(ctx context.Context) {
	for _, inf := range []*informer.Informer{r.Classes, r.DNSServices} {
		if inf != nil {
			inf.AddHandler(func(informer.Key) { r.Sync() })
		}
	}
	r.Sync()
	<-ctx.Done()
}

// Sync rebuilds the providers from the objects now.
func (r *Registry) Sync() {
	byName := map[string]*providers.Info{}
	info := func(provider string) *providers.Info {
		if i, ok := byName[provider]; ok {
			return i
		}
		i := &providers.Info{Name: provider, Hosts: true, Networking: &providers.Networking{OwnHostsOnly: true}}
		byName[provider] = i
		return i
	}
	if r.Classes != nil {
		for _, o := range r.Classes.List() {
			c := o.(*v1.LoadBalancerClass)
			addClass(info(c.Spec.Provider), c)
		}
	}
	if r.DNSServices != nil {
		for _, o := range r.DNSServices.List() {
			d := o.(*v1.DNSProvider)
			i := info(d.Spec.Provider)
			i.DNS = append(i.DNS, d.Name)
		}
	}
	next := map[string]*Plugin{}
	for name, i := range byName {
		sort.Slice(i.LoadBalancers, func(a, b int) bool { return i.LoadBalancers[a].Name < i.LoadBalancers[b].Name })
		sort.Strings(i.DNS)
		next[name] = &Plugin{Info: *i, Conn: &Requests{Client: r.Client, Provider: name, info: *i}}
	}
	r.mu.Lock()
	for name, p := range r.fixed {
		next[name] = p
	}
	key := describeAll(next)
	changed := key != r.key
	r.plugins, r.key = next, key
	f := r.onChange
	r.mu.Unlock()
	if changed {
		r.logf("providers: %s", key)
		if f != nil {
			f()
		}
	}
}

// addClass adds a LoadBalancerClass to its provider's declarations: the class, and the provider's
// networking as the union of its classes'.
func addClass(i *providers.Info, c *v1.LoadBalancerClass) {
	s := c.Spec
	i.LoadBalancers = append(i.LoadBalancers, providers.Class{Name: c.Name, Description: s.Description, OwnHostsOnly: true,
		Announce: s.Announce, NodePorts: s.NodePorts, FiltersSources: s.FiltersSources, Reserve: s.Reserve, Follows: s.Follows, SendsFrom: s.SendsFrom})
	n := i.Networking
	if s.Reserve {
		n.ProviderIPs = true
	} else {
		n.LoadBalancers = true
	}
	n.ProviderIPv6 = n.ProviderIPv6 || (s.Reserve && s.IPv6)
	if n.NoProviderIPv6 == "" && s.Reserve && !s.IPv6 {
		n.NoProviderIPv6 = s.NoIPv6
	}
	n.FrontWithIP = n.FrontWithIP || s.FrontWithIP
	n.KeepsClientIP = n.KeepsClientIP || s.KeepsClientIP
	n.Reach = widest(n.Reach, s.Follows)
	for _, r := range s.Regions {
		if !slices.Contains(n.Regions, r) {
			n.Regions = append(n.Regions, r)
		}
	}
	sort.Strings(n.Regions)
	for _, a := range s.Annotations {
		if slices.ContainsFunc(n.Annotations, func(x providers.Annotation) bool { return x.Key == a.Key }) {
			continue
		}
		n.Annotations = append(n.Annotations, providers.Annotation{Key: a.Key, Description: a.Description, Type: a.Type, Values: a.Values,
			Pattern: a.Pattern, Min: a.Min, Max: a.Max, On: a.On})
	}
}

// widest is the wider of two reaches (host < region < global; "" is region).
func widest(a, b string) string {
	rank := map[string]int{providers.FollowsHost: 0, "": 1, providers.FollowsRegion: 1, providers.FollowsGlobal: 2}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

func describeAll(m map[string]*Plugin) string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	out := ""
	for _, n := range names {
		if out != "" {
			out += "; "
		}
		out += n + " (" + describe(m[n].Info) + ")"
	}
	if out == "" {
		return "none"
	}
	return out
}

func describe(i providers.Info) string {
	var parts []string
	for _, c := range i.LoadBalancers {
		parts = append(parts, "load balancer "+c.Name)
	}
	for _, d := range i.DNS {
		parts = append(parts, "dns "+d)
	}
	if len(parts) == 0 {
		return "nothing"
	}
	out := parts[0]
	for _, p := range parts[1:] {
		out += ", " + p
	}
	return out
}

func (r *Registry) logf(f string, a ...any) {
	if r.Log != nil {
		r.Log(f, a...)
	}
}

// All returns the providers, by name.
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

// LoadBalancer is the provider serving a load-balancer class.
func (r *Registry) LoadBalancer(class string) (*Plugin, providers.Class, bool) {
	for _, p := range r.All() {
		for _, c := range p.Info.LoadBalancers {
			if c.Name == class {
				return p, c, true
			}
		}
	}
	return nil, providers.Class{}, false
}

// DNS is the provider serving a DNS provider name.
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

// ClassProblems is what admission refuses in a LoadBalancerClass: what its networking declares
// that Kevaso can't check (an annotation's type, values, pattern, bounds), and a follows it
// doesn't know.
func ClassProblems(c *v1.LoadBalancerClass) []string {
	var errs []string
	i := &providers.Info{Name: c.Spec.Provider, Networking: &providers.Networking{}}
	addClass(i, c)
	if err := i.Networking.Check(); err != nil {
		for _, l := range strings.Split(err.Error(), "\n") {
			errs = append(errs, "spec: "+l)
		}
	}
	switch c.Spec.Follows {
	case "", providers.FollowsHost, providers.FollowsRegion, providers.FollowsGlobal:
	default:
		errs = append(errs, "spec.follows must be host, region or global")
	}
	return errs
}
