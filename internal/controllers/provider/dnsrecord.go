package provider

import (
	"context"
	"errors"
	"fmt"
	"net"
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
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/internal/plugins"
	"kevaso.com/core/sdk/driver"
	"kevaso.com/core/sdk/kdi"
)

// FinalizerDNSRecord keeps a DNSRecord until the record set it published is gone.
const FinalizerDNSRecord = "dns.kevaso.com/record"

// Records publishes each DNSRecord through its DNS provider and deletes what it published when it
// goes (or when its name, type or target's address changes). A record with a target follows it:
// a service's outside address (its load balancer's, or the public IP of the host a HostPort
// service runs on) or an Ingress's, A for IPv4 and AAAA for IPv6. A target that is missing or has
// no outside address publishes nothing (what it published goes). Every name a namespace publishes carries that
// namespace's owner mark (v1.DNSOwner): a name another namespace, or someone outside Kevaso,
// already has is left alone, and the condition says OwnedElsewhere. Two DNSRecords of one
// namespace with the same name and type: the older publishes, the other says Duplicate and never
// deletes the record they share. A DNSRecord an Ingress made goes when that Ingress is gone.
type Records struct {
	Client    *client.Client
	Records   *informer.Informer
	Ingresses *informer.Informer
	Services  *informer.Informer
	Silos     *informer.Informer
	Plugins   *plugins.Registry
	Cluster   string
	Clock     clock.Clock

	mu        sync.Mutex
	published map[string]asked // record UID → what was last published
}

// Name implements engine.Controller.
func (c *Records) Name() string { return "dnsrecords" }

// Kind implements engine.Controller.
func (c *Records) Kind() string { return "DNSRecord" }

// Map implements engine.Mapper: a record that goes or changes wakes the others of its name (a
// Duplicate may publish now); an Ingress, Service or Silo that changes or goes wakes the records
// pointing at it (and an Ingress the records it made).
func (c *Records) Map(changed engine.Key) []engine.Key {
	var keys []engine.Key
	switch changed.Kind {
	case "DNSRecord":
		o, ok := c.Records.Get(changed.Namespace, changed.Name)
		var name string
		if ok {
			name = o.(*v1.DNSRecord).Spec.Name
		}
		for _, x := range c.Records.List() {
			r := x.(*v1.DNSRecord)
			if r.Namespace == changed.Namespace && r.Name != changed.Name && (!ok || v1.NormalizeDNS(r.Spec.Name) == v1.NormalizeDNS(name)) {
				keys = append(keys, engine.Key{Kind: "DNSRecord", Namespace: r.Namespace, Name: r.Name})
			}
		}
	case "Ingress", "Service", "Silo":
		var names map[string]bool // a silo's service names; nil: a gone silo (any service may be its)
		if changed.Kind == "Silo" && c.Silos != nil {
			if o, ok := c.Silos.Get(changed.Namespace, changed.Name); ok {
				names = map[string]bool{}
				for _, n := range v1.ServiceNames(o.(*v1.Silo)) {
					names[n] = true
				}
			}
		}
		for _, x := range c.Records.List() {
			r := x.(*v1.DNSRecord)
			if r.Namespace != changed.Namespace {
				continue
			}
			t := r.Spec.Target
			var hit bool
			switch changed.Kind {
			case "Ingress":
				hit = r.Labels[v1.LabelIngress] == changed.Name || (t != nil && t.Ingress == changed.Name)
			case "Service":
				hit = t != nil && t.Service == changed.Name
			case "Silo":
				hit = t != nil && t.Service != "" && (names == nil || names[t.Service])
			}
			if hit {
				keys = append(keys, engine.Key{Kind: "DNSRecord", Namespace: r.Namespace, Name: r.Name})
			}
		}
	}
	return keys
}

// ingressRef is the Ingress that controls r, if one does.
func ingressRef(r *v1.DNSRecord) *meta.OwnerReference {
	for i, o := range r.OwnerReferences {
		if o.Kind == "Ingress" && o.Controller {
			return &r.OwnerReferences[i]
		}
	}
	return nil
}

// Reconcile implements engine.Controller.
func (c *Records) Reconcile(ctx context.Context, k engine.Key) (engine.Result, error) {
	o, ok := c.Records.Get(k.Namespace, k.Name)
	if !ok {
		return engine.Result{}, nil
	}
	r := o.(*v1.DNSRecord)
	owner := v1.DNSOwner(c.Cluster, r.Namespace)

	// Made by an Ingress that is gone (read fresh): the record goes too.
	if ref := ingressRef(r); ref != nil && r.DeletionTimestamp == nil {
		var ing v1.Ingress
		err := c.Client.Get(ctx, "Ingress", r.Namespace, ref.Name, &ing)
		if client.IsNotFound(err) || (err == nil && ing.UID != ref.UID) {
			return engine.Result{}, client.IgnoreNotFound(c.Client.Delete(ctx, "DNSRecord", r.Namespace, r.Name, client.SameObject(r)))
		}
		if err != nil {
			return engine.Result{}, err
		}
	}

	if r.DeletionTimestamp != nil {
		if left, err := c.unpublishAll(ctx, r, r.Status.Published, nil, owner); err != nil {
			_, _ = c.condition(ctx, r, left, meta.ConditionFalse, "Failed", "deleting: "+err.Error(), 0)
			return engine.Result{}, err
		}
		return engine.Result{}, c.finalizer(ctx, r, false)
	}
	if !slices.Contains(r.Finalizers, FinalizerDNSRecord) {
		return engine.Result{}, c.finalizer(ctx, r, true)
	}

	if w := c.winner(r); w != nil && w.Name != r.Name {
		// The older record publishes; this one never deletes what they share.
		return c.condition(ctx, r, nil, meta.ConditionFalse, "Duplicate", fmt.Sprintf("DNSRecord %s already publishes %s %s", w.Name, v1.NormalizeDNS(r.Spec.Name), r.Spec.Kind()), 0)
	}

	p, ok := c.Plugins.DNS(r.Spec.Provider)
	if !ok {
		return c.condition(ctx, r, r.Status.Published, meta.ConditionFalse, "ProviderMissing", "no provider serves DNS provider "+dashed(r.Spec.Provider), 30*time.Second)
	}
	want, reason, why := c.wanted(r)
	reqKey := fmt.Sprint(want, reason, why, r.Status.Published)
	if remember(&c.mu, &c.published, string(r.UID), reqKey, 30*time.Minute) {
		return engine.Result{RequeueAfter: 30 * time.Minute}, nil // its own status write, or nothing new
	}
	// What was published and isn't wanted now (another name, provider or type, or a target
	// without an address) goes first, unless another record of the namespace still publishes it.
	left, err := c.unpublishAll(ctx, r, r.Status.Published, want, owner)
	if err != nil {
		_, _ = c.condition(ctx, r, left, meta.ConditionFalse, "Failed", "deleting the old records: "+err.Error(), 0)
		return engine.Result{}, err
	}
	if reason != "" {
		res, err := c.condition(ctx, r, left, meta.ConditionFalse, reason, why, 2*time.Minute)
		if err == nil {
			record(&c.mu, &c.published, string(r.UID), fmt.Sprint(want, reason, why, left))
		}
		return res, err
	}
	var done []v1.PublishedRecord
	var parts []string
	for _, w := range want {
		err := p.Conn.EnsureRecord(ctx, kdi.Record{Provider: w.Provider, Name: w.Name, Type: w.Type, Values: w.Values, TTL: w.TTL, Owner: owner})
		switch {
		case errors.Is(err, driver.ErrConflict):
			return c.condition(ctx, r, append(left, done...), meta.ConditionFalse, "OwnedElsewhere", err.Error(), 5*time.Minute)
		case err != nil:
			_, _ = c.condition(ctx, r, append(left, done...), meta.ConditionFalse, "Failed", err.Error(), 0)
			return engine.Result{}, err
		}
		done = append(done, w)
		parts = append(parts, w.Type+" → "+strings.Join(w.Values, ", "))
	}
	msg := fmt.Sprintf("%s %s (%s)", want[0].Name, strings.Join(parts, "; "), want[0].Provider)
	if t := r.Spec.Target; t != nil {
		msg += ", from " + t.String()
	}
	res, err := c.condition(ctx, r, want, meta.ConditionTrue, "Published", msg, 30*time.Minute)
	if err == nil {
		record(&c.mu, &c.published, string(r.UID), fmt.Sprint(want, "", "", want))
	}
	return res, err
}

// wanted are the record sets r asks for now, normalized and sorted by type; or why it has none (a
// reason: TargetMissing or NoAddress, and a message).
func (c *Records) wanted(r *v1.DNSRecord) (want []v1.PublishedRecord, reason, why string) {
	s := r.Spec
	sets := map[string][]string{}
	if s.Target == nil {
		vals := slices.Clone(s.Values)
		sort.Strings(vals)
		sets[strings.ToUpper(s.Type)] = vals
	} else {
		addrs, reason, why := c.addresses(r.Namespace, s.Target)
		if reason != "" {
			return nil, reason, why
		}
		sets = v1.RecordSets(addrs)
		if len(sets) == 0 {
			return nil, "NoAddress", s.Target.String() + " has no outside address"
		}
	}
	for _, typ := range sortedKeysOf(sets) {
		want = append(want, v1.PublishedRecord{Provider: s.Provider, Name: v1.NormalizeDNS(s.Name), Type: typ, Values: sets[typ], TTL: s.TTLOrDefault()})
	}
	return want, "", ""
}

// addresses are the outside addresses of t in namespace ns, or why there are none.
func (c *Records) addresses(ns string, t *v1.DNSTarget) (addrs []string, reason, why string) {
	if t.Ingress != "" {
		o, ok := c.Ingresses.Get(ns, t.Ingress)
		if !ok {
			return nil, "TargetMissing", "no Ingress " + t.Ingress + " in namespace " + ns
		}
		if a := o.(*v1.Ingress).Status.Address; a != "" {
			return []string{a}, "", ""
		}
		return nil, "NoAddress", "Ingress " + t.Ingress + " has no address yet"
	}
	if c.Services != nil {
		if o, ok := c.Services.Get(ns, t.Service); ok && !o.(*v1.Service).OfSilo() { // a silo's Service: its silo answers, below
			svc := o.(*v1.Service)
			if svc.Spec.TypeOrDefault() != v1.ServiceLoadBalancer {
				return nil, "NoAddress", "service " + t.Service + " is reachable only inside the cluster (type " + svc.Spec.TypeOrDefault() + "): a record points at a LoadBalancer's address"
			}
			if a := nonEmpty(svc.Status.LoadBalancerIP, svc.Status.LoadBalancerIPv6); len(a) > 0 {
				return a, "", ""
			}
			return nil, "NoAddress", "service " + t.Service + " is waiting for its load balancer's address"
		}
	}
	found, inside := false, false
	if c.Silos != nil {
		for _, x := range c.Silos.List() {
			silo := x.(*v1.Silo)
			if silo.Namespace != ns || silo.DeletionTimestamp != nil {
				continue
			}
			for _, sv := range silo.Spec.Services {
				if v1.ServiceNameOf(sv, silo.Name) != t.Service {
					continue
				}
				found = true
				switch sv.TypeOrDefault() {
				case v1.ServiceLoadBalancer:
					addrs = append(addrs, nonEmpty(silo.Status.Service.LoadBalancerIP, silo.Status.Service.LoadBalancerIPv6)...)
				case v1.ServiceHostPort:
					for _, sp := range sv.Ports {
						for _, st := range silo.Status.Service.Ports {
							if st.Port == sp.Port {
								addrs = append(addrs, nonEmpty(hostOf(st.External), hostOf(st.ExternalIPv6))...)
							}
						}
					}
				default:
					inside = true
				}
			}
		}
	}
	switch {
	case !found:
		return nil, "TargetMissing", "no service " + t.Service + " in namespace " + ns
	case len(addrs) > 0:
		return addrs, "", ""
	case inside:
		return nil, "NoAddress", "service " + t.Service + " is reachable only inside the cluster (type Internal): a record points at a LoadBalancer's address, or a HostPort service's host"
	}
	return nil, "NoAddress", "service " + t.Service + " has no outside address yet"
}

// hostOf is the address of ADDRESS:PORT or [ADDRESS]:PORT ("" stays "").
func hostOf(hp string) string {
	if h, _, err := net.SplitHostPort(hp); err == nil {
		return h
	}
	return hp
}

func nonEmpty(xs ...string) []string {
	var out []string
	for _, x := range xs {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func sortedKeysOf(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// unpublishAll deletes the sets of pub that keep is without (same provider, name and type),
// unless another record of the namespace still publishes them. left are those of pub still
// published (on an error: not yet deleted).
func (c *Records) unpublishAll(ctx context.Context, r *v1.DNSRecord, pub, keep []v1.PublishedRecord, owner string) (left []v1.PublishedRecord, err error) {
	for i, p := range pub {
		if slices.ContainsFunc(keep, func(k v1.PublishedRecord) bool {
			return k.Provider == p.Provider && k.Name == p.Name && k.Type == p.Type
		}) {
			continue
		}
		if c.shared(r, &p) {
			continue
		}
		if err := c.unpublish(ctx, &p, owner); err != nil {
			return append(left, pub[i:]...), fmt.Errorf("%s %s: %w", p.Name, p.Type, err)
		}
	}
	return left, nil
}

func (c *Records) unpublish(ctx context.Context, pub *v1.PublishedRecord, owner string) error {
	p, ok := c.Plugins.DNS(pub.Provider)
	if !ok {
		return fmt.Errorf("no provider serves DNS provider %s", dashed(pub.Provider))
	}
	err := p.Conn.DeleteRecord(ctx, kdi.Record{Provider: pub.Provider, Name: pub.Name, Type: pub.Type, Owner: owner})
	if errors.Is(err, driver.ErrNotFound) {
		return nil
	}
	return err
}

// shared reports whether another live DNSRecord of r's namespace publishes the same name and type
// as pub: then pub must stay.
func (c *Records) shared(r *v1.DNSRecord, pub *v1.PublishedRecord) bool {
	for _, x := range c.Records.List() {
		o := x.(*v1.DNSRecord)
		if o.Namespace != r.Namespace || o.UID == r.UID || o.DeletionTimestamp != nil {
			continue
		}
		if v1.NormalizeDNS(o.Spec.Name) == pub.Name && o.Spec.Covers(pub.Type) && o.Spec.Provider == pub.Provider {
			return true
		}
	}
	return false
}

// winner is the record of r's namespace that publishes r's name and type: the oldest live one
// (then by name).
func (c *Records) winner(r *v1.DNSRecord) *v1.DNSRecord {
	var w *v1.DNSRecord
	for _, x := range c.Records.List() {
		o := x.(*v1.DNSRecord)
		if o.Namespace != r.Namespace || o.DeletionTimestamp != nil || o.Spec.Key() != r.Spec.Key() {
			continue
		}
		if w == nil || olderRecord(o, w) {
			w = o
		}
	}
	return w
}

// olderRecord reports whether a was made before b (then: its name comes first).
func olderRecord(a, b *v1.DNSRecord) bool {
	var ta, tb time.Time
	if a.CreationTimestamp != nil {
		ta = *a.CreationTimestamp
	}
	if b.CreationTimestamp != nil {
		tb = *b.CreationTimestamp
	}
	if !ta.Equal(tb) {
		return ta.Before(tb)
	}
	return a.Name < b.Name
}

func (c *Records) condition(ctx context.Context, r *v1.DNSRecord, pub []v1.PublishedRecord, status meta.ConditionStatus, reason, msg string, again time.Duration) (engine.Result, error) {
	now := time.Now().UTC().Truncate(time.Second)
	if c.Clock != nil {
		now = c.Clock.Now().UTC().Truncate(time.Second)
	}
	for attempt := 0; attempt < 5; attempt++ {
		var cur v1.DNSRecord
		if err := c.Client.Get(ctx, "DNSRecord", r.Namespace, r.Name, &cur); err != nil {
			return engine.Result{}, client.IgnoreNotFound(err)
		}
		if cur.UID != r.UID {
			return engine.Result{}, nil
		}
		before := fmt.Sprint(cur.Status.Published, cur.Status.Conditions)
		cur.Status.Published = pub
		meta.SetCondition(&cur.Status.Conditions, meta.Condition{Type: v1.ConditionDNS, Status: status, Reason: reason, Message: msg, ObservedGeneration: cur.Generation}, now)
		if fmt.Sprint(cur.Status.Published, cur.Status.Conditions) == before {
			return engine.Result{RequeueAfter: again}, nil
		}
		err := c.Client.UpdateStatus(ctx, &cur)
		if client.IsConflict(err) {
			continue
		}
		return engine.Result{RequeueAfter: again}, err
	}
	return engine.Result{}, errors.New("dns record kept changing; will retry")
}

func (c *Records) finalizer(ctx context.Context, r *v1.DNSRecord, add bool) error {
	for attempt := 0; attempt < 5; attempt++ {
		var cur v1.DNSRecord
		if err := c.Client.Get(ctx, "DNSRecord", r.Namespace, r.Name, &cur); err != nil {
			return client.IgnoreNotFound(err)
		}
		has := slices.Contains(cur.Finalizers, FinalizerDNSRecord)
		if add == has || (add && cur.DeletionTimestamp != nil) {
			return nil
		}
		if add {
			cur.Finalizers = append(cur.Finalizers, FinalizerDNSRecord)
		} else {
			cur.Finalizers = slices.DeleteFunc(slices.Clone(cur.Finalizers), func(f string) bool { return f == FinalizerDNSRecord })
		}
		err := c.Client.Update(ctx, &cur)
		if client.IsConflict(err) {
			continue
		}
		return client.IgnoreNotFound(err)
	}
	return errors.New("dns record kept changing; will retry")
}

var (
	_ engine.Controller = (*Records)(nil)
	_ engine.Mapper     = (*Records)(nil)
)
