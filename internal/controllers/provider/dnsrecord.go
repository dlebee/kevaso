package provider

import (
	"context"
	"errors"
	"fmt"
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
// goes (or when its name or type changes). Every name a namespace publishes carries that
// namespace's owner mark (v1.DNSOwner): a name another namespace, or someone outside Kevaso,
// already has is left alone, and the condition says OwnedElsewhere. Two DNSRecords of one
// namespace with the same name and type: the older publishes, the other says Duplicate and never
// deletes the record they share. A DNSRecord an Ingress made goes when that Ingress is gone.
type Records struct {
	Client    *client.Client
	Records   *informer.Informer
	Ingresses *informer.Informer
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
// Duplicate may publish now), and an Ingress that goes wakes the records it made.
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
	case "Ingress":
		for _, x := range c.Records.List() {
			r := x.(*v1.DNSRecord)
			if r.Namespace == changed.Namespace && r.Labels[v1.LabelIngress] == changed.Name {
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
		if pub := r.Status.Published; pub != nil && !c.shared(r, pub) {
			if err := c.unpublish(ctx, pub, owner); err != nil {
				_, _ = c.condition(ctx, r, pub, meta.ConditionFalse, "Failed", "deleting "+pub.Name+" "+pub.Type+": "+err.Error(), 0)
				return engine.Result{}, err
			}
		}
		return engine.Result{}, c.finalizer(ctx, r, false)
	}
	if !slices.Contains(r.Finalizers, FinalizerDNSRecord) {
		return engine.Result{}, c.finalizer(ctx, r, true)
	}

	if w := c.winner(r); w != nil && w.Name != r.Name {
		// The older record publishes; this one never deletes what they share.
		return c.condition(ctx, r, nil, meta.ConditionFalse, "Duplicate", fmt.Sprintf("DNSRecord %s already publishes %s %s", w.Name, v1.NormalizeDNS(r.Spec.Name), r.Spec.Type), 0)
	}

	want := wanted(r.Spec)
	p, ok := c.Plugins.DNS(want.Provider)
	if !ok {
		return c.condition(ctx, r, r.Status.Published, meta.ConditionFalse, "ProviderMissing", "no provider serves DNS provider "+dashed(want.Provider), 30*time.Second)
	}
	reqKey := fmt.Sprint(want, r.Status.Published)
	if remember(&c.mu, &c.published, string(r.UID), reqKey, 30*time.Minute) {
		return engine.Result{RequeueAfter: 30 * time.Minute}, nil // its own status write, or nothing new
	}
	// Name, type or provider changed: what was published before goes first (unless another
	// record of the namespace still publishes it).
	if pub := r.Status.Published; pub != nil && (pub.Provider != want.Provider || pub.Name != want.Name || pub.Type != want.Type) && !c.shared(r, pub) {
		if err := c.unpublish(ctx, pub, owner); err != nil {
			_, _ = c.condition(ctx, r, pub, meta.ConditionFalse, "Failed", "deleting the old "+pub.Name+" "+pub.Type+": "+err.Error(), 0)
			return engine.Result{}, err
		}
	}
	err := p.Conn.EnsureRecord(ctx, kdi.Record{Provider: want.Provider, Name: want.Name, Type: want.Type, Values: want.Values, TTL: want.TTL, Owner: owner})
	switch {
	case errors.Is(err, driver.ErrConflict):
		return c.condition(ctx, r, nil, meta.ConditionFalse, "OwnedElsewhere", err.Error(), 5*time.Minute)
	case err != nil:
		_, _ = c.condition(ctx, r, nil, meta.ConditionFalse, "Failed", err.Error(), 0)
		return engine.Result{}, err
	}
	msg := fmt.Sprintf("%s %s → %s (%s)", want.Name, want.Type, strings.Join(want.Values, ", "), want.Provider)
	res, err := c.condition(ctx, r, &want, meta.ConditionTrue, "Published", msg, 30*time.Minute)
	if err == nil {
		record(&c.mu, &c.published, string(r.UID), fmt.Sprint(want, &want))
	}
	return res, err
}

// wanted is the record set a spec asks for, normalized.
func wanted(s v1.DNSRecordSpec) v1.PublishedRecord {
	vals := slices.Clone(s.Values)
	sort.Strings(vals)
	return v1.PublishedRecord{Provider: s.Provider, Name: v1.NormalizeDNS(s.Name), Type: strings.ToUpper(s.Type), Values: vals, TTL: s.TTLOrDefault()}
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
		if v1.NormalizeDNS(o.Spec.Name) == pub.Name && strings.ToUpper(o.Spec.Type) == pub.Type && o.Spec.Provider == pub.Provider {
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

func (c *Records) condition(ctx context.Context, r *v1.DNSRecord, pub *v1.PublishedRecord, status meta.ConditionStatus, reason, msg string, again time.Duration) (engine.Result, error) {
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
