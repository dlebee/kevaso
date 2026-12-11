package provider

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strings"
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

// FinalizerDNS keeps an Ingress until the DNSRecords it made are gone.
const FinalizerDNS = "dns.kevaso.com/records"

// IngressDNS gives each host name of an Ingress on a class with dns a DNSRecord, owned by the
// Ingress, pointing at the class controller's outside address (the Ingress's status.address: the
// controller's load-balancer IP, else its host's external IP). The Records controller publishes
// them. A name the Ingress no longer lists loses its record; deleting the Ingress deletes them
// all. The Ingress's DNS condition and status.dnsNames sum up its records.
type IngressDNS struct {
	Client    *client.Client
	Ingresses *informer.Informer
	Classes   *informer.Informer
	Records   *informer.Informer
	Clock     clock.Clock
}

// Name implements engine.Controller.
func (c *IngressDNS) Name() string { return "ingress-dns" }

// Kind implements engine.Controller.
func (c *IngressDNS) Kind() string { return "Ingress" }

func recordType(addr string) string {
	if a, err := netip.ParseAddr(addr); err == nil && a.Is6() && !a.Is4In6() {
		return "AAAA"
	}
	return "A"
}

// hostsWanted are the names ing should have records for (none while it has no address, or no
// class dns, or is being deleted).
func hostsWanted(ing *v1.Ingress, dns *v1.IngressDNS) map[string]bool {
	out := map[string]bool{}
	if dns != nil && ing.DeletionTimestamp == nil && ing.Status.Address != "" {
		for _, h := range ing.Spec.Hosts {
			out[v1.NormalizeDNS(h)] = true
		}
	}
	return out
}

// children are the DNSRecords ing made.
func (c *IngressDNS) children(ing *v1.Ingress) []*v1.DNSRecord {
	var out []*v1.DNSRecord
	for _, x := range c.Records.List() {
		r := x.(*v1.DNSRecord)
		if ref := ingressRef(r); r.Namespace == ing.Namespace && ref != nil && ref.UID == ing.UID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Reconcile implements engine.Controller.
func (c *IngressDNS) Reconcile(ctx context.Context, k engine.Key) (engine.Result, error) {
	o, ok := c.Ingresses.Get(k.Namespace, k.Name)
	if !ok {
		return engine.Result{}, nil
	}
	ing := o.(*v1.Ingress)
	var dns *v1.IngressDNS
	if co, ok := c.Classes.Get("", ing.Spec.IngressClass); ok {
		dns = co.(*v1.IngressClass).Spec.DNS
	}
	want := hostsWanted(ing, dns)
	kids := c.children(ing)
	has := slices.Contains(ing.Finalizers, FinalizerDNS)
	if len(want) == 0 && len(kids) == 0 {
		if has {
			return engine.Result{}, c.finalizer(ctx, ing, false)
		}
		if len(ing.Status.DNSNames) > 0 || meta.FindCondition(ing.Status.Conditions, v1.ConditionDNS) != nil {
			return c.condition(ctx, ing, nil, "", "", "", 0)
		}
		return engine.Result{}, nil
	}
	if len(want) > 0 && !has {
		return engine.Result{}, c.finalizer(ctx, ing, true)
	}

	// Records for names no longer wanted go. Deleting is decided from the cached Ingress: decided
	// again on a fresh read first, so a name listed again since keeps its record (review of
	// check-then-act, item 8). Not provable (the read fails): nothing is deleted this time.
	var wantNow map[string]bool
	for _, r := range kids {
		if want[v1.NormalizeDNS(r.Spec.Name)] {
			continue
		}
		if wantNow == nil {
			if wantNow = c.wantedNow(ctx, ing, dns); wantNow == nil {
				break
			}
		}
		if wantNow[v1.NormalizeDNS(r.Spec.Name)] || r.DeletionTimestamp != nil {
			continue
		}
		if err := c.Client.Delete(ctx, "DNSRecord", r.Namespace, r.Name, client.SameObject(r)); client.IgnoreNotFound(err) != nil {
			return engine.Result{}, err
		}
	}
	if ing.DeletionTimestamp != nil {
		if len(kids) == 0 {
			return engine.Result{}, c.finalizer(ctx, ing, false)
		}
		return engine.Result{RequeueAfter: 5 * time.Second}, nil // the records are going: their own finalizers unpublish them
	}

	// One record per wanted name, made or put right.
	var errs []string
	for _, h := range sortedKeys(want) {
		if err := c.ensure(ctx, ing, dns, h); err != nil {
			errs = append(errs, h+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		_, _ = c.condition(ctx, ing, publishedNames(kids, want), meta.ConditionFalse, "Failed", strings.Join(errs, "; "), 0)
		return engine.Result{}, errors.New(strings.Join(errs, "; "))
	}
	return c.sum(ctx, ing, dns, want, kids)
}

// ensure makes or puts right the record for host h of ing.
func (c *IngressDNS) ensure(ctx context.Context, ing *v1.Ingress, dns *v1.IngressDNS, h string) error {
	spec := v1.DNSRecordSpec{Provider: dns.Provider, Name: h, Type: recordType(ing.Status.Address), Values: []string{ing.Status.Address}, TTL: dns.TTL}
	ref := meta.OwnerReference{APIVersion: v1.APIVersion, Kind: "Ingress", Name: ing.Name, UID: ing.UID, Controller: true}
	name := v1.IngressRecordName(ing.Name, h)
	for attempt := 0; attempt < 5; attempt++ {
		var cur v1.DNSRecord
		err := c.Client.Get(ctx, "DNSRecord", ing.Namespace, name, &cur)
		if client.IsNotFound(err) {
			err = c.Client.Create(ctx, &v1.DNSRecord{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "DNSRecord"},
				ObjectMeta: meta.ObjectMeta{Name: name, Namespace: ing.Namespace, Labels: map[string]string{v1.LabelIngress: ing.Name}, OwnerReferences: []meta.OwnerReference{ref}},
				Spec:       spec})
			if client.IsAlreadyExists(err) {
				continue
			}
			return err
		}
		if err != nil {
			return err
		}
		if r := ingressRef(&cur); r == nil || r.UID != ing.UID {
			return fmt.Errorf("DNSRecord %s exists and wasn't made by this Ingress", name)
		}
		if cur.DeletionTimestamp != nil {
			return fmt.Errorf("DNSRecord %s is being deleted; will make it again", name)
		}
		if reflect.DeepEqual(cur.Spec, spec) && cur.Labels[v1.LabelIngress] == ing.Name {
			return nil
		}
		cur.Spec = spec
		if cur.Labels == nil {
			cur.Labels = map[string]string{}
		}
		cur.Labels[v1.LabelIngress] = ing.Name
		err = c.Client.Update(ctx, &cur)
		if client.IsConflict(err) {
			continue
		}
		return err
	}
	return errors.New("its DNSRecord kept changing; will retry")
}

// sum writes the Ingress's DNS condition and dnsNames from its records.
func (c *IngressDNS) sum(ctx context.Context, ing *v1.Ingress, dns *v1.IngressDNS, want map[string]bool, kids []*v1.DNSRecord) (engine.Result, error) {
	byName := map[string]*v1.DNSRecord{}
	for _, r := range kids {
		byName[v1.NormalizeDNS(r.Spec.Name)] = r
	}
	var waiting, bad []string
	reason := ""
	for _, h := range sortedKeys(want) {
		r := byName[h]
		var cond *meta.Condition
		if r != nil {
			cond = meta.FindCondition(r.Status.Conditions, v1.ConditionDNS)
		}
		switch {
		case r == nil || cond == nil || cond.ObservedGeneration != r.Generation:
			waiting = append(waiting, h)
		case cond.Status != meta.ConditionTrue:
			bad = append(bad, h+": "+cond.Message)
			if reason == "" {
				reason = cond.Reason
			}
		}
	}
	names := publishedNames(kids, want)
	switch {
	case len(bad) > 0:
		return c.condition(ctx, ing, names, meta.ConditionFalse, reason, strings.Join(bad, "; "), 0)
	case len(waiting) > 0:
		return c.condition(ctx, ing, names, meta.ConditionFalse, "Pending", "waiting for the records of "+strings.Join(waiting, ", "), 0)
	}
	msg := strings.Join(names, ", ") + " → " + ing.Status.Address + " (" + dns.Provider + ")"
	return c.condition(ctx, ing, names, meta.ConditionTrue, "Published", msg, 30*time.Minute)
}

// publishedNames are the wanted names whose record is published now.
func publishedNames(kids []*v1.DNSRecord, want map[string]bool) []string {
	var out []string
	for _, r := range kids {
		n := v1.NormalizeDNS(r.Spec.Name)
		if !want[n] || r.Status.Published == nil {
			continue
		}
		if c := meta.FindCondition(r.Status.Conditions, v1.ConditionDNS); c != nil && c.Status == meta.ConditionTrue {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func dashed(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// condition sets the Ingress's DNS condition and dnsNames; an empty reason removes the condition.
func (c *IngressDNS) condition(ctx context.Context, ing *v1.Ingress, published []string, status meta.ConditionStatus, reason, msg string, again time.Duration) (engine.Result, error) {
	now := time.Now().UTC().Truncate(time.Second)
	if c.Clock != nil {
		now = c.Clock.Now().UTC().Truncate(time.Second)
	}
	for attempt := 0; attempt < 5; attempt++ {
		var cur v1.Ingress
		if err := c.Client.Get(ctx, "Ingress", ing.Namespace, ing.Name, &cur); err != nil {
			return engine.Result{}, client.IgnoreNotFound(err)
		}
		before := statusKey(cur.Status)
		cur.Status.DNSNames = published
		if reason == "" {
			cur.Status.Conditions = slices.DeleteFunc(cur.Status.Conditions, func(x meta.Condition) bool { return x.Type == v1.ConditionDNS })
		} else {
			meta.SetCondition(&cur.Status.Conditions, meta.Condition{Type: v1.ConditionDNS, Status: status, Reason: reason, Message: msg, ObservedGeneration: cur.Generation}, now)
		}
		if statusKey(cur.Status) == before {
			return engine.Result{RequeueAfter: again}, nil
		}
		err := c.Client.UpdateStatus(ctx, &cur)
		if client.IsConflict(err) {
			continue
		}
		return engine.Result{RequeueAfter: again}, err
	}
	return engine.Result{}, errors.New("ingress kept changing; will retry")
}

func (c *IngressDNS) finalizer(ctx context.Context, ing *v1.Ingress, add bool) error {
	for attempt := 0; attempt < 5; attempt++ {
		var cur v1.Ingress
		if err := c.Client.Get(ctx, "Ingress", ing.Namespace, ing.Name, &cur); err != nil {
			return client.IgnoreNotFound(err)
		}
		has := slices.Contains(cur.Finalizers, FinalizerDNS)
		if add == has || (add && cur.DeletionTimestamp != nil) {
			return nil
		}
		if add {
			cur.Finalizers = append(cur.Finalizers, FinalizerDNS)
		} else {
			cur.Finalizers = slices.DeleteFunc(slices.Clone(cur.Finalizers), func(f string) bool { return f == FinalizerDNS })
		}
		err := c.Client.Update(ctx, &cur)
		if client.IsConflict(err) {
			continue
		}
		return client.IgnoreNotFound(err)
	}
	return errors.New("ingress kept changing; will retry")
}

// Map implements engine.Mapper: a class's DNS settings reach its Ingresses, and a record's status
// reaches the Ingress that made it.
func (c *IngressDNS) Map(changed engine.Key) []engine.Key {
	switch changed.Kind {
	case "IngressClass":
		var keys []engine.Key
		for _, o := range c.Ingresses.List() {
			if ing := o.(*v1.Ingress); ing.Spec.IngressClass == changed.Name {
				keys = append(keys, engine.Key{Kind: "Ingress", Namespace: ing.Namespace, Name: ing.Name})
			}
		}
		return keys
	case "DNSRecord":
		if o, ok := c.Records.Get(changed.Namespace, changed.Name); ok {
			if r := ingressRef(o.(*v1.DNSRecord)); r != nil {
				return []engine.Key{{Kind: "Ingress", Namespace: changed.Namespace, Name: r.Name}}
			}
			return nil
		}
		// Gone: wake the Ingresses of its namespace that are waiting on records.
		var keys []engine.Key
		for _, o := range c.Ingresses.List() {
			if ing := o.(*v1.Ingress); ing.Namespace == changed.Namespace && slices.Contains(ing.Finalizers, FinalizerDNS) {
				keys = append(keys, engine.Key{Kind: "Ingress", Namespace: ing.Namespace, Name: ing.Name})
			}
		}
		return keys
	}
	return nil
}

// wantedNow is the names ing wants records for, from a fresh read of it (nil: it can't be read:
// nothing provably unwanted).
func (c *IngressDNS) wantedNow(ctx context.Context, ing *v1.Ingress, dns *v1.IngressDNS) map[string]bool {
	var fresh v1.Ingress
	if err := c.Client.Get(ctx, "Ingress", ing.Namespace, ing.Name, &fresh); err != nil || fresh.UID != ing.UID {
		return nil
	}
	return hostsWanted(&fresh, dns)
}

// DNSProvider adapts a plugin's DNS provider to acme's dns01 solvers: TXT records for challenges.
type DNSProvider struct {
	Plugins *plugins.Registry
	Name    string
	Owner   string
}

// Present implements acme.DNSProvider.
func (d *DNSProvider) Present(ctx context.Context, fqdn, value string) error {
	p, ok := d.Plugins.DNS(d.Name)
	if !ok {
		return fmt.Errorf("no provider serves DNS provider %s", d.Name)
	}
	return p.Conn.EnsureRecord(ctx, kdi.Record{Provider: d.Name, Name: strings.TrimSuffix(fqdn, "."), Type: "TXT", Values: []string{value}, TTL: 60, Owner: d.Owner})
}

// CleanUp implements acme.DNSProvider.
func (d *DNSProvider) CleanUp(ctx context.Context, fqdn, _ string) error {
	p, ok := d.Plugins.DNS(d.Name)
	if !ok {
		return fmt.Errorf("no provider serves DNS provider %s", d.Name)
	}
	err := p.Conn.DeleteRecord(ctx, kdi.Record{Provider: d.Name, Name: strings.TrimSuffix(fqdn, "."), Type: "TXT", Owner: d.Owner})
	if errors.Is(err, driver.ErrNotFound) {
		return nil
	}
	return err
}

var (
	_ engine.Controller = (*IngressDNS)(nil)
	_ engine.Mapper     = (*IngressDNS)(nil)
)
