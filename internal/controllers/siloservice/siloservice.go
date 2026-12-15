// Package siloservice gives each of a silo's services (spec.services) a Service object of its own,
// the way a StatefulSet's volumeClaimTemplates become PersistentVolumeClaims: one per entry, named
// as the service, owned by the silo and labelled with it (v1.SiloServiceObjects). They are there to
// be listed, watched, described and granted like any object. Routing is untouched: it still comes
// from the silo's own spec.services, and the service controller, workers, balancers and DNS skip
// these (v1.Service.OfSilo). A silo that changes its services changes its Services; one that goes
// takes them with it. Silos made before this controller get theirs on its first pass, without
// anything else being touched.
//
// They are made only once every host runs a kevasod that knows them (Since, the first release with
// spec.silo): an older host would take one for a standalone Service. While such a host is in the
// cluster, or one hasn't said its version, a silo has no Service objects, and the ones made before
// are removed. An upgrade between two releases that both know them (the system nodes first, the
// workers a little later) leaves them as they are.
package siloservice

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/informer"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/engine"
	"kevaso.com/core/internal/upgrade"
)

// Controller keeps a silo's Services in step with its spec.services.
type Controller struct {
	Client   *client.Client
	Silos    *informer.Informer
	Services *informer.Informer
	// Hosts and Version (this control plane's kevasod version): Services are made only once every
	// host runs a kevasod at least as new as Since. A Version that isn't a release (a dev build)
	// waits for nothing; so does a nil Hosts.
	Hosts   *informer.Informer
	Version string
}

// Name implements engine.Controller.
func (c *Controller) Name() string { return "silo-services" }

// Kind implements engine.Controller.
func (c *Controller) Kind() string { return "Silo" }

// Reconcile implements engine.Controller.
func (c *Controller) Reconcile(ctx context.Context, k engine.Key) (engine.Result, error) {
	if !informer.AllSynced(c.Silos, c.Services) || (c.Hosts != nil && !informer.AllSynced(c.Hosts)) {
		return engine.Result{RequeueAfter: time.Second}, nil
	}
	var silo *v1.Silo
	if o, ok := c.Silos.Get(k.Namespace, k.Name); ok {
		silo = o.(*v1.Silo)
	}
	have := c.ofSilo(k.Namespace, k.Name)
	if silo == nil || silo.DeletionTimestamp != nil { // gone or going: so are its Services
		return engine.Result{}, c.deleteAll(ctx, have)
	}
	if c.Waiting() != "" { // a host would take them for standalone Services: none for now
		return engine.Result{}, c.deleteAll(ctx, have)
	}
	want := v1.SiloServiceObjects(silo)
	var errs []string
	for _, w := range want {
		if err := c.ensure(ctx, silo, w); err != nil {
			errs = append(errs, w.Name+": "+err.Error())
		}
	}
	for _, h := range have { // services the silo no longer has
		if !slices.ContainsFunc(want, func(w *v1.Service) bool { return w.Name == h.Name }) {
			if err := c.delete(ctx, h); err != nil {
				errs = append(errs, h.Name+": "+err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return engine.Result{}, errors.New(strings.Join(errs, "; "))
	}
	return engine.Result{}, nil
}

// Since is the first kevasod release that knows a silo's Service objects (spec.silo).
const Since = "v0.1.0-rc.22"

// Waiting says why silos have no Service objects now ("": they may): a host that runs a kevasod
// older than Since, or hasn't said which it runs. Not one older than this control plane: in an
// upgrade the system nodes go first, and every silo's Services would be deleted and made again.
func (c *Controller) Waiting() string {
	own, err := upgrade.Parse(c.Version)
	if err != nil || c.Hosts == nil || own.Pre == "dev" {
		return ""
	}
	since, err := upgrade.Parse(Since)
	if err != nil {
		return ""
	}
	var names []string
	for _, o := range c.Hosts.List() {
		names = append(names, o.(*v1.Host).Name)
	}
	sort.Strings(names)
	for _, n := range names {
		o, _ := c.Hosts.Get("", n)
		h := o.(*v1.Host)
		if h.DeletionTimestamp != nil {
			continue
		}
		hv, err := upgrade.Parse(h.Status.Version)
		if err != nil {
			return fmt.Sprintf("host %s hasn't said which kevasod it runs", n)
		}
		if hv.Compare(since) < 0 {
			return fmt.Sprintf("host %s runs kevasod %s, older than %s: a silo's services become Service objects once it is upgraded", n, h.Status.Version, Since)
		}
	}
	return ""
}

// ofSilo are the Services in namespace made for the silo named silo, by name.
func (c *Controller) ofSilo(namespace, silo string) []*v1.Service {
	var out []*v1.Service
	for _, o := range c.Services.List() {
		if s := o.(*v1.Service); s.Namespace == namespace && s.Spec.Silo == silo {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ensure makes the Service want, or puts it right, and keeps its status. A standalone Service
// already holding the name (admission refuses that, so only from before) is left alone and said.
func (c *Controller) ensure(ctx context.Context, silo *v1.Silo, want *v1.Service) error {
	if o, ok := c.Services.Get(want.Namespace, want.Name); ok { // nothing to do, as cached: no call at all
		if cur := o.(*v1.Service); cur.OfSilo() && cur.Spec.Silo == silo.Name && cur.DeletionTimestamp == nil && same(cur, want) &&
			reflect.DeepEqual(cur.Status, statusOf(silo, cur)) {
			return nil
		}
	}
	for attempt := 0; attempt < 5; attempt++ {
		var cur v1.Service
		err := c.Client.Get(ctx, "Service", want.Namespace, want.Name, &cur)
		if client.IsNotFound(err) {
			err = c.Client.Create(ctx, want)
			if client.IsAlreadyExists(err) {
				continue
			}
			if err != nil {
				return err
			}
			if err := c.Client.Get(ctx, "Service", want.Namespace, want.Name, &cur); err != nil {
				return client.IgnoreNotFound(err)
			}
			return c.status(ctx, silo, &cur)
		}
		if err != nil {
			return err
		}
		if !cur.OfSilo() {
			return fmt.Errorf("a standalone Service %s already has this name: rename one of them", cur.Name)
		}
		if cur.Spec.Silo != silo.Name {
			return fmt.Errorf("the Service %s is silo %s's", cur.Name, cur.Spec.Silo)
		}
		if cur.DeletionTimestamp != nil {
			return errors.New("being deleted; will make it again")
		}
		if !same(&cur, want) {
			cur.Spec = want.Spec
			cur.OwnerReferences = want.OwnerReferences
			cur.Annotations = want.Annotations
			if cur.Labels == nil {
				cur.Labels = map[string]string{}
			}
			maps.Copy(cur.Labels, want.Labels)
			if err := c.Client.Update(ctx, &cur); client.IsConflict(err) {
				continue
			} else if err != nil {
				return err
			}
			if err := c.Client.Get(ctx, "Service", want.Namespace, want.Name, &cur); err != nil {
				return client.IgnoreNotFound(err)
			}
		}
		return c.status(ctx, silo, &cur)
	}
	return errors.New("kept changing; will retry")
}

// same says whether cur already is want: its spec, owner, annotations and silo label.
func same(cur, want *v1.Service) bool {
	return reflect.DeepEqual(cur.Spec, want.Spec) && reflect.DeepEqual(cur.OwnerReferences, want.OwnerReferences) &&
		maps.Equal(cur.Annotations, want.Annotations) && cur.Labels[v1.LabelSilo] == want.Labels[v1.LabelSilo]
}

// status writes what a person looks for on a Service: its name, and its one endpoint, the silo
// where it runs (none while it has no address). Nothing routes by it.
func (c *Controller) status(ctx context.Context, silo *v1.Silo, cur *v1.Service) error {
	next := statusOf(silo, cur)
	if reflect.DeepEqual(cur.Status, next) {
		return nil
	}
	cur.Status = next
	err := c.Client.UpdateStatus(ctx, cur)
	if client.IsConflict(err) || client.IsNotFound(err) {
		return nil // changed or gone meanwhile: the next event writes it
	}
	return err
}

// statusOf is the status the silo's Service cur shows. Pure.
func statusOf(silo *v1.Silo, cur *v1.Service) v1.ServiceStatus {
	next := v1.ServiceStatus{Name: cur.Name + "." + cur.Namespace + ".kevaso"}
	if cur.Spec.TypeOrDefault() == v1.ServiceLoadBalancer { // the silo's balancer, as the silo reports it
		next.LoadBalancerIP, next.LoadBalancerIPv6 = silo.Status.Service.LoadBalancerIP, silo.Status.Service.LoadBalancerIPv6
	}
	if silo.Status.Host != "" && silo.Status.SiloIP != "" {
		ep := v1.ServiceEndpoint{Silo: silo.Name, Host: silo.Status.Host, SiloIP: silo.Status.SiloIP}
		for _, p := range cur.Spec.Ports {
			if d, ok := silo.Spec.Declared(p.TargetPort); ok {
				ep.Ports = append(ep.Ports, v1.NodePort{Name: p.Name, Port: p.Port, NodePort: d.Port})
			}
		}
		next.Endpoints = []v1.ServiceEndpoint{ep}
	}
	return next
}

// delete deletes one of a silo's Services, as it is (a newer one of that name is left).
func (c *Controller) delete(ctx context.Context, s *v1.Service) error {
	if s.DeletionTimestamp != nil {
		return nil
	}
	return client.IgnoreNotFound(c.Client.Delete(ctx, "Service", s.Namespace, s.Name, client.SameObject(s)))
}

func (c *Controller) deleteAll(ctx context.Context, svcs []*v1.Service) error {
	var errs []string
	for _, s := range svcs {
		if err := c.delete(ctx, s); err != nil {
			errs = append(errs, s.Name+": "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// Map implements engine.Mapper: a Service change reaches the silo it is made for, or, when it is
// gone or standalone, the silos in its namespace whose services carry its name (so one deleted
// behind the controller's back is made again).
func (c *Controller) Map(changed engine.Key) []engine.Key {
	if changed.Kind == "Host" { // a host upgraded, joined or left: every silo looks again
		var keys []engine.Key
		for _, o := range c.Silos.List() {
			s := o.(*v1.Silo)
			keys = append(keys, engine.Key{Kind: "Silo", Namespace: s.Namespace, Name: s.Name})
		}
		return keys
	}
	if changed.Kind != "Service" {
		return nil
	}
	if o, ok := c.Services.Get(changed.Namespace, changed.Name); ok {
		if s := o.(*v1.Service); s.OfSilo() {
			return []engine.Key{{Kind: "Silo", Namespace: s.Namespace, Name: s.Spec.Silo}}
		}
	}
	var keys []engine.Key
	for _, o := range c.Silos.List() {
		if s := o.(*v1.Silo); s.Namespace == changed.Namespace && slices.Contains(v1.ServiceNames(s), changed.Name) {
			keys = append(keys, engine.Key{Kind: "Silo", Namespace: s.Namespace, Name: s.Name})
		}
	}
	return keys
}

var (
	_ engine.Controller = (*Controller)(nil)
	_ engine.Mapper     = (*Controller)(nil)
)
