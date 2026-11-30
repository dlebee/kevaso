package plugins

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/providers"
)

// Requests is a provider connection over request objects (ADR 0013): each call writes what is
// wanted in a request's spec and reads the provider's answer in its status, answering
// providers.ErrInProgress until the answer is for that spec. A delete deletes the request (it keeps
// kevaso.com/request); the provider says Deleted once it removed what it made, and only then is
// the request let go. Nothing about sharing is asked: how a request is met is the provider's.
type Requests struct {
	Client   *client.Client
	Provider string
	info     providers.Info
}

// Info implements providers.Plugin: what the provider declared.
func (r *Requests) Info(context.Context) (providers.Info, error) { return r.info, nil }

func tm(kind string) meta.TypeMeta { return meta.TypeMeta{APIVersion: v1.APIVersion, Kind: kind} }

func hosts(in []providers.HostInfo) []v1.ProviderHost {
	var out []v1.ProviderHost
	for _, h := range in {
		out = append(out, v1.ProviderHost{Name: h.Name, ID: h.ID, Region: h.Region, PrivateAddress: h.PrivateAddress})
	}
	return out
}

func waiting(what, msg string) error {
	if msg != "" {
		what += ": " + msg
	}
	return fmt.Errorf("%s: %w", what, providers.ErrInProgress)
}

func failed(kind, name, msg string) error {
	return fmt.Errorf("%s %s: its provider: %s", kind, name, msg)
}

// ── LoadBalancer ─────────────────────────────────────────────────────────────

// EnsureLoadBalancer implements providers.LoadBalancers.
func (r *Requests) EnsureLoadBalancer(ctx context.Context, lb providers.LoadBalancer) (providers.LoadBalancerStatus, error) {
	name := v1.RequestName("lb", lb.ID)
	spec := v1.LoadBalancerRequestSpec{Class: lb.Class, ID: lb.ID, Namespace: lb.Namespace, For: lb.Name, Address: lb.Address,
		Backends: hosts(lb.Backends), Hosts: hosts(lb.Hosts), Annotations: lb.Annotations}
	for _, p := range lb.Ports {
		spec.Ports = append(spec.Ports, v1.BalancerPort{Name: p.Name, Protocol: p.Protocol, Port: p.Port, NodePort: p.NodePort,
			Sources: p.Sources, Backends: hosts(p.Backends), Annotations: p.Annotations})
	}
	var o v1.LoadBalancerObject
	err := r.Client.Get(ctx, "LoadBalancer", "", name, &o)
	if client.IsNotFound(err) {
		if len(lb.Ports) == 0 && len(lb.Backends) == 0 {
			return providers.LoadBalancerStatus{}, providers.ErrNotFound // nothing to park
		}
		o = v1.LoadBalancerObject{TypeMeta: tm("LoadBalancer"), ObjectMeta: meta.ObjectMeta{Name: name, Finalizers: []string{v1.FinalizerRequest},
			Labels: map[string]string{"kevaso.com/provider": r.Provider}}, Spec: spec}
		if err := r.Client.Create(ctx, &o); err != nil && !client.IsConflict(err) {
			return providers.LoadBalancerStatus{}, err
		}
		return providers.LoadBalancerStatus{}, waiting("load balancer "+name+" asked of "+r.Provider, "")
	}
	if err != nil {
		return providers.LoadBalancerStatus{}, err
	}
	if o.DeletionTimestamp != nil {
		return providers.LoadBalancerStatus{}, waiting("load balancer "+name+" is being deleted", o.Status.Message)
	}
	if !equalJSON(o.Spec, spec) {
		o.Spec = spec
		if err := r.Client.Update(ctx, &o); err != nil {
			return providers.LoadBalancerStatus{}, err
		}
		return providers.LoadBalancerStatus{}, waiting("load balancer "+name+" changed, asked of "+r.Provider, "")
	}
	switch {
	case o.Status.Phase == v1.RequestFailed:
		return providers.LoadBalancerStatus{}, failed("load balancer", name, o.Status.Message)
	case o.Status.ObservedGeneration < o.Generation || o.Status.Phase != v1.RequestReady:
		return providers.LoadBalancerStatus{}, waiting("load balancer "+name+": waiting for "+r.Provider, o.Status.Message)
	}
	return providers.LoadBalancerStatus{Address: o.Status.Address, AddressIPv6: o.Status.AddressIPv6, SourceRanges: o.Status.SourceRanges}, nil
}

// DeleteLoadBalancer implements providers.LoadBalancers.
func (r *Requests) DeleteLoadBalancer(ctx context.Context, ref providers.LoadBalancerRef) error {
	return r.deleteRequest(ctx, "LoadBalancer", v1.RequestName("lb", ref.ID), func(o any) (string, string) {
		x := o.(*v1.LoadBalancerObject)
		return x.Status.Phase, x.Status.Message
	}, &v1.LoadBalancerObject{})
}

// ── AddressClaim ─────────────────────────────────────────────────────────────

// ReserveAddress implements providers.Addresses.
func (r *Requests) ReserveAddress(ctx context.Context, res providers.AddressReservation) (providers.AddressStatus, error) {
	name := v1.RequestName("addr", res.ID)
	spec := v1.AddressClaimSpec{Class: res.Class, ID: res.ID, Namespace: res.Namespace, IP: res.Name, Region: res.Region,
		Family: res.Family, Address: res.Address, Annotations: res.Annotations}
	var o v1.AddressClaim
	err := r.Client.Get(ctx, "AddressClaim", "", name, &o)
	if client.IsNotFound(err) {
		o = v1.AddressClaim{TypeMeta: tm("AddressClaim"), ObjectMeta: meta.ObjectMeta{Name: name, Finalizers: []string{v1.FinalizerRequest},
			Labels: map[string]string{"kevaso.com/provider": r.Provider}}, Spec: spec}
		if err := r.Client.Create(ctx, &o); err != nil && !client.IsConflict(err) {
			return providers.AddressStatus{}, err
		}
		return providers.AddressStatus{}, waiting("address "+name+" asked of "+r.Provider, "")
	}
	if err != nil {
		return providers.AddressStatus{}, err
	}
	if o.DeletionTimestamp != nil {
		return providers.AddressStatus{}, waiting("address "+name+" is being released", o.Status.Message)
	}
	if !equalJSON(o.Spec, spec) {
		o.Spec = spec
		if err := r.Client.Update(ctx, &o); err != nil {
			return providers.AddressStatus{}, err
		}
		return providers.AddressStatus{}, waiting("address "+name+" changed, asked of "+r.Provider, "")
	}
	switch {
	case o.Status.Phase == v1.RequestFailed:
		return providers.AddressStatus{}, failed("address", name, o.Status.Message)
	case o.Status.ObservedGeneration < o.Generation || o.Status.Phase != v1.RequestReady:
		return providers.AddressStatus{}, waiting("address "+name+": waiting for "+r.Provider, o.Status.Message)
	}
	return providers.AddressStatus{Address: o.Status.Address, Region: o.Status.Region, Handle: o.Status.Handle}, nil
}

// ReleaseAddress implements providers.Addresses: the IP's claim goes; for a class that doesn't
// reserve, the IP's address is its balancer, which goes.
func (r *Requests) ReleaseAddress(ctx context.Context, ref providers.AddressRef) error {
	var lb v1.LoadBalancerObject
	if err := r.Client.Get(ctx, "LoadBalancer", "", v1.RequestName("lb", ref.ID), &lb); err == nil {
		if err := r.DeleteLoadBalancer(ctx, providers.LoadBalancerRef{Class: ref.Class, ID: ref.ID}); err != nil && err != providers.ErrNotFound {
			return err
		}
	}
	return r.deleteRequest(ctx, "AddressClaim", v1.RequestName("addr", ref.ID), func(o any) (string, string) {
		x := o.(*v1.AddressClaim)
		return x.Status.Phase, x.Status.Message
	}, &v1.AddressClaim{})
}

// ── DNSRecord ────────────────────────────────────────────────────────────────

func recordName(rec providers.Record) string {
	return v1.RequestName("dns", rec.Provider, rec.Name, rec.Type)
}

// EnsureRecord implements providers.DNS.
func (r *Requests) EnsureRecord(ctx context.Context, rec providers.Record) error {
	name := recordName(rec)
	spec := v1.DNSRecordSpec{Provider: rec.Provider, Name: rec.Name, Type: rec.Type, Values: slices.Clone(rec.Values), TTL: rec.TTL, Owner: rec.Owner}
	var o v1.DNSRecord
	err := r.Client.Get(ctx, "DNSRecord", "", name, &o)
	if client.IsNotFound(err) {
		o = v1.DNSRecord{TypeMeta: tm("DNSRecord"), ObjectMeta: meta.ObjectMeta{Name: name, Finalizers: []string{v1.FinalizerRequest},
			Labels: map[string]string{"kevaso.com/provider": r.Provider}}, Spec: spec}
		if err := r.Client.Create(ctx, &o); err != nil && !client.IsConflict(err) {
			return err
		}
		return waiting("DNS record "+rec.Type+" "+rec.Name+" asked of "+r.Provider, "")
	}
	if err != nil {
		return err
	}
	if o.DeletionTimestamp != nil {
		return waiting("DNS record "+rec.Name+" is being deleted", o.Status.Message)
	}
	if !equalJSON(o.Spec, spec) {
		o.Spec = spec
		if err := r.Client.Update(ctx, &o); err != nil {
			return err
		}
		return waiting("DNS record "+rec.Type+" "+rec.Name+" changed, asked of "+r.Provider, "")
	}
	switch {
	case o.Status.Phase == v1.RequestFailed:
		return failed("DNS record", rec.Type+" "+rec.Name, o.Status.Message)
	case o.Status.ObservedGeneration < o.Generation || o.Status.Phase != v1.RequestReady:
		return waiting("DNS record "+rec.Type+" "+rec.Name+": waiting for "+r.Provider, o.Status.Message)
	}
	return nil
}

// DeleteRecord implements providers.DNS.
func (r *Requests) DeleteRecord(ctx context.Context, rec providers.Record) error {
	return r.deleteRequest(ctx, "DNSRecord", recordName(rec), func(o any) (string, string) {
		x := o.(*v1.DNSRecord)
		return x.Status.Phase, x.Status.Message
	}, &v1.DNSRecord{})
}

// deleteRequest deletes a request and waits for its provider: done (nil) once it is gone, or once
// the provider said Deleted (the finalizer is then removed); providers.ErrNotFound if there was
// none; providers.ErrInProgress meanwhile.
func (r *Requests) deleteRequest(ctx context.Context, kind, name string, phase func(any) (string, string), into meta.Object) error {
	err := r.Client.Get(ctx, kind, "", name, into)
	if client.IsNotFound(err) {
		return providers.ErrNotFound
	}
	if err != nil {
		return err
	}
	m := into.GetObjectMeta()
	if m.DeletionTimestamp == nil {
		if err := r.Client.Delete(ctx, kind, "", name); err != nil && !client.IsNotFound(err) {
			return err
		}
		return waiting(kind+" "+name+" deleted, waiting for "+r.Provider, "")
	}
	p, msg := phase(into)
	if p != v1.RequestDeleted {
		return waiting(kind+" "+name+": waiting for "+r.Provider+" to remove it", msg)
	}
	m.Finalizers = slices.DeleteFunc(m.Finalizers, func(f string) bool { return f == v1.FinalizerRequest })
	if err := r.Client.Update(ctx, into); err != nil && !client.IsNotFound(err) {
		return err
	}
	return nil
}

var _ Conn = (*Requests)(nil)

// equalJSON reports whether a and b say the same (the spec as stored, against the spec wanted).
func equalJSON(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}
