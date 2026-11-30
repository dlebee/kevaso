package apiserver

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/store"
	"kevaso.com/core/sdk/ksi"
)

// providerProblems: what CEL can't say about a Provider.
func providerProblems(p *v1.Provider) []string {
	var errs []string
	for _, pfx := range p.Spec.DevicePrefixes {
		if err := ksi.DevicePrefixProblem(pfx); err != nil {
			errs = append(errs, "spec.devicePrefixes: "+err.Error())
		}
	}
	for _, side := range []string{v1.SideNode, v1.SideController} {
		s := p.Side(side)
		if s == nil {
			continue
		}
		if err := s.Needs.Check(p.Name, side); err != nil {
			errs = append(errs, err.Error())
		}
		seen := map[string]bool{}
		for _, src := range s.Sources {
			k := src.OS + "/" + src.Arch
			if seen[k] {
				errs = append(errs, fmt.Sprintf("%sSide.sources: %s twice", side, k))
			}
			seen[k] = true
			if u, err := url.Parse(src.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				errs = append(errs, fmt.Sprintf("%sSide.sources[%s].url %q: an http(s) URL", side, k, src.URL))
			} else if u.User != nil {
				errs = append(errs, fmt.Sprintf("%sSide.sources[%s].url: no credentials in the URL (a Provider is readable by every host)", side, k))
			}
		}
		if side == v1.SideNode && s.Placement != nil {
			errs = append(errs, "nodeSide.placement: only a controller side is placed (the node side runs on every host its hostSelector picks)")
		}
	}
	return errs
}

// storageClassTransition: a StorageClass's volumes were made by its provider's driver.
func storageClassTransition(o, n *v1.StorageClass) []string {
	if o.Spec.Provider != n.Spec.Provider || o.Spec.Driver != n.Spec.Driver {
		return []string{"a StorageClass's provider and driver can't change: its volumes were made by them (make a new class)"}
	}
	return nil
}

// providerSecret reports whether worker host may read secret name of kevaso-system: a StorageClass
// names it (the host's node side mounts the class's volumes with it), or a Provider whose
// controller side may run on the host names it (its supervisor hands it to the side): placed on
// workers and the host is one, or on systemNodes and the host is one, its selectors picking it.
func (s *Server) providerSecret(ctx context.Context, host, name string) bool {
	objs, _, err := s.store.List(ctx, store.Selector{Kind: "StorageClass"})
	if err != nil {
		return false
	}
	for _, o := range objs {
		obj, _, err := v1.Decode(o.Data)
		if c, ok := obj.(*v1.StorageClass); err == nil && ok && c.Spec.SecretRef.Name == name {
			return true
		}
	}
	objs, _, err = s.store.List(ctx, store.Selector{Kind: "Provider"})
	if err != nil {
		return false
	}
	var h *v1.Host
	for _, o := range objs {
		obj, _, err := v1.Decode(o.Data)
		p, ok := obj.(*v1.Provider)
		if err != nil || !ok || p.Spec.SecretRef == nil || p.Spec.SecretRef.Name != name || p.Spec.ControllerSide == nil {
			continue
		}
		if h == nil {
			if h = s.host(ctx, host); h == nil {
				return false
			}
		}
		cs, labels := p.Spec.ControllerSide, v1.HostLabels(h)
		if !selects(cs.HostSelector, labels) || (cs.Placement != nil && !selects(cs.Placement.HostSelector, labels)) {
			continue
		}
		switch cs.PlacedOn() {
		case v1.PlacementWorkers:
			if h.Spec.Components.Worker != nil {
				return true
			}
		case v1.PlacementSystemNodes:
			if h.Spec.Components.ControlPlane != nil {
				return true
			}
		}
	}
	return false
}

func (s *Server) host(ctx context.Context, name string) *v1.Host {
	o, err := s.store.Get(ctx, store.Key{Kind: "Host", Name: name})
	if err != nil {
		return nil
	}
	obj, _, err := v1.Decode(o.Data)
	h, ok := obj.(*v1.Host)
	if err != nil || !ok {
		return nil
	}
	return h
}

// selects reports whether every label of sel is in labels (an empty selector selects all).
func selects(sel, labels map[string]string) bool {
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// providerStatusWrite says why a host may not write this Provider status, or "": a host writes only
// its own entries (its sides' phases), and keeps everyone else's as they are.
func providerStatusWrite(old, next v1.ProviderStatus, host string) string {
	theirs := func(st v1.ProviderStatus) []v1.ProviderHostStatus {
		var out []v1.ProviderHostStatus
		for _, h := range st.Hosts {
			if h.Host != host {
				out = append(out, h)
			}
		}
		return out
	}
	a, b := theirs(old), theirs(next)
	if len(a) != len(b) {
		return "a host writes its own entries of a Provider's status only"
	}
	for i := range a {
		if fmt.Sprint(a[i]) != fmt.Sprint(b[i]) {
			return "a host writes its own entries of a Provider's status only (" + strings.TrimSpace(a[i].Host) + "'s changed)"
		}
	}
	for _, h := range next.Hosts {
		if h.Host == host && h.Active {
			return "a host can't mark its own controller side active: the control plane picks it"
		}
	}
	return ""
}
