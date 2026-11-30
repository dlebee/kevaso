package apiserver

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"kevaso.com/core/api/meta"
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
	if strings.Join(old.DNS, ",") != strings.Join(next.DNS, ",") {
		return "a host can't change the DNS names a Provider serves: the control plane writes them"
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
	// Active is the control plane's: a host's write may carry it as it read it (or clear it, when
	// its side is no longer Registered), never set it.
	wasActive := map[string]bool{}
	for _, h := range old.Hosts {
		if h.Host == host && h.Active {
			wasActive[h.Side] = true
		}
	}
	for _, h := range next.Hosts {
		if h.Host == host && h.Active && !wasActive[h.Side] {
			return "a host can't mark its own controller side active: the control plane picks it"
		}
	}
	return ""
}

// checkDeleteInUse refuses deleting a Provider a StorageClass names, and a StorageClass a silo's
// volume is on: their volumes would be left with nothing to reach them.
func (s *Server) checkDeleteInUse(ctx context.Context, obj meta.Object) error {
	switch o := obj.(type) {
	case *v1.Provider:
		if users := s.providerUsers(ctx, o); len(users) > 0 {
			return errf(http.StatusConflict, "InUse", "provider %s is in use: %s; delete or change those first. What it made (volumes, balancers, addresses, records) is deleted at the provider only while it runs: deleting it first would leave those there, and what uses them waiting for good", o.Name, strings.Join(users, "; "))
		}
	case *v1.StorageVolume:
		if r := o.Spec.ClaimRef; r != nil {
			return errf(http.StatusConflict, "InUse", "Volume %s is bound to claim %s/%s: delete the claim (the Volume then follows its reclaimPolicy: %s)", o.Name, r.Namespace, r.Name, o.Reclaim())
		}
	case *v1.StorageClass:
		var users []string
		for _, so := range s.listKind(ctx, "Silo") {
			silo, ok := so.(*v1.Silo)
			if !ok {
				continue
			}
			on := false
			for _, v := range v1.PluginVolumes(silo) {
				on = on || v.Class == o.Name
			}
			for _, v := range silo.Status.Volumes {
				on = on || v.Class == o.Name
			}
			if on {
				users = append(users, silo.Namespace+"/"+silo.Name)
			}
		}
		if len(users) > 0 {
			sort.Strings(users)
			return errf(http.StatusConflict, "InUse", "StorageClass %s is in use: the volumes of silo %s are on it; delete those silos (or their volumes) first", o.Name, strings.Join(users, ", "))
		}
		var data []string // claims and Volumes on it: their data was made by its driver
		for _, co := range s.listKind(ctx, "VolumeClaim") {
			if cl, ok := co.(*v1.VolumeClaim); ok && cl.Spec.Class == o.Name {
				data = append(data, "claim "+cl.Namespace+"/"+cl.Name)
			}
		}
		for _, vo := range s.listKind(ctx, "Volume") {
			if vol, ok := vo.(*v1.StorageVolume); ok && vol.Spec.Class == o.Name {
				data = append(data, "Volume "+vol.Name)
			}
		}
		if len(data) > 0 {
			sort.Strings(data)
			return errf(http.StatusConflict, "InUse", "StorageClass %s is in use: %s are on it; delete those first (a Volume's data is deleted through its class)", o.Name, strings.Join(data, ", "))
		}
	}
	return nil
}

// providerUsers says what uses provider p: StorageClasses naming it; silos, SiloSets and Services
// whose load balancer it makes; IPs of type Provider and dynamic IPSets it holds addresses for; and
// IngressClasses publishing DNS through it (one of the DNS names it serves, status.dns, or its own
// name). Objects being deleted count: what backs them is deleted through the provider too.
func (s *Server) providerUsers(ctx context.Context, p *v1.Provider) []string {
	kinds := map[string][]string{}
	add := func(kind, name string) { kinds[kind] = append(kinds[kind], name) }
	lb := func(svcs []v1.SiloService) bool {
		for _, sv := range svcs {
			if sv.LoadBalancer != nil && sv.LoadBalancer.Provider == p.Name {
				return true
			}
		}
		return false
	}
	dns := map[string]bool{p.Name: true}
	for _, d := range p.Status.DNS {
		dns[d] = true
	}
	for _, kind := range []string{"StorageClass", "Silo", "SiloSet", "Service", "IP", "IPSet", "IngressClass"} {
		for _, o := range s.listKind(ctx, kind) {
			switch x := o.(type) {
			case *v1.StorageClass:
				if x.Spec.Provider == p.Name {
					add("StorageClass", x.Name)
				}
			case *v1.Silo:
				if lb(x.Spec.Services) {
					add("silo (its load balancer)", x.Namespace+"/"+x.Name)
				}
			case *v1.SiloSet:
				if lb(x.Spec.Template.Services) {
					add("SiloSet (its load balancers)", x.Namespace+"/"+x.Name)
				}
			case *v1.Service:
				if x.Spec.LoadBalancer != nil && x.Spec.LoadBalancer.Provider == p.Name {
					add("Service (its load balancer)", x.Namespace+"/"+x.Name)
				}
			case *v1.IP:
				if x.Spec.Type == v1.IPTypeProvider && x.Spec.Provider == p.Name {
					add("IP", x.Namespace+"/"+x.Name)
				}
			case *v1.IPSet:
				if x.Spec.Provider == p.Name {
					add("IPSet", x.Namespace+"/"+x.Name)
				}
			case *v1.IngressClass:
				if x.Spec.DNS != nil && dns[x.Spec.DNS.Provider] {
					add("IngressClass (its DNS)", x.Name)
				}
			}
		}
	}
	var out []string
	for kind, names := range kinds {
		sort.Strings(names)
		out = append(out, kind+" "+strings.Join(names, ", "))
	}
	sort.Strings(out)
	return out
}

func (s *Server) listKind(ctx context.Context, kind string) []meta.Object {
	objs, _, err := s.store.List(ctx, store.Selector{Kind: kind})
	if err != nil {
		return nil
	}
	var out []meta.Object
	for _, o := range objs {
		if obj, _, err := v1.Decode(o.Data); err == nil {
			out = append(out, obj)
		}
	}
	return out
}
