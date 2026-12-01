package apiserver

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/controllers/provider"
	"kevaso.com/core/internal/store"
)

// fillClaims writes into a silo's (or a SiloSet template's) claim volumes the class and size of
// the claim each names (the owner's P2: silos only reference claims, and a person makes the claim
// first). Whatever reads a silo then sees its volumes' classes without looking claims up. A class
// written beside a claim must be the claim's. Spec writes only.
func (s *Server) fillClaims(ctx context.Context, obj meta.Object) error {
	switch o := obj.(type) {
	case *v1.Silo:
		for i := range o.Spec.Volumes {
			v := &o.Spec.Volumes[i]
			if v.Claim == "" {
				return errf(http.StatusUnprocessableEntity, "Invalid", "Silo %s: volume %s names no claim: every volume is a VolumeClaim's (make one, then name it: claim: NAME)", o.Name, v.Name)
			}
			c, err := s.claim(ctx, o.Namespace, v.Claim)
			if err != nil {
				return err
			}
			if c == nil {
				return errf(http.StatusUnprocessableEntity, "Invalid", "Silo %s: volume %s: claim %s isn't in namespace %s: make the VolumeClaim first", o.Name, v.Name, v.Claim, o.Namespace)
			}
			if users := s.claimUsers(ctx, o.Namespace, v.Claim, o.Name); len(users) > 0 {
				return errf(http.StatusConflict, "InUse", "Silo %s: volume %s: claim %s is used by silo %s: a claim's volume is one silo's at a time", o.Name, v.Name, v.Claim, strings.Join(users, ", "))
			}
			if err := fillFrom(o.Name, v, c.Spec); err != nil {
				return err
			}
		}
	case *v1.SiloSet:
		tpl := map[string]v1.VolumeClaimSpec{}
		for _, ct := range o.Spec.VolumeClaimTemplates {
			tpl[ct.Name] = ct.Spec
		}
		for i := range o.Spec.Template.Volumes {
			v := &o.Spec.Template.Volumes[i]
			if v.Claim == "" {
				return errf(http.StatusUnprocessableEntity, "Invalid", "SiloSet %s: volume %s names no claim: every volume is one of spec.volumeClaimTemplates (each instance gets its own claim from it)", o.Name, v.Name)
			}
			spec, ok := tpl[v.Claim]
			if !ok {
				return errf(http.StatusUnprocessableEntity, "Invalid", "SiloSet %s: volume %s: claim %s isn't one of spec.volumeClaimTemplates (each instance gets its own claim from a template)", o.Name, v.Name, v.Claim)
			}
			if err := fillFrom(o.Name, v, spec); err != nil {
				return err
			}
		}
	}
	return nil
}

// claimGrowth refuses a claim asking for more (its size grown: transition already refuses less)
// unless its class says allowVolumeExpansion (the local class too, by its object).
func (s *Server) claimGrowth(ctx context.Context, old, obj meta.Object) error {
	if o, ok := old.(*v1.SiloSet); ok {
		return s.templateGrowth(ctx, o, obj.(*v1.SiloSet))
	}
	o, ok := old.(*v1.VolumeClaim)
	n, ok2 := obj.(*v1.VolumeClaim)
	if !ok || !ok2 || o.Spec.Size == n.Spec.Size {
		return nil
	}
	sc, err := s.storageClassNamed(ctx, n.Spec.Class)
	if err != nil {
		return err
	}
	if sc == nil || !sc.Spec.AllowVolumeExpansion {
		return errf(http.StatusUnprocessableEntity, "Invalid", "VolumeClaim %s: class %s doesn't allow a claim to grow (its StorageClass says allowVolumeExpansion: true when it does)", n.Name, n.Spec.Class)
	}
	return nil
}

// templateGrowth refuses a volumeClaimTemplate asking for more unless its class allows its claims
// to grow (the SiloSet controller then grows every instance's claim).
func (s *Server) templateGrowth(ctx context.Context, old, next *v1.SiloSet) error {
	was := map[string]string{}
	for _, ct := range old.Spec.VolumeClaimTemplates {
		was[ct.Name] = ct.Spec.Size
	}
	for _, ct := range next.Spec.VolumeClaimTemplates {
		if size, ok := was[ct.Name]; !ok || size == ct.Spec.Size {
			continue
		}
		sc, err := s.storageClassNamed(ctx, ct.Spec.Class)
		if err != nil {
			return err
		}
		if allows := sc != nil && sc.Spec.AllowVolumeExpansion; !allows {
			return errf(http.StatusUnprocessableEntity, "Invalid", "SiloSet %s: volumeClaimTemplate %s: class %s doesn't allow a claim to grow (its StorageClass says allowVolumeExpansion: true when it does)", next.Name, ct.Name, ct.Spec.Class)
		}
	}
	return nil
}

// storageClassNamed is the stored StorageClass name, or nil.
func (s *Server) storageClassNamed(ctx context.Context, name string) (*v1.StorageClass, error) {
	o, err := s.store.Get(ctx, store.Key{Kind: "StorageClass", Name: name})
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	obj, _, err := v1.Decode(o.Data)
	if err != nil {
		return nil, err
	}
	sc, _ := obj.(*v1.StorageClass)
	return sc, nil
}

func fillFrom(silo string, v *v1.Volume, c v1.VolumeClaimSpec) error {
	if v.Class != "" && v.Class != c.Class {
		return errf(http.StatusUnprocessableEntity, "Invalid", "%s: volume %s: class %s, but its claim %s is on %s (leave class out: it comes from the claim)", silo, v.Name, v.Class, v.Claim, c.Class)
	}
	v.Class, v.Size = c.Class, c.Size
	return nil
}

// claimUsers are the other silos of ns that use claim (their spec, or their status while they let
// go of it): provider.ClaimUsers, without silo itself.
func (s *Server) claimUsers(ctx context.Context, ns, claim, silo string) []string {
	var silos []*v1.Silo
	for _, o := range s.listKind(ctx, "Silo") {
		if x, ok := o.(*v1.Silo); ok && x.Name != silo {
			silos = append(silos, x)
		}
	}
	return provider.ClaimUsers(silos, ns, claim)
}

// claim is the stored VolumeClaim ns/name, or nil.
func (s *Server) claim(ctx context.Context, ns, name string) (*v1.VolumeClaim, error) {
	o, err := s.store.Get(ctx, store.Key{Kind: "VolumeClaim", Namespace: ns, Name: name})
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	obj, _, err := v1.Decode(o.Data)
	if err != nil {
		return nil, err
	}
	c, _ := obj.(*v1.VolumeClaim)
	return c, nil
}
