package apiserver

import (
	"context"
	"net/http"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// checkSiloService keeps a silo's Services (spec.silo: the ones Kevaso makes for a silo's
// spec.services) the silo's: a person or a service account can't make, change or delete one, and
// is told to change the silo instead. kevasod's own components keep them (hosts write no
// Services). obj is nil on a delete.
func checkSiloService(ctx context.Context, old, obj meta.Object) error {
	if id, ok := IdentityFrom(ctx); !ok || !personOrAccount(id) {
		return nil
	}
	if o, ok := old.(*v1.Service); ok && o.OfSilo() {
		verb := "changed"
		if isNil(obj) {
			verb = "deleted"
		}
		return errf(http.StatusForbidden, "SiloService", "service %s is silo %s's (one of its spec.services): it can't be %s on its own. Change the silo's services (kvo apply the silo), or delete the silo",
			o.Name, o.Spec.Silo, verb)
	}
	if o, ok := obj.(*v1.Service); ok && o.OfSilo() {
		return errf(http.StatusForbidden, "SiloService", "service %s: spec.silo is set by Kevaso on a silo's own services; a standalone Service leaves it out (to give a silo a service, add it to the silo's spec.services)", o.Name)
	}
	return nil
}
