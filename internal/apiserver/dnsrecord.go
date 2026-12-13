package apiserver

import (
	"context"
	"net/http"
	"reflect"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/rbac"
)

// checkPublishDNS: a DNSRecord is public, so a person writing one (a new record, or a change to
// what it publishes) needs create on dnsrecords/publish in its namespace, on top of writing it,
// as an Ingress on a public class needs ingresses/publish-public. The built-in admin role has it;
// editor doesn't. Records an Ingress makes are written by the control plane.
func (s *Server) checkPublishDNS(ctx context.Context, t target, obj meta.Object) error {
	r, ok := obj.(*v1.DNSRecord)
	if !ok || t.status {
		return nil
	}
	user, isPerson := person(ctx)
	if !isPerson || s.auth == nil {
		return nil
	}
	if old, err := s.store.Get(ctx, t.key()); err == nil { // publishes the same as before: nothing new
		if prev, _, err := v1.Decode(old.Data); err == nil && reflect.DeepEqual(prev.(*v1.DNSRecord).Spec, r.Spec) {
			return nil
		}
	}
	p, err := s.policy.Policy(ctx)
	if err != nil {
		return err
	}
	d := p.Authorize(rbac.Attributes{User: user, Groups: GroupsFrom(ctx), Verb: "create", Resource: v1.ResourceDNSPublish, Namespace: t.namespace})
	if !d.Allowed {
		return errf(http.StatusForbidden, "Forbidden", "%s may not publish DNS record %s (needs create on %s): %s", user, r.Name, v1.ResourceDNSPublish, d.Reason)
	}
	return nil
}
