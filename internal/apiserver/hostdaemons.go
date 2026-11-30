package apiserver

import (
	"context"
	"fmt"
	"net/http"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/pki"
)

// HostDaemons are kevasod's record of the provider sides it runs (api/v1/hostdaemon.go). Only
// Kevaso writes them: each worker its own host's (hostDaemonWrite), the control plane the rest
// (the active flag, removing those whose Provider or Host is gone). People only read them.

// hostDaemonProblems: what CEL can't say about a HostDaemon.
func hostDaemonProblems(hd *v1.HostDaemon) []string {
	var errs []string
	if want := v1.HostDaemonName(hd.Spec.Provider, hd.Spec.Side, hd.Spec.Host); hd.Name != want {
		errs = append(errs, fmt.Sprintf("a HostDaemon is named PROVIDER.SIDE.HOST: %s, not %s", want, hd.Name))
	}
	if hd.Spec.Side != v1.SideNode && hd.Spec.Side != v1.SideController {
		errs = append(errs, fmt.Sprintf("spec.side %q: node or controller", hd.Spec.Side))
	}
	return errs
}

// hostDaemonWrite says why worker host id may not make this change to a HostDaemon (old nil: a
// create; next nil: a delete), or nil: a host writes only its own host's, and never the active
// flag, which is the leader's.
func hostDaemonWrite(id pki.Identity, old, next *v1.HostDaemon) error {
	for _, hd := range []*v1.HostDaemon{old, next} {
		if hd != nil && hd.Spec.Host != id.Name {
			return errf(http.StatusForbidden, "Forbidden", "%s: host %s writes its own host daemons only, not %s's (%s)", id, id.Name, hd.Spec.Host, hd.Name)
		}
	}
	if next != nil {
		was := false
		if old != nil {
			was = old.Status.Active
		}
		if next.Status.Active != was {
			return errf(http.StatusForbidden, "Forbidden", "%s: a host can't mark a side active: the leader picks the controller side it uses", id)
		}
	}
	return nil
}

// workerHostDaemon is the worker identity behind a write, if the caller is one.
func workerHostDaemon(ctx context.Context) (pki.Identity, bool) {
	id, ok := IdentityFrom(ctx)
	return id, ok && id.Type == "host" && id.Role == "worker"
}

// isHost reports whether the caller is a host's certificate.
func isHost(ctx context.Context) bool {
	id, ok := IdentityFrom(ctx)
	return ok && id.Type == "host"
}

// daemonRelations are the HostDaemons a worker may read: its own host's.
func (s *Server) daemonRelations(ctx context.Context, host string) (map[string]int64, error) {
	objs, err := s.listStored(ctx, "HostDaemon", "")
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, o := range objs {
		hd, err := decodeStore[v1.HostDaemon](o)
		if err != nil {
			return nil, err
		}
		if hd.Spec.Host == host {
			bump(out, objKey("", hd.Name), o.Revision)
		}
	}
	return out, nil
}
