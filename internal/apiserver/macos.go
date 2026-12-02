package apiserver

import (
	"context"
	"net/http"
	"strings"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/policy"
)

// macSiloProblems are what a macOS silo (runtime tart) can't have yet: ports and a service (a
// macOS guest is on its Mac's own NAT, with no cluster address). Everything else it takes (ADR
// 0012): file, once and env on a RAM disk in the guest; broker, sign and proxy at the Mac's local
// endpoint; intercept and EgressPolicy through the Mac's pf and egress gate. Refusing the rest
// keeps it from looking done when it isn't. Pure.
func macSiloProblems(silo *v1.Silo, _ []*v1.EgressPolicy) []string {
	var out []string
	if len(silo.Spec.Ports) > 0 || len(silo.Spec.Services) > 0 {
		out = append(out, "tart: a macOS silo has no cluster address yet (a Mac isn't on the mesh), so it can't declare ports or a service; reach it with kvo exec, kvo ssh and kvo cp")
	}
	return out
}

// checkEgressPolicyFit refuses an EgressPolicy that selects an OpenShell silo with a rule OpenShell
// can't enforce (an address range, UDP, no ports): the same refusal the silo's own write gets.
// (A macOS silo's egress is the Mac's pf and gate: any rule.)
func (s *Server) checkEgressPolicyFit(ctx context.Context, t target, obj meta.Object) error {
	p, ok := obj.(*v1.EgressPolicy)
	if !ok {
		return nil
	}
	silos, err := listAs[*v1.Silo](ctx, s.store, "Silo")
	if err != nil {
		return err
	}
	var problems []string
	for _, silo := range silos {
		switch {
		case !p.Selects(silo):
		case policy.SelfEnforced(silo.Spec.Runtime):
			if _, why := policy.For(silo, []*v1.EgressPolicy{p}, nil); len(why) > 0 {
				problems = append(problems, "silo "+silo.Name+": "+strings.Join(why, "; "))
			}
		}
	}
	if len(problems) > 0 {
		return errf(http.StatusUnprocessableEntity, "Invalid", "EgressPolicy %s selects OpenShell silos it can't be enforced on: %s", t.name, strings.Join(problems, "; "))
	}
	return nil
}
