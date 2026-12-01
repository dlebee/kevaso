package apiserver

import (
	"context"
	"net/http"
	"strings"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/policy"
)

// macSiloProblems are what a macOS silo (runtime tart) can't have yet. Each would be accepted and
// then silently not done: a macOS guest isn't on the cluster's network (no mesh on a Mac, no
// silo address), and restricting egress and the local endpoint are the Linux host's (its firewall,
// egress gate and agent) or OpenShell's. file, once and env secrets it takes: the agent writes them
// into a RAM disk in the guest (v1.TartRoot). Tart's guest reaches the internet through softnet, which
// Kevaso can't narrow, and Kevaso writes nothing into it. Refusing them keeps a restriction or a
// secret from looking enforced when it isn't. egress are the namespace's EgressPolicies. Pure.
func macSiloProblems(silo *v1.Silo, egress []*v1.EgressPolicy) []string {
	var out []string
	if len(silo.Spec.Ports) > 0 || len(silo.Spec.Services) > 0 {
		out = append(out, "tart: a macOS silo has no cluster address yet (a Mac isn't on the mesh), so it can't declare ports or a service; reach it with kvo exec, kvo ssh and kvo cp")
	}
	for _, e := range silo.Spec.Secrets { // file, once and env are written into the guest's RAM disk
		switch d := e.Delivery(); d {
		case v1.DeliverBroker, v1.DeliverSign, v1.DeliverProxy, v1.DeliverIntercept:
			out = append(out, "tart: secret "+e.Name+": deliver "+d+" isn't on macOS silos yet (it needs the local endpoint or the egress gate on the Mac): deliver it as a file, once or env")
		}
	}
	if eg := v1.EgressOf(silo, egress); eg.Restricted {
		out = append(out, "tart: egress policy "+strings.Join(eg.Policies, ", ")+" selects this macOS silo, and tart can't restrict its egress (its guest reaches the internet through softnet, which Kevaso can't narrow): change the silo's labels or the policy's siloSelector")
	}
	return out
}

// checkEgressPolicyFit refuses an EgressPolicy that would select a macOS silo of its namespace
// (tart can't restrict a guest's egress, so the policy would look enforced and not be), or that
// selects an OpenShell silo with a rule OpenShell can't enforce (an address range, UDP, no ports):
// the same refusal the silo's own write gets.
func (s *Server) checkEgressPolicyFit(ctx context.Context, t target, obj meta.Object) error {
	p, ok := obj.(*v1.EgressPolicy)
	if !ok {
		return nil
	}
	silos, err := listAs[*v1.Silo](ctx, s.store, "Silo")
	if err != nil {
		return err
	}
	var macs, problems []string
	for _, silo := range silos {
		switch {
		case !p.Selects(silo):
		case silo.Spec.Runtime == v1.RuntimeTart:
			macs = append(macs, silo.Name)
		case policy.SelfEnforced(silo.Spec.Runtime):
			if _, why := policy.For(silo, []*v1.EgressPolicy{p}, nil); len(why) > 0 {
				problems = append(problems, "silo "+silo.Name+": "+strings.Join(why, "; "))
			}
		}
	}
	if len(problems) > 0 {
		return errf(http.StatusUnprocessableEntity, "Invalid", "EgressPolicy %s selects OpenShell silos it can't be enforced on: %s", t.name, strings.Join(problems, "; "))
	}
	if len(macs) > 0 {
		return errf(http.StatusUnprocessableEntity, "Invalid", "EgressPolicy %s selects macOS silo %s, and tart can't restrict its egress (its guest reaches the internet through softnet, which Kevaso can't narrow): narrow the siloSelector",
			t.name, strings.Join(macs, ", "))
	}
	return nil
}
