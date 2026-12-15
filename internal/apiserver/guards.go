package apiserver

import (
	"context"
	"fmt"
	"net/http"
	"slices"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// Guards (ADR 0005 §9a): the built-in checks that stand for a privilege — exposing silos publicly,
// publishing on a public ingress class, using secrets — and the ones that refuse
// what a runtime or its storage can't do. They run on the object as it will be stored: after
// schema defaults and mutation policies, before the kind's CEL rules and validation policies. So a
// mutation policy can't get a write past them: whatever it changes is checked as if the writer
// had sent it.

// The same holds for the checks on what can't change and on a KindDefinition's names: a policy
// could otherwise rewrite a VMImage's version or shadow a built-in kind after they were checked.

// guard runs every built-in guard on a main-resource write (status writes don't change the spec).
// old is nil on create.
func (s *Server) guard(ctx context.Context, t target, old, obj meta.Object) error {
	if t.status {
		return nil
	}
	if err := checkSiloService(ctx, old, obj); err != nil {
		return err
	}
	if !isNil(old) {
		if errs := transition(old, obj); len(errs) > 0 {
			return errf(http.StatusUnprocessableEntity, "Invalid", "%s %s: %s", t.kind.Kind, obj.GetObjectMeta().Name, joinMessages(errs))
		}
	}
	if err := checkRestartMidMove(old, obj); err != nil {
		return err
	}
	if d, ok := obj.(*v1.KindDefinition); ok {
		prev, _ := old.(*v1.KindDefinition)
		if err := s.checkDefinition(ctx, d, prev); err != nil {
			return err
		}
	}
	if err := s.checkEscalation(ctx, t, old, obj); err != nil {
		return err
	}
	if err := checkLoosening(ctx, old, obj); err != nil {
		return err
	}
	for _, check := range []func(context.Context, target, meta.Object) error{
		s.checkExposure,
		s.checkClusterHostPorts,
		s.checkPublishPublic,
		s.checkPublishDNS,
		s.checkHostAssignment,
		s.checkSecretUse,
		s.checkEgressPolicyFit,
		s.checkOpenShellPolicyNames,
		s.checkImages,
		s.checkRuntimeFit,
		s.checkIPs,
		s.checkProviders,
		func(_ context.Context, t target, obj meta.Object) error { return s.checkMovability(t, obj) },
		func(_ context.Context, t target, obj meta.Object) error { return s.checkLease(t, obj) },
		s.checkControlPlaneLoss,
		s.checkVolumeLabels,
		s.checkRouting,
		s.checkServiceName,
	} {
		if err := check(ctx, t, obj); err != nil {
			return err
		}
	}
	return nil
}

// privileges sums up what the guards look at in an object: how it exposes silos, which ingress
// class it's on, which secrets a silo uses (and how) and the service account it runs as.
func privileges(obj meta.Object) string {
	p := exposure(obj)
	if f := exposureFacts(obj); f != "" {
		p += "|" + f
	}
	switch o := obj.(type) {
	case *v1.Silo:
		op := slices.Clone(o.Spec.OpenShellPolicies)
		slices.Sort(op)
		p += secretPrivileges(&o.Spec) + fmt.Sprint("|openshellPolicies:", op) + pullOf(o.Spec)
	case *v1.SiloSet:
		op := slices.Clone(o.Spec.Template.OpenShellPolicies)
		slices.Sort(op)
		p += secretPrivileges(&o.Spec.Template.SiloSpec) + fmt.Sprint("|openshellPolicies:", op) + pullOf(o.InstanceSpec())
	case *v1.Ingress:
		p += "|class:" + o.Spec.IngressClass
	case *v1.DNSRecord: // what it publishes: a policy must not change it for a write nobody checks
		p += fmt.Sprint("|dns:", o.Spec.Provider, " ", v1.NormalizeDNS(o.Spec.Name), " ", o.Spec.Target.String(), " ", o.Spec.Type, " ", o.Spec.Values)
	case *v1.ServiceAccount:
		p += fmt.Sprint("|imagePullSecrets:", o.ImagePullSecrets)
	}
	return p + namedIPs(obj)
}

// secretPrivileges is which secrets a silo spec uses, each way and key (sorted), and as whom.
func secretPrivileges(sp *v1.SiloSpec) string {
	uses := sp.SecretUses()
	var parts []string
	for _, name := range sp.SecretNames() {
		for _, u := range uses[name] {
			parts = append(parts, name+"/"+u.Mode+"/"+u.Key)
		}
	}
	slices.Sort(parts)
	return fmt.Sprint("|secrets:", parts, "|serviceAccount:", sp.ServiceAccount)
}

// checkMutatedPrivileges refuses what a mutation policy changed about privileges on a write by a
// caller the guards don't ask RBAC about (the admin socket, kevasod's own controllers, hosts): for
// them a guard has nobody to check, so a policy must not hand them anything new. A person's write
// needs nothing here: the guards check them on the object as mutated.
func (s *Server) checkMutatedPrivileges(ctx context.Context, t target, before string, obj meta.Object) error {
	if s.auth == nil {
		return nil
	}
	if _, isPerson := person(ctx); isPerson {
		return nil
	}
	if after := privileges(obj); after != before {
		return errf(http.StatusForbidden, "Forbidden", "%s %s: mutation policies changed what it exposes or which secrets it uses (%s → %s), on a write by the control plane: policies can't grant privileges",
			t.kind.Kind, obj.GetObjectMeta().Name, before, after)
	}
	return nil
}

// checkMutatedSecretValue: a secret's value is taken out before policies run (it's sealed, never
// stored); a policy that sets one would store it in the clear.
func checkMutatedSecretValue(obj meta.Object) error {
	if sec, ok := obj.(*v1.Secret); ok && (sec.Spec.Data != nil || sec.Spec.SetData != nil || sec.Spec.RemoveKeys != nil) {
		return errf(http.StatusUnprocessableEntity, "Invalid", "Secret %s: a mutation policy set spec.data, spec.setData or spec.removeKeys: values are never set by policies", sec.Name)
	}
	return nil
}

// namedIPs are the IPs an object names, for privileges: naming one needs use on it.
func namedIPs(obj meta.Object) string {
	switch o := obj.(type) {
	case *v1.Silo:
		if n := v1.SiloIPs(o); len(n) > 0 {
			return "|ips:" + fmt.Sprint(n)
		}
	case *v1.SiloSet:
		if o.Spec.IPs != "" {
			return "|ipsets:" + o.Spec.IPs
		}
	case *v1.Service:
		if n := o.Spec.LoadBalancerIP(); n != "" {
			return "|ips:" + n
		}
	}
	return ""
}

// checkRestartMidMove refuses a new spec.restart while the silo moves (kvo move, a drain's
// handoff): its copy is between hosts, and the host it lands on starts it afresh anyway. A stamp
// set before the move is applied where it lands (a fresh copy counts as a restart).
func checkRestartMidMove(old, obj meta.Object) error {
	o, ok := old.(*v1.Silo)
	if !ok || isNil(old) {
		return nil
	}
	n := obj.(*v1.Silo)
	if n.Spec.Restart == o.Spec.Restart || o.Status.MovingFrom == "" {
		return nil
	}
	onto := o.Status.Host
	if onto == "" {
		onto = "a host not chosen yet"
	}
	return errf(http.StatusConflict, "Moving", "silo %s/%s is moving (from %s, onto %s): a restart waits until it has landed; ask again then (it starts afresh where it lands anyway)",
		n.Namespace, n.Name, o.Status.MovingFrom, onto)
}
