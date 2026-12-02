package v1

import (
	"sort"

	"kevaso.com/core/api/meta"
)

// EgressPolicy limits what silos reach outside the cluster (design §7.1), as a Kubernetes
// NetworkPolicy's egress does: a silo no EgressPolicy selects reaches anything outside (never the
// cluster's own ranges nor its host's own addresses); once one or more select it, it reaches only
// the union of what they list. Ingress is the silo's own (its services' allowFrom), default deny.
// Namespaced: a policy selects silos of its own namespace only.
type EgressPolicy struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            EgressPolicySpec `json:"spec"`
}

// EgressPolicySpec is which silos and where they may go.
type EgressPolicySpec struct {
	// SiloSelector: the silos (of this namespace) carrying every one of these labels; empty, every
	// silo of the namespace.
	SiloSelector map[string]string `json:"siloSelector,omitempty"`
	// Egress is what the selected silos may reach; empty, nothing outside the cluster.
	Egress []EgressRule `json:"egress,omitempty"`
}

// EgressRule opens outbound traffic to a destination. To is a CIDR (raw TCP/UDP, enforced by the
// host firewall) or a host name (TLS only, checked by the egress gate against the name the client
// asks for, so a name never opens more than itself).
type EgressRule struct {
	To        string   `json:"to"`
	Ports     []string `json:"ports,omitempty"`     // "443", "30000-30100"; default: all (CIDR), 443 (name)
	Protocols []string `json:"protocols,omitempty"` // tcp, udp; default tcp (names: tcp only)
}

// Selects reports whether the policy applies to silo s: same namespace, every selector label on
// it. Pure.
func (p *EgressPolicy) Selects(s *Silo) bool {
	if p.Namespace != s.Namespace {
		return false
	}
	for k, v := range p.Spec.SiloSelector {
		if got, ok := s.Labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// EgressPoliciesFor are the policies that select s, by name. Pure.
func EgressPoliciesFor(s *Silo, all []*EgressPolicy) []*EgressPolicy {
	var out []*EgressPolicy
	for _, p := range all {
		if p.Selects(s) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SiloEgress is what silo s may reach outside the cluster: Restricted false, anything (no policy
// selects it); otherwise only Rules, the union of the selecting policies' rules. Pure.
type SiloEgress struct {
	Restricted bool
	Rules      []EgressRule
	Policies   []string // the selecting policies' names
}

// EgressOf is s's egress under the namespace's policies. Pure.
func EgressOf(s *Silo, all []*EgressPolicy) SiloEgress {
	var out SiloEgress
	for _, p := range EgressPoliciesFor(s, all) {
		out.Restricted = true
		out.Policies = append(out.Policies, p.Name)
		out.Rules = append(out.Rules, p.Spec.Egress...)
	}
	return out
}
