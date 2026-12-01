// Package policy turns the EgressPolicies that select a silo and its OpenShellPolicies into the
// policy of a runtime that enforces egress itself (OpenShell, research E037), and says what such
// a runtime can't enforce.
package policy

import (
	"fmt"
	"sort"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

// maxPolicyPorts is the most ports one egress rule may open on a runtime that lists them one by one.
const maxPolicyPorts = 16

// For turns the EgressPolicies that select a silo and its OpenShellPolicies into one runtime
// policy (OpenShell: research E037). It returns what the runtime can't enforce as problems, so
// they're reported rather than silently not opened: address ranges (only single addresses), UDP,
// and rules with no ports. A policy name with no object is skipped. A silo no EgressPolicy
// selects gets no endpoint from them: OpenShell allows only what its policy lists, so it reaches
// nothing outside but its OpenShellPolicies' endpoints (it has no "anything"). Pure.
func For(s *v1.Silo, egress []*v1.EgressPolicy, policies []*v1.OpenShellPolicy) (kri.Policy, []string) {
	var p kri.Policy
	var problems []string
	seen := map[kri.Endpoint]bool{}
	add := func(e kri.Endpoint) {
		if !seen[e] {
			seen[e] = true
			p.Egress = append(p.Egress, e)
		}
	}
	for _, ep := range v1.EgressPoliciesFor(s, egress) {
		for _, r := range ep.Spec.Egress {
			e, err := r.Parse()
			if err != nil {
				problems = append(problems, fmt.Sprintf("egress policy %s: %v", ep.Name, err))
				continue
			}
			host := e.Host
			if host == "" {
				if e.Prefix.Bits() != e.Prefix.Addr().BitLen() {
					problems = append(problems, fmt.Sprintf("egress policy %s: %s is an address range; %s opens single addresses and names only", ep.Name, r.To, s.Spec.Runtime))
					continue
				}
				host = e.Prefix.Addr().String()
			}
			for _, proto := range e.Protocols {
				if proto != "tcp" {
					problems = append(problems, fmt.Sprintf("egress policy %s: %s %s: %s has no UDP", ep.Name, proto, r.To, s.Spec.Runtime))
				}
			}
			if !contains(e.Protocols, "tcp") {
				continue
			}
			ports := e.Ports
			if len(ports) == 0 {
				problems = append(problems, fmt.Sprintf("egress policy %s: %s needs ports on %s (it lists them one by one)", ep.Name, r.To, s.Spec.Runtime))
				continue
			}
			n := 0
			for _, pr := range ports {
				n += pr.To - pr.From + 1
			}
			if n > maxPolicyPorts {
				problems = append(problems, fmt.Sprintf("egress policy %s: %s opens %d ports; at most %d on %s", ep.Name, r.To, n, maxPolicyPorts, s.Spec.Runtime))
				continue
			}
			for _, pr := range ports {
				for port := pr.From; port <= pr.To; port++ {
					add(kri.Endpoint{Host: host, Port: port})
				}
			}
		}
	}
	for _, op := range v1.PoliciesFor(s, policies) {
		for _, rule := range op.Spec.NetworkPolicies {
			nr := kri.NetworkRule{Name: "osp_" + op.Name + "_" + rule.Name}
			for _, e := range rule.Endpoints {
				nr.Endpoints = append(nr.Endpoints, kri.RuleEndpoint{
					Host: e.Host, Port: e.Port, Protocol: e.Protocol, Path: e.Path, Access: e.Access,
				})
			}
			for _, b := range rule.Binaries {
				nr.Binaries = append(nr.Binaries, b.Path)
			}
			p.Rules = append(p.Rules, nr)
		}
	}
	sort.Slice(p.Egress, func(i, j int) bool {
		a, b := p.Egress[i], p.Egress[j]
		return a.Host < b.Host || (a.Host == b.Host && a.Port < b.Port)
	})
	return p, problems
}

// SecretProblems are the silo's secrets a runtime that enforces egress itself can't deliver.
// file and once are written through exec into the sandbox's /dev/shm, as its own user
// (v1.TmpfsRoot); env and envFrom go with the sandbox's create; broker, sign and proxy go through
// its host's sandbox endpoint (its identity token added by OpenShell). intercept is the one it
// can't: OpenShell's own proxy terminates the sandbox's TLS, so Kevaso's gate never sees it. Pure.
func SecretProblems(s *v1.Silo) []string {
	var out []string
	for _, e := range s.Spec.Secrets {
		if e.Delivery() == v1.DeliverIntercept {
			out = append(out, fmt.Sprintf("secret %s: deliver: intercept is not supported by this runtime (%s): use proxy, broker or env instead", e.Name, s.Spec.Runtime))
		}
	}
	return out
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// Check is what admission refuses for this silo: what For can't enforce, and any secret.
func Check(s *v1.Silo, egress []*v1.EgressPolicy, policies []*v1.OpenShellPolicy) []string {
	_, problems := For(s, egress, policies)
	return append(problems, SecretProblems(s)...)
}

// SelfEnforced reports whether a runtime enforces egress itself (no host firewall or egress gate).
func SelfEnforced(runtime string) bool {
	return runtime == "openshell" || runtime == "openshell-container"
}
