// Package restore is the account of a restored history, for kvoadm restore status: which hosts the
// restored store had (and the operator says joined since the backup), which of them have reported
// back to this control plane, and which are confirmed off. Nothing waits on it: the restored state
// is the desired state, as in Kubernetes (a worker deletes what it holds that the restored state
// doesn't place there, its local volume data kept).
package restore

import (
	"fmt"
	"strings"

	v1 "kevaso.com/core/api/v1"
)

// HasStatement reports whether the operator said which hosts the backup cannot know.
// Exactly one form: none were added, or the list of those that were.
func HasStatement(g *v1.RestoreGate) bool {
	if g == nil {
		return false
	}
	return g.Spec.NoHostsAdded != (len(g.Spec.HostsAdded) > 0)
}

// MustReport is every host the restored store had, plus every host the operator says joined
// since the backup. A host that appears later is not part of the account.
func MustReport(g *v1.RestoreGate) []string {
	if g == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, n := range g.Spec.Required {
		add(n)
	}
	for _, n := range g.Spec.HostsAdded { // a host joined since the backup is part of the account
		add(n)
	}
	return out
}

// InAccount reports whether name is a host this history is waiting on.
func InAccount(g *v1.RestoreGate, name string) bool {
	for _, n := range MustReport(g) {
		if n == name {
			return true
		}
	}
	return false
}

// ConfirmedOff reports whether the operator said this host is off or wiped.
func ConfirmedOff(g *v1.RestoreGate, name string) bool {
	if g == nil {
		return false
	}
	for _, n := range g.Spec.ConfirmedOff {
		if n == name {
			return true
		}
	}
	return false
}

// Reported reports whether the host has said which copies it holds in this history.
// A host with no worker component never runs an agent, so it counts as reported and holds nothing.
func Reported(g *v1.RestoreGate, h *v1.Host) bool {
	if g == nil || h == nil {
		return false
	}
	if noWorker(h) {
		return true
	}
	if h.Status.Copies == nil {
		return false
	}
	c := h.Status.Copies
	return c.Reported && c.History == g.Spec.History
}

// noWorker reports a host that has no worker component: it cannot hold a silo.
func noWorker(h *v1.Host) bool {
	return h != nil && h.Spec.Components.Worker == nil // a host with no worker holds no copies
}

// Unreported is the account's hosts that have not reported and are not confirmed off.
func Unreported(g *v1.RestoreGate, hosts []*v1.Host) []string {
	byName := map[string]*v1.Host{}
	for _, h := range hosts {
		if h != nil {
			byName[h.Name] = h
		}
	}
	var out []string
	for _, name := range MustReport(g) {
		if ConfirmedOff(g, name) || Reported(g, byName[name]) {
			continue
		}
		out = append(out, name)
	}
	return out
}

// Account is what init --restore and restore status print: the history, and the hosts that have
// not reported back yet.
func Account(g *v1.RestoreGate, hosts []*v1.Host) string {
	if g == nil {
		g = &v1.RestoreGate{}
	}
	var b strings.Builder
	unreported := Unreported(g, hosts)
	fmt.Fprintf(&b, "restore: history %s\nhosts that have not reported: %s\n", g.Spec.History, orList(unreported))
	if len(unreported) > 0 {
		b.WriteString("  (a host reports once its kevasod reaches this control plane; one that is off or wiped: kvoadm host confirm-off NAME)\n")
	}
	return b.String()
}

func orList(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}
