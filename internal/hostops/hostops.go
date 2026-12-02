// Package hostops is what kvo and kvoadm both do to hosts, through the API: host list, host
// drain and host uncordon. Each tool connects its own way (kvo: the caller's context, gated by
// their role; kvoadm: the cluster folder's admin certificate) and hands the client here.
package hostops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
	"kevaso.com/core/internal/moves"
)

// List reads every Host.
func List(ctx context.Context, c *client.Client) ([]v1.Host, error) {
	l, err := c.List(ctx, "Host", "")
	if err != nil {
		return nil, err
	}
	var all []v1.Host
	for _, raw := range l.Items {
		obj, _, err := v1.Decode(raw)
		if err != nil {
			return nil, err
		}
		all = append(all, *obj.(*v1.Host))
	}
	return all, nil
}

// PrintList prints hosts as host list shows them: both IPs, region and zone, the labels people
// set (the kevaso.com/ ones repeat the name, region and zone), role and status.
func PrintList(hosts []v1.Host, out io.Writer) error {
	tw := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tINTERNAL IP\tEXTERNAL IP\tREGION\tZONE\tLABELS\tROLE\tSTATUS")
	for i := range hosts {
		h := &hosts[i]
		role := RoleText(Role(h))
		if cp := h.Status.ControlPlane; cp != nil && cp.Member == "learner" {
			role += " (a learner: no vote yet)"
		}
		st := "NotReady"
		if c := meta.FindCondition(h.Status.Conditions, "Ready"); c != nil {
			st = map[meta.ConditionStatus]string{meta.ConditionTrue: "Ready", meta.ConditionFalse: "NotReady", meta.ConditionUnknown: "Unknown"}[c.Status]
			if c.Status != meta.ConditionTrue && c.Message != "" {
				st += " (" + c.Message + ")"
			}
		}
		if h.Spec.Unschedulable {
			st += " · cordoned"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", h.Name, dashOr(h.Internal()), dashOr(h.External()), dashOr(h.Spec.Region),
			dashOr(h.Spec.Zone), dashOr(LabelList(v1.UserLabels(h.Labels))), role, st)
	}
	return tw.Flush()
}

// Role is a Host's role as the cluster folder names it, and whether a full control plane also
// runs silos. Pure.
func Role(h *v1.Host) (role string, silos bool) {
	cp, w := h.Spec.Components.ControlPlane, h.Spec.Components.Worker
	switch {
	case cp != nil && cp.StateOnly:
		return admconfig.RoleDBOnly, false
	case cp != nil:
		return admconfig.RoleFull, w != nil
	case w != nil:
		return admconfig.RoleWorker, false
	}
	return "", false
}

// RoleText is a role as people read it.
func RoleText(role string, silos bool) string {
	switch {
	case role == "":
		return "no role"
	case silos:
		return role + ", runs silos"
	}
	return role
}

// LabelList is labels as K=V, sorted, comma-separated ("" for none).
func LabelList(labels map[string]string) string {
	out := make([]string, 0, len(labels))
	for k, v := range labels {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func dashOr(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// DrainPlan splits the silos on a host into the ones drain moves off (onHostLoss: Recreate: a
// fresh instance elsewhere) and the ones that stay (Wait: pinned to it by their local disk). Pure.
//
// A silo in a handoff (moving here from another host that hasn't let go: moves.HandingOff) is in
// neither (K-070): rewriting its movingFrom would lose the source, and the next host wouldn't wait
// for it. DrainHandoffs lists them.
func DrainPlan(host string, silos []*v1.Silo) (move, stay []*v1.Silo) {
	for _, s := range silos {
		if s.Status.Host != host || s.DeletionTimestamp != nil || moves.HandingOff(s.Status) {
			continue
		}
		if s.Policy() == v1.OnHostLossRecreate {
			move = append(move, s)
		} else {
			stay = append(stay, s)
		}
	}
	return move, stay
}

// StayReason says why drain leaves a silo on host: its onHostLoss policy (Wait, the default when
// it isn't set, or one drain doesn't act on), and, for a VM, that its disk is local. A container
// with no volumes has nothing on the host to keep; only the policy pins it. Pure.
func StayReason(s *v1.Silo, host string) string {
	r := "onHostLoss " + s.Policy() + " pins it to " + host
	if s.Spec.Availability.OnHostLoss == "" {
		r = "onHostLoss isn't set, and its default, " + v1.OnHostLossWait + ", pins it to " + host
	}
	if s.Spec.VM != nil {
		r += " (its disk is local)"
	}
	return r
}

// DrainHandoffs are the silos on host that drain leaves alone because a handoff to it is under way
// (K-070). Pure.
func DrainHandoffs(host string, silos []*v1.Silo) []*v1.Silo {
	var out []*v1.Silo
	for _, s := range silos {
		if s.Status.Host == host && s.DeletionTimestamp == nil && moves.HandingOff(s.Status) {
			out = append(out, s)
		}
	}
	return out
}

// DrainStatus is the status host drain writes for a silo it moves off host: placed afresh, and
// handed off as kvo move does (movingFrom: host). The host it lands on may start it only once
// host has stopped it and let go (its agent clears movingFrom), so it never runs twice. Pure.
func DrainStatus(s *v1.Silo, host string, now time.Time) v1.SiloStatus {
	st := s.Status
	st.Conditions = slices.Clone(st.Conditions)
	st.Host, st.Phase, st.SiloIP, st.SiloIPv6, st.Init = "", "Pending", "", "", nil
	st.MovingFrom = host
	meta.SetCondition(&st.Conditions, meta.Condition{Type: "Ready", Status: meta.ConditionFalse, Reason: "Drained",
		Message: "moved off " + host + " by host drain: a fresh instance from its image (onHostLoss: Recreate)", ObservedGeneration: s.Generation}, now)
	return st
}

// Drain cordons a host and moves off what can move; uncordon undoes the cordon. It needs update
// on hosts and on silos/status (a cluster admin has both).
func Drain(ctx context.Context, c *client.Client, name string, uncordon bool, out io.Writer) error {
	say := func(f string, a ...any) { _, _ = fmt.Fprintf(out, "→ "+f+"\n", a...) }
	for attempt := 0; ; attempt++ {
		var h v1.Host
		if err := c.Get(ctx, "Host", "", name, &h); err != nil {
			return err
		}
		h.Spec.Unschedulable = !uncordon
		err := c.Update(ctx, &h)
		if err == nil {
			break
		}
		if !client.IsConflict(err) || attempt >= client.ConflictTries-1 {
			return err
		}
		if berr := client.BackOff(ctx, attempt); berr != nil { // its agent writes its status as it goes
			return berr
		}
	}
	if uncordon {
		say("%s is schedulable again", name)
		return nil
	}
	say("%s is cordoned: no new silos land on it", name)
	l, err := c.List(ctx, "Silo", "")
	if err != nil {
		return err
	}
	var silos []*v1.Silo
	for _, raw := range l.Items {
		obj, _, err := v1.Decode(raw)
		if err != nil {
			return err
		}
		silos = append(silos, obj.(*v1.Silo))
	}
	move, stay := DrainPlan(name, silos)
	now := time.Now().UTC().Truncate(time.Second)
	later := func(s *v1.Silo, from string) {
		say("%s/%s: a move from %s is under way: left as it is; drain again once it has landed", s.Namespace, s.Name, from)
	}
	for _, s := range DrainHandoffs(name, silos) {
		later(s, s.Status.MovingFrom)
	}
	for _, s := range move {
		// Read afresh and written at that version, refused while a handoff is under way (K-070):
		// one that began after the list is left alone, never overwritten.
		_, err := c.StartHandoff(ctx, s, func(cur *v1.Silo) (v1.SiloStatus, error) {
			if cur.Status.Host != name {
				return v1.SiloStatus{}, fmt.Errorf("placed on %q now, not on %s", cur.Status.Host, name)
			}
			return DrainStatus(cur, name, now), nil
		})
		if errors.Is(err, client.ErrHandoffUnderWay) {
			var cur v1.Silo
			_ = c.Get(ctx, "Silo", s.Namespace, s.Name, &cur)
			later(s, cur.Status.MovingFrom)
			continue
		}
		if err != nil {
			return fmt.Errorf("move %s/%s: %w", s.Namespace, s.Name, err)
		}
		say("%s/%s: recreated elsewhere (onHostLoss: Recreate)", s.Namespace, s.Name)
	}
	for _, s := range stay {
		say("%s/%s stays: %s. Delete it, or set onHostLoss: Recreate, to empty the host", s.Namespace, s.Name, StayReason(s, name))
	}
	if len(stay) == 0 {
		say("%s is empty of silos once the moved ones are gone", name)
	}
	return nil
}
