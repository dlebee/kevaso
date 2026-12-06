package kvoadm

import (
	"context"
	"fmt"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
)

// firewallMode is the mode spec.firewall says: on (absent, or on) or off.
func firewallMode(f *v1.HostFirewall) string {
	if f != nil && f.Mode == v1.FirewallOff {
		return v1.FirewallOff
	}
	return v1.FirewallOn
}

// withFirewallMode is f with its mode set to v (--firewall=on|off), allow and trust kept; on is
// written by leaving the mode out, and nothing left is nil. Pure.
func withFirewallMode(f *v1.HostFirewall, v string) *v1.HostFirewall {
	var next v1.HostFirewall
	if f != nil {
		next = *f
	}
	next.Mode = ""
	if v == v1.FirewallOff {
		next.Mode = v1.FirewallOff
	}
	if next.Mode == "" && len(next.Allow) == 0 && len(next.Trust) == 0 {
		return nil
	}
	return &next
}

// setFirewall sets a Host's spec.firewall.mode to v (--firewall=on|off; "": not said, nothing
// changes), keeping its allow and trust, retrying on a conflict (its kevasod writes the Host's
// status as it goes). The host's firewall agent follows it: off removes its rules (ADR 0015). On
// a Host whose spec.firewall has allow or trust, off is refused by the control plane (they do
// nothing while it's off, and are never cleared silently): nothing changes and the error says so.
func setFirewall(ctx context.Context, c *client.Client, name, v string, say func(string, ...any)) error {
	if v == "" {
		return nil
	}
	for try := 0; ; try++ {
		var h v1.Host
		if err := c.Get(ctx, "Host", "", name, &h); err != nil {
			return err
		}
		if firewallMode(h.Spec.Firewall) == v {
			return nil
		}
		h.Spec.Firewall = withFirewallMode(h.Spec.Firewall, v)
		err := c.Update(ctx, &h)
		switch {
		case err == nil:
			say("host %s: Kevaso's host firewall %s", name, v)
			return nil
		case !client.IsConflict(err) || try >= client.ConflictTries-1:
			return fmt.Errorf("host %s: firewall %s: %w", name, v, err)
		}
		if berr := client.BackOff(ctx, try); berr != nil {
			return berr
		}
	}
}
