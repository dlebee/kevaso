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

// offRefused says why --firewall=off can't be applied to a Host whose spec.firewall has allow or
// trust (the owner's call: refused, never cleared): what to do first. nil: it can. Pure.
func offRefused(name, v string, f *v1.HostFirewall) error {
	if v != v1.FirewallOff || f == nil || len(f.Allow) == 0 && len(f.Trust) == 0 {
		return nil
	}
	return fmt.Errorf("host %s has spec.firewall.allow/trust: remove them first (kvoadm kvo get host %s -o yaml > %s.yaml, delete spec.firewall's allow and trust, kvoadm kvo apply -f %s.yaml), then --firewall=off; off is never recommended", name, name, name, name)
}

// setFirewall sets a Host's spec.firewall.mode to v (--firewall=on|off; "": not said, nothing
// changes), keeping its allow and trust, retrying on a conflict (its kevasod writes the Host's
// status as it goes). The host's firewall agent follows it: off removes its rules (ADR 0015). On
// a Host whose spec.firewall has allow or trust, off is refused (they'd do nothing while it's off,
// and are never cleared): offRefused says what to do first, before anything is written.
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
		if err := offRefused(name, v, h.Spec.Firewall); err != nil {
			return err // said before anything is written: off with allow or trust is refused (the owner's call)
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
