package kvoadm

import (
	"context"
	"fmt"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
)

// setFirewall sets a Host's spec.firewall to v (--firewall=on|off; "": not said, nothing
// changes), retrying on a conflict (its kevasod writes the Host's status as it goes). The host's
// firewall agent follows it: off removes its rules (ADR 0015).
func setFirewall(ctx context.Context, c *client.Client, name, v string, say func(string, ...any)) error {
	if v == "" {
		return nil
	}
	for try := 0; ; try++ {
		var h v1.Host
		if err := c.Get(ctx, "Host", "", name, &h); err != nil {
			return err
		}
		if h.Spec.Firewall == v || (v == v1.FirewallOn && h.Spec.Firewall == "") {
			return nil
		}
		h.Spec.Firewall = v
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
