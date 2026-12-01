package hostfirewall

import (
	"context"
	"fmt"
	"strings"
)

// Run runs a command on the host and returns its output and exit code (a non-zero code is not an
// error).
type Run func(ctx context.Context, name string, args ...string) (out string, code int, err error)

// Conflicts says why this host can't take the firewall: UFW or firewalld active ("" when neither
// is). Installed and inactive is fine: only an active one writes rules of its own that would fight
// these (both rewrite the host's nftables or iptables, and either would let in what this drops, or
// drop what Kevaso needs).
func Conflicts(ctx context.Context, run Run) (string, error) {
	var active []string
	for _, unit := range []string{"ufw", "firewalld"} {
		out, _, err := run(ctx, "systemctl", "is-active", unit)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(out) == "active" && (unit != "ufw" || ufwOn(ctx, run)) {
			active = append(active, unit)
		}
	}
	if len(active) == 0 {
		return "", nil
	}
	verb := "is"
	if len(active) > 1 {
		verb = "are"
	}
	return fmt.Sprintf("%s %s active on this host: Kevaso's host firewall (nftables) would fight its rules. "+
		"Turn it off (ufw disable; systemctl disable --now firewalld), or turn Kevaso's host firewall off for this host", strings.Join(active, " and "), verb), nil
}

// ufwOn: UFW's unit runs on Ubuntu even when UFW is disabled (it then loads no rules): only
// "Status: active" counts.
func ufwOn(ctx context.Context, run Run) bool {
	out, _, err := run(ctx, "ufw", "status")
	return err == nil && strings.Contains(out, "Status: active")
}
