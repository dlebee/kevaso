package apiserver

import (
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// Active is the control plane's: once it marked a worker's controller side active, that worker's
// next status write (carrying it as read) is still its own; it may clear it, never set it.
func TestProviderStatusWriteKeepsTheControlPlanesActive(t *testing.T) {
	entry := func(host, side, phase string, active bool) v1.ProviderHostStatus {
		return v1.ProviderHostStatus{Host: host, Side: side, Phase: phase, Active: active}
	}
	st := func(hs ...v1.ProviderHostStatus) v1.ProviderStatus { return v1.ProviderStatus{Hosts: hs} }
	marked := st(entry("w1", v1.SideController, v1.ProviderRegistered, true), entry("w1", v1.SideNode, v1.ProviderRegistered, false),
		entry("w2", v1.SideNode, v1.ProviderRegistered, false))
	for _, tc := range []struct {
		name      string
		old, next v1.ProviderStatus
		host      string
		refused   string
	}{
		{"carries it as read, its node side changed", marked,
			st(entry("w1", v1.SideController, v1.ProviderRegistered, true), entry("w1", v1.SideNode, v1.ProviderFailed, false),
				entry("w2", v1.SideNode, v1.ProviderRegistered, false)), "w1", ""},
		{"clears it (no longer Registered)", marked,
			st(entry("w1", v1.SideController, v1.ProviderFailed, false), entry("w1", v1.SideNode, v1.ProviderRegistered, false),
				entry("w2", v1.SideNode, v1.ProviderRegistered, false)), "w1", ""},
		{"sets its own", st(entry("w1", v1.SideController, v1.ProviderRegistered, false)),
			st(entry("w1", v1.SideController, v1.ProviderRegistered, true)), "w1", "can't mark its own controller side active"},
		{"sets it on a side it didn't have active", marked,
			st(entry("w1", v1.SideController, v1.ProviderRegistered, true), entry("w1", v1.SideNode, v1.ProviderRegistered, true),
				entry("w2", v1.SideNode, v1.ProviderRegistered, false)), "w1", "can't mark its own controller side active"},
		{"takes another host's", marked,
			st(entry("w1", v1.SideController, v1.ProviderRegistered, false), entry("w1", v1.SideNode, v1.ProviderRegistered, false),
				entry("w2", v1.SideNode, v1.ProviderRegistered, false), entry("w2", v1.SideController, v1.ProviderRegistered, true)), "w2",
			"its own entries"},
	} {
		why := providerStatusWrite(tc.old, tc.next, tc.host)
		if tc.refused == "" && why != "" {
			t.Errorf("%s: refused: %s", tc.name, why)
		}
		if tc.refused != "" && !strings.Contains(why, tc.refused) {
			t.Errorf("%s: %q, want it refused with %q", tc.name, why, tc.refused)
		}
	}
}
