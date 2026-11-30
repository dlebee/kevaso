package provider

import (
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// The leader's controller side is the one marked active; every other entry is not, and a side
// that isn't Registered isn't marked even on that host.
func TestMarkActive(t *testing.T) {
	p := &v1.Provider{Status: v1.ProviderStatus{Hosts: []v1.ProviderHostStatus{
		{Host: "w1", Side: v1.SideController, Phase: v1.ProviderRegistered, Active: true},
		{Host: "w1", Side: v1.SideNode, Phase: v1.ProviderRegistered},
		{Host: "w2", Side: v1.SideController, Phase: v1.ProviderRegistered},
		{Host: "w2", Side: v1.SideNode, Phase: v1.ProviderRegistered},
	}}}
	active := func() (out []string) {
		for _, h := range p.Status.Hosts {
			if h.Active {
				out = append(out, h.Host+"/"+h.Side)
			}
		}
		return out
	}
	if !markActive(p, "w2") || len(active()) != 1 || active()[0] != "w2/controller" {
		t.Fatalf("w2 taken over: active %v", active())
	}
	if markActive(p, "w2") {
		t.Fatal("unchanged: nothing to write")
	}
	p.Status.Hosts[2].Phase = v1.ProviderFailed
	if !markActive(p, "w2") || len(active()) != 0 {
		t.Fatalf("w2's side failed: active %v", active())
	}
	p.Status.Hosts[0].Active = true
	if !markActive(p, "") || len(active()) != 0 {
		t.Fatalf("none registered: active %v", active())
	}
}
