package kvoadm

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
)

// --firewall=off on a Host with an allow list (or trust): refused, never cleared (the owner's
// call). kvoadm says what to do first before it writes anything, and the Host is unchanged.
func TestFirewallOffWithAnAllowListIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c := client.New(ts.URL)
	allow := []v1.FirewallAllow{{Port: "9100", Protocol: "tcp", From: []string{"10.0.0.0/8"}}}
	h := &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: "w1"},
		Spec: v1.HostSpec{InternalIP: "10.0.0.5", Components: v1.HostComponents{Worker: &v1.WorkerSpec{Runtimes: []v1.RuntimeSpec{{Name: "docker"}}}},
			Firewall: &v1.HostFirewall{Allow: allow}}}
	if err := c.Create(ctx, h); err != nil {
		t.Fatal(err)
	}
	var said []string
	err = setFirewall(ctx, c, "w1", v1.FirewallOff, func(f string, a ...any) { said = append(said, f) })
	t.Logf("kvoadm said: %v", err)
	want := "host w1 has spec.firewall.allow/trust: remove them first (kvoadm kvo get host w1 -o yaml > w1.yaml, delete spec.firewall's allow and trust, kvoadm kvo apply -f w1.yaml), then --firewall=off; off is never recommended"
	if err == nil || err.Error() != want {
		t.Fatalf("--firewall=off over an allow list: %v\nwant: %s", err, want)
	}
	var got v1.Host
	if err := c.Get(ctx, "Host", "", "w1", &got); err != nil || !got.FirewallIsOn() || got.Spec.Firewall == nil || len(got.Spec.Firewall.Allow) != 1 {
		t.Fatalf("the Host changed: %+v %v", got.Spec.Firewall, err)
	}
	if len(said) != 0 {
		t.Errorf("kvoadm said it turned it off: %v", said)
	}
	if got.ResourceVersion != h.ResourceVersion {
		t.Errorf("the Host was written (version %s, was %s)", got.ResourceVersion, h.ResourceVersion)
	}
	// trust alone is refused the same way; a Host with neither turns off.
	if err := offRefused("w2", v1.FirewallOff, &v1.HostFirewall{Trust: []string{"eth1"}}); err == nil || !strings.Contains(err.Error(), "host w2 has spec.firewall.allow/trust: remove them first") {
		t.Errorf("trust alone: %v", err)
	}
	if err := offRefused("w3", v1.FirewallOff, &v1.HostFirewall{}); err != nil {
		t.Errorf("nothing to remove: %v", err)
	}
	if err := offRefused("w3", v1.FirewallOn, &v1.HostFirewall{Trust: []string{"eth1"}}); err != nil {
		t.Errorf("on: %v", err)
	}
}
