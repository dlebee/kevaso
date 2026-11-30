package plugins

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kevaso.com/core/internal/providers"
	"kevaso.com/core/internal/providers/providerstest"
)

// declaring is a fake plugin under another name, declaring what it is told (nil: nothing).
type declaring struct {
	*providerstest.Fake
	name string
	n    *providers.Networking
}

func (d *declaring) Info(context.Context) (providers.Info, error) {
	return providers.Info{Name: d.name, Version: "1.0.0", Networking: d.n}, nil
}

// both runs f against the registry and Static over the
// same declarations: the fake answers what the real one does.
func both(t *testing.T, f func(t *testing.T, n Networking)) {
	decl := map[string]*providers.Networking{"linode": providerstest.FakeNetworking(), "old": nil}
	t.Run("registry", func(t *testing.T) {
		r := &Registry{}
		for name, n := range decl {
			if err := r.Add(context.Background(), &declaring{Fake: providerstest.New(), name: name, n: n}); err != nil {
				t.Fatal(err)
			}
		}
		if got := strings.Join(r.Providers(), ","); got != "linode,old" {
			t.Fatalf("registered %s", got)
		}
		f(t, r)
	})
	t.Run("static", func(t *testing.T) { f(t, Static(decl)) })
}

func TestNetworkingValidation(t *testing.T) {
	both(t, func(t *testing.T, n Networking) {
		// The fake declares in its own words; installed as linode, its domain is linode's.
		if err := n.ValidateServiceAnnotations("linode", map[string]string{"linode.kevaso.com/balancer": "edge", "kevaso.com/x": "y"}); err != nil {
			t.Errorf("good: %v", err)
		}
		err := n.ValidateServiceAnnotations("linode", map[string]string{"linode.kevaso.com/balancr": "edge"})
		var ae *providers.AnnotationError
		if !errors.As(err, &ae) || ae.Name != "linode.kevaso.com/balancr" || !strings.Contains(err.Error(), "provider linode: annotation linode.kevaso.com/balancr: not an annotation linode accepts on a service; did you mean linode.kevaso.com/balancer?") {
			t.Errorf("typo: %v", err)
		}
		if err := n.ValidateIPAnnotations("linode", map[string]string{"linode.kevaso.com/tag": "x"}); err != nil {
			t.Errorf("ip: %v", err)
		}
		if err := n.ValidateIPAnnotations("linode", map[string]string{"linode.kevaso.com/balancer-size": "large"}); err == nil {
			t.Error("a service's annotation accepted on an IP")
		}
		// A plugin that declares nothing: its annotations go to it unchecked.
		if err := n.ValidateServiceAnnotations("old", map[string]string{"old.kevaso.com/anything": "x"}); err != nil {
			t.Errorf("old: %v", err)
		}
		// No such provider: wrapped ErrNoProvider, naming the installed ones.
		err = n.ValidateServiceAnnotations("linod", nil)
		if !errors.Is(err, ErrNoProvider) || !strings.Contains(err.Error(), "provider linod: no such provider: installed are linode, old") {
			t.Errorf("unknown: %v", err)
		}
	})
}

func TestNetworkingCapabilities(t *testing.T) {
	both(t, func(t *testing.T, n Networking) {
		if n.CanFrontWithIP("linode") || n.CanFrontWithIP("old") || n.CanFrontWithIP("nope") {
			t.Error("front with IP: the fake's balancer has its own address")
		}
		if n.KeepsClientIP("linode") {
			t.Error("keeps client IP")
		}
		if err := n.ValidateLoadBalancer("linode"); err != nil {
			t.Error(err)
		}
		if err := n.ValidateLoadBalancer("old"); err == nil || !strings.Contains(err.Error(), "declares nothing about networking") {
			t.Errorf("old balancer: %v", err)
		}
		if err := n.ValidateProviderIP("linode", "us-ord", ""); err != nil {
			t.Error(err)
		}
		for region, says := range map[string]string{
			"":        "provider linode: an IP of type Provider needs a region (one of ca-central, us-ord)",
			"eu-west": "provider linode doesn't serve region eu-west (one of ca-central, us-ord)",
		} {
			if err := n.ValidateProviderIP("linode", region, "IPv4"); err == nil || err.Error() != says {
				t.Errorf("region %q: %v, want %q", region, err, says)
			}
		}
		if err := n.ValidateProviderIP("nope", "us-ord", ""); !errors.Is(err, ErrNoProvider) {
			t.Errorf("unknown: %v", err)
		}
		r, err := n.Reach("linode")
		if err != nil || r.Scope != providers.FollowsRegion || !r.OwnHostsOnly || strings.Join(r.Regions, ",") != "ca-central,us-ord" {
			t.Errorf("reach %+v %v", r, err)
		}
		if _, err := n.Reach("old"); err == nil {
			t.Error("reach of a plugin that declares nothing")
		}
	})
}

func TestStaticDoesNothingCapableWithoutDeclaring(t *testing.T) {
	s := Static{"bare": &providers.Networking{}}
	if err := s.ValidateProviderIP("bare", "x", ""); err == nil || err.Error() != "provider bare doesn't make IPs of type Provider" {
		t.Errorf("ip: %v", err)
	}
	if err := s.ValidateLoadBalancer("bare"); err == nil || !strings.Contains(err.Error(), "doesn't make load balancers") {
		t.Errorf("lb: %v", err)
	}
	if err := s.ValidateServiceAnnotations("bare", map[string]string{"bare.kevaso.com/x": "1"}); err == nil || !strings.Contains(err.Error(), "(it accepts none)") {
		t.Errorf("annotations: %v", err)
	}
	if err := (Static{}).ValidateLoadBalancer("x"); err == nil || !strings.Contains(err.Error(), "none is installed") {
		t.Errorf("empty: %v", err)
	}
}

// A plugin declaring what Kevaso can't check is refused, saying what; one that is fine still
// registers beside it.
func TestABadNetworkingDeclarationIsRefused(t *testing.T) {
	var logged []string
	r := &Registry{Log: func(f string, a ...any) { logged = append(logged, f) }}
	bad := &declaring{Fake: providerstest.New(), name: "bad", n: &providers.Networking{Annotations: []providers.Annotation{{Key: "size", Type: "enum"}}}}
	err := r.Add(context.Background(), bad)
	if err == nil || !strings.Contains(err.Error(), "provider bad refused: it declares networking Kevaso can't check (annotation size: an enum needs values)") {
		t.Fatalf("bad: %v", err)
	}
	if err := r.Add(context.Background(), &declaring{Fake: providerstest.New(), name: "good", n: providerstest.FakeNetworking()}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.Providers(), ","); got != "good" {
		t.Fatalf("registered %s", got)
	}
}

// An IPv6 Provider IP needs a provider declaring providerIPv6; the refusal says why (the
// provider's own reason when it gave one) and what works instead.
func TestAProviderIPv6NeedsTheCapability(t *testing.T) {
	s := Static{
		"linode": {ProviderIPs: true, NoProviderIPv6: "a /64 moves as one unit"},
		"quiet":  {ProviderIPs: true},
		"floats": {ProviderIPs: true, ProviderIPv6: true},
	}
	if err := s.ValidateProviderIP("linode", "x", "IPv4"); err != nil {
		t.Errorf("IPv4: %v", err)
	}
	want := "linode can't float an IPv6 address: a /64 moves as one unit; use an IPv4 Provider IP (family: IPv4), the worker's own IPv6 (a HostPort service on worker), or a host address (an IP of type Host, family: IPv6)"
	if err := s.ValidateProviderIP("linode", "x", "IPv6"); err == nil || err.Error() != want {
		t.Errorf("linode IPv6: %v\nwant %s", err, want)
	}
	if err := s.ValidateProviderIP("quiet", "x", "IPv6"); err == nil || !strings.Contains(err.Error(), "quiet can't float an IPv6 address: it doesn't declare providerIPv6; use an IPv4 Provider IP") {
		t.Errorf("no reason given: %v", err)
	}
	if err := s.ValidateProviderIP("floats", "x", "IPv6"); err != nil {
		t.Errorf("a provider that floats IPv6: %v", err)
	}
}
