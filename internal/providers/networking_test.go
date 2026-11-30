package providers_test

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kevaso.com/core/internal/providers"
	"kevaso.com/core/internal/providers/providerstest"
)

func TestNetworkingCheck(t *testing.T) {
	one, two := int64(1), int64(2)
	for _, tc := range []struct {
		name string
		n    providers.Networking
		says string // "" : fine
	}{
		{"fake", *providerstest.FakeNetworking(), ""},
		{"nothing", providers.Networking{}, ""},
		{"reach", providers.Networking{Reach: "zone"}, `reach "zone"`},
		{"front without IPs", providers.Networking{FrontWithIP: true, LoadBalancers: true}, "frontWithIP needs both"},
		{"IPv6 without IPs", providers.Networking{ProviderIPv6: true}, "providerIPv6 needs providerIPs"},
		{"IPv6 and a reason it can't", providers.Networking{ProviderIPs: true, ProviderIPv6: true, NoProviderIPv6: "x"}, "noProviderIPv6 is the reason it can't"},
		{"a reason it can't float IPv6", providers.Networking{ProviderIPs: true, NoProviderIPv6: "a /64 moves as one unit"}, ""},
		{"region twice", providers.Networking{Regions: []string{"a", "a"}}, `region "a" empty or twice`},
		{"key with domain", providers.Networking{Annotations: []providers.Annotation{{Key: "linode.kevaso.com/x"}}}, "without the domain"},
		{"key twice", providers.Networking{Annotations: []providers.Annotation{{Key: "a"}, {Key: "a"}}}, "declared twice"},
		{"bad pattern", providers.Networking{Annotations: []providers.Annotation{{Key: "a", Pattern: "("}}}, "annotation a: pattern"},
		{"pattern on int", providers.Networking{Annotations: []providers.Annotation{{Key: "a", Type: "int", Pattern: "x"}}}, "a pattern is for type string"},
		{"enum without values", providers.Networking{Annotations: []providers.Annotation{{Key: "a", Type: "enum"}}}, "needs values"},
		{"values on string", providers.Networking{Annotations: []providers.Annotation{{Key: "a", Values: []string{"x"}}}}, "values are for type enum"},
		{"min above max", providers.Networking{Annotations: []providers.Annotation{{Key: "a", Type: "int", Min: &two, Max: &one}}}, "min 2 above max 1"},
		{"min on bool", providers.Networking{Annotations: []providers.Annotation{{Key: "a", Type: "bool", Min: &one}}}, "min and max are for type int"},
		{"type", providers.Networking{Annotations: []providers.Annotation{{Key: "a", Type: "float"}}}, `type "float"`},
		{"on", providers.Networking{Annotations: []providers.Annotation{{Key: "a", On: []string{"silo"}}}}, `on "silo"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.n.Check()
			if tc.says == "" && err != nil || tc.says != "" && (err == nil || !strings.Contains(err.Error(), tc.says)) {
				t.Errorf("Check: %v, want %q", err, tc.says)
			}
		})
	}
	var nothing *providers.Networking
	if err := nothing.Check(); err != nil {
		t.Errorf("nil: %v", err)
	}
}

func TestValidateAnnotations(t *testing.T) {
	n := providerstest.FakeNetworking()
	const d = "fake.kevaso.com/"
	for _, tc := range []struct {
		name string
		on   string
		a    map[string]string
		says []string // one per error, in order; nil: fine
	}{
		{"fine", providers.OnService, map[string]string{d + "balancer": "edge", d + "balancer-size": "large", d + "max-connections": "10000", d + "proxy-protocol": "false"}, nil},
		{"others' domains and core's aren't its business", providers.OnService, map[string]string{"linode.kevaso.com/nodebalancer": "x", "kevaso.com/owner": "y", "fake-work.kevaso.com/z": "1"}, nil},
		{"misspelled", providers.OnService, map[string]string{d + "balancr": "edge"},
			[]string{"annotation fake.kevaso.com/balancr: not an annotation fake accepts on a service; did you mean fake.kevaso.com/balancer? (it accepts fake.kevaso.com/balancer, fake.kevaso.com/balancer-size, fake.kevaso.com/max-connections, fake.kevaso.com/proxy-protocol)"}},
		{"nothing like it", providers.OnService, map[string]string{d + "colour": "red"}, []string{"fake.kevaso.com/colour: not an annotation fake accepts on a service (it accepts"}},
		{"bad enum", providers.OnService, map[string]string{d + "balancer-size": "huge"}, []string{`annotation fake.kevaso.com/balancer-size: "huge": want one of small, medium, large`}},
		{"bad int", providers.OnService, map[string]string{d + "max-connections": "lots"}, []string{`"lots" isn't a whole number`}},
		{"int too big", providers.OnService, map[string]string{d + "max-connections": "10001"}, []string{"10001 is above 10000"}},
		{"int too small", providers.OnService, map[string]string{d + "max-connections": "0"}, []string{"0 is below 1"}},
		{"bad bool", providers.OnService, map[string]string{d + "proxy-protocol": "yes"}, []string{`"yes": want true or false`}},
		{"pattern is the whole value", providers.OnService, map[string]string{d + "balancer": "Edge 1"}, []string{`"Edge 1" doesn't match`}},
		{"an IP's annotation on a service", providers.OnService, map[string]string{d + "tag": "x"}, []string{"fake.kevaso.com/tag: it goes on ip, not on a service"}},
		{"on an IP", providers.OnIP, map[string]string{d + "tag": "x"}, nil},
		{"a service's on an IP", providers.OnIP, map[string]string{d + "balancer": "x"}, []string{"fake.kevaso.com/balancer: it goes on service, not on an IP (it accepts fake.kevaso.com/tag)"}},
		{"two, sorted", providers.OnService, map[string]string{d + "zz": "1", d + "balancer-size": "huge"}, []string{"balancer-size", "zz"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := n.ValidateAnnotations("fake", tc.on, tc.a)
			if tc.says == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted, want %q", tc.says)
			}
			lines := strings.Split(err.Error(), "\n")
			if len(lines) != len(tc.says) {
				t.Fatalf("%d errors, want %d: %v", len(lines), len(tc.says), err)
			}
			for i, s := range tc.says {
				if !strings.Contains(lines[i], s) {
					t.Errorf("error %d: %q, want %q", i, lines[i], s)
				}
			}
			var ae *providers.AnnotationError
			if !errors.As(err, &ae) || !strings.HasPrefix(ae.Name, d) {
				t.Errorf("not an AnnotationError naming the annotation: %#v", err)
			}
		})
	}
	// A second account reads its own domain: the same declaration, another name.
	if err := n.ValidateAnnotations("fake-work", providers.OnService, map[string]string{"fake-work.kevaso.com/balancr": "x"}); err == nil || !strings.Contains(err.Error(), "did you mean fake-work.kevaso.com/balancer?") {
		t.Errorf("second account: %v", err)
	}
	var nothing *providers.Networking
	if err := nothing.ValidateAnnotations("old", providers.OnService, map[string]string{"old.kevaso.com/anything": "x"}); err != nil {
		t.Errorf("declares nothing, checks nothing: %v", err)
	}
}

// listen is a unix socket in a short temporary folder (removed after whatever serves on it stops:
// cleanups run last-registered first).
func listen(t *testing.T) (net.Listener, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "kpl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "plugin.sock")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	return lis, sock
}
