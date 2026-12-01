package klbi_test

import (
	"errors"
	"strings"
	"testing"

	"kevaso.com/core/sdk/drivertest"
	"kevaso.com/core/sdk/klbi"
)

func TestNetworkingCheck(t *testing.T) {
	one, two := int64(1), int64(2)
	for _, tc := range []struct {
		name string
		n    klbi.Networking
		says string // "" : fine
	}{
		{"fake", *drivertest.FakeNetworking(), ""},
		{"nothing", klbi.Networking{}, ""},
		{"reach", klbi.Networking{Reach: "zone"}, `reach "zone"`},
		{"front without IPs", klbi.Networking{FrontWithIP: true, LoadBalancers: true}, "frontWithIP needs both"},
		{"IPv6 without IPs", klbi.Networking{ProviderIPv6: true}, "providerIPv6 needs providerIPs"},
		{"IPv6 and a reason it can't", klbi.Networking{ProviderIPs: true, ProviderIPv6: true, NoProviderIPv6: "x"}, "noProviderIPv6 is the reason it can't"},
		{"a reason it can't float IPv6", klbi.Networking{ProviderIPs: true, NoProviderIPv6: "a /64 moves as one unit"}, ""},
		{"region twice", klbi.Networking{Regions: []string{"a", "a"}}, `region "a" empty or twice`},
		{"key with domain", klbi.Networking{Annotations: []klbi.Annotation{{Key: "linode.kevaso.com/x"}}}, "without the domain"},
		{"key twice", klbi.Networking{Annotations: []klbi.Annotation{{Key: "a"}, {Key: "a"}}}, "declared twice"},
		{"bad pattern", klbi.Networking{Annotations: []klbi.Annotation{{Key: "a", Pattern: "("}}}, "annotation a: pattern"},
		{"pattern on int", klbi.Networking{Annotations: []klbi.Annotation{{Key: "a", Type: "int", Pattern: "x"}}}, "a pattern is for type string"},
		{"enum without values", klbi.Networking{Annotations: []klbi.Annotation{{Key: "a", Type: "enum"}}}, "needs values"},
		{"values on string", klbi.Networking{Annotations: []klbi.Annotation{{Key: "a", Values: []string{"x"}}}}, "values are for type enum"},
		{"min above max", klbi.Networking{Annotations: []klbi.Annotation{{Key: "a", Type: "int", Min: &two, Max: &one}}}, "min 2 above max 1"},
		{"min on bool", klbi.Networking{Annotations: []klbi.Annotation{{Key: "a", Type: "bool", Min: &one}}}, "min and max are for type int"},
		{"type", klbi.Networking{Annotations: []klbi.Annotation{{Key: "a", Type: "float"}}}, `type "float"`},
		{"on", klbi.Networking{Annotations: []klbi.Annotation{{Key: "a", On: []string{"silo"}}}}, `on "silo"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.n.Check()
			if tc.says == "" && err != nil || tc.says != "" && (err == nil || !strings.Contains(err.Error(), tc.says)) {
				t.Errorf("Check: %v, want %q", err, tc.says)
			}
		})
	}
	var nothing *klbi.Networking
	if err := nothing.Check(); err != nil {
		t.Errorf("nil: %v", err)
	}
}

func TestValidateAnnotations(t *testing.T) {
	n := drivertest.FakeNetworking()
	const d = "fake.kevaso.com/"
	for _, tc := range []struct {
		name string
		on   string
		a    map[string]string
		says []string // one per error, in order; nil: fine
	}{
		{"fine", klbi.OnService, map[string]string{d + "balancer": "edge", d + "balancer-size": "large", d + "max-connections": "10000", d + "proxy-protocol": "false"}, nil},
		{"others' domains and core's aren't its business", klbi.OnService, map[string]string{"linode.kevaso.com/nodebalancer": "x", "kevaso.com/owner": "y", "fake-work.kevaso.com/z": "1"}, nil},
		{"misspelled", klbi.OnService, map[string]string{d + "balancr": "edge"},
			[]string{"annotation fake.kevaso.com/balancr: not an annotation fake accepts on a service; did you mean fake.kevaso.com/balancer? (it accepts fake.kevaso.com/balancer, fake.kevaso.com/balancer-size, fake.kevaso.com/max-connections, fake.kevaso.com/proxy-protocol)"}},
		{"nothing like it", klbi.OnService, map[string]string{d + "colour": "red"}, []string{"fake.kevaso.com/colour: not an annotation fake accepts on a service (it accepts"}},
		{"bad enum", klbi.OnService, map[string]string{d + "balancer-size": "huge"}, []string{`annotation fake.kevaso.com/balancer-size: "huge": want one of small, medium, large`}},
		{"bad int", klbi.OnService, map[string]string{d + "max-connections": "lots"}, []string{`"lots" isn't a whole number`}},
		{"int too big", klbi.OnService, map[string]string{d + "max-connections": "10001"}, []string{"10001 is above 10000"}},
		{"int too small", klbi.OnService, map[string]string{d + "max-connections": "0"}, []string{"0 is below 1"}},
		{"bad bool", klbi.OnService, map[string]string{d + "proxy-protocol": "yes"}, []string{`"yes": want true or false`}},
		{"pattern is the whole value", klbi.OnService, map[string]string{d + "balancer": "Edge 1"}, []string{`"Edge 1" doesn't match`}},
		{"an IP's annotation on a service", klbi.OnService, map[string]string{d + "tag": "x"}, []string{"fake.kevaso.com/tag: it goes on ip, not on a service"}},
		{"on an IP", klbi.OnIP, map[string]string{d + "tag": "x"}, nil},
		{"a service's on an IP", klbi.OnIP, map[string]string{d + "balancer": "x"}, []string{"fake.kevaso.com/balancer: it goes on service, not on an IP (it accepts fake.kevaso.com/tag)"}},
		{"two, sorted", klbi.OnService, map[string]string{d + "zz": "1", d + "balancer-size": "huge"}, []string{"balancer-size", "zz"}},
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
			var ae *klbi.AnnotationError
			if !errors.As(err, &ae) || !strings.HasPrefix(ae.Name, d) {
				t.Errorf("not an AnnotationError naming the annotation: %#v", err)
			}
		})
	}
	// A second account reads its own domain: the same declaration, another name.
	if err := n.ValidateAnnotations("fake-work", klbi.OnService, map[string]string{"fake-work.kevaso.com/balancr": "x"}); err == nil || !strings.Contains(err.Error(), "did you mean fake-work.kevaso.com/balancer?") {
		t.Errorf("second account: %v", err)
	}
	var nothing *klbi.Networking
	if err := nothing.ValidateAnnotations("old", klbi.OnService, map[string]string{"old.kevaso.com/anything": "x"}); err != nil {
		t.Errorf("declares nothing, checks nothing: %v", err)
	}
}
