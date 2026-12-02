package policy

import (
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/builtin/kri/openshell"
	"kevaso.com/core/sdk/kri"
)

func egress(name string, sel map[string]string, rules ...v1.EgressRule) *v1.EgressPolicy {
	return &v1.EgressPolicy{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: name}, Spec: v1.EgressPolicySpec{SiloSelector: sel, Egress: rules}}
}

func osSilo(name string, labels map[string]string) *v1.Silo {
	return &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: name, Labels: labels},
		Spec: v1.SiloSpec{Runtime: "openshell", Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}}}
}

// The EgressPolicies that select the silo, unioned, are its endpoints; another silo's are not.
func TestFor(t *testing.T) {
	s := osSilo("agent", map[string]string{"app": "agent"})
	pols := []*v1.EgressPolicy{
		egress("web", map[string]string{"app": "agent"}, v1.EgressRule{To: "api.github.com"}, v1.EgressRule{To: "*.npmjs.org", Ports: []string{"443", "8443"}}),
		egress("db", nil, v1.EgressRule{To: "203.0.113.7/32", Ports: []string{"5432"}}),
		egress("other", map[string]string{"app": "other"}, v1.EgressRule{To: "evil.example.com"}),
	}
	p, problems := For(s, pols, nil)
	if len(problems) != 0 {
		t.Fatalf("problems: %v", problems)
	}
	want := []kri.Endpoint{{Host: "*.npmjs.org", Port: 443}, {Host: "*.npmjs.org", Port: 8443}, {Host: "203.0.113.7", Port: 5432}, {Host: "api.github.com", Port: 443}}
	if len(p.Egress) != len(want) {
		t.Fatalf("egress %v", p.Egress)
	}
	for i := range want {
		if p.Egress[i] != want[i] {
			t.Errorf("egress[%d] = %v, want %v", i, p.Egress[i], want[i])
		}
	}
	// No policy selects it: OpenShell lists nothing, so it reaches nothing outside.
	if p, _ := For(osSilo("lone", nil), pols[2:], nil); len(p.Egress) != 0 {
		t.Fatalf("a silo no policy selects: %v", p.Egress)
	}
}

func TestCheck(t *testing.T) {
	s := osSilo("agent", nil)
	bad := egress("bad", nil,
		v1.EgressRule{To: "0.0.0.0/0", Ports: []string{"30303"}, Protocols: []string{"tcp", "udp"}}, // a range, and UDP
		v1.EgressRule{To: "198.51.100.9"},                                 // a single address, but every port
		v1.EgressRule{To: "198.51.100.9", Ports: []string{"30000-30100"}}, // too many ports
	)
	s.Spec.ServiceAccount = "app"
	s.Spec.Secrets = []v1.SiloSecret{{Name: "db"}}
	got := strings.Join(Check(s, []*v1.EgressPolicy{bad}, nil), "\n")
	for _, want := range []string{"address range", "needs ports", "at most 16"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	// intercept is the one mode OpenShell can't take: refused, naming what to use instead.
	ic := osSilo("agent", nil)
	ic.Spec.Secrets = []v1.SiloSecret{{Name: "k", Key: "t", Deliver: v1.DeliverIntercept, To: &v1.InjectTarget{Host: "api.github.com"}}}
	if got := Check(ic, nil, nil); len(got) != 1 || !strings.Contains(got[0], "not supported by this runtime") || !strings.Contains(got[0], "proxy, broker or env") {
		t.Errorf("intercept on OpenShell: %v", got)
	}
	// file and once (exec into the sandbox's /dev/shm), env and envFrom (set at create), broker,
	// sign and proxy (its host's sandbox endpoint).
	ok := osSilo("agent", nil)
	ok.Spec.Env = []v1.EnvVar{{Name: "A", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "x", Key: "k"}}}}
	ok.Spec.EnvFrom = []v1.EnvFromSource{{SecretRef: &v1.SecretReference{Name: "x"}}}
	ok.Spec.Secrets = []v1.SiloSecret{{Name: "tls", Deliver: v1.DeliverFile}, {Name: "seed", Key: "v", Deliver: v1.DeliverOnce},
		{Name: "db"}, {Name: "signer", Deliver: v1.DeliverSign}, {Name: "ai", Key: "t", Deliver: v1.DeliverProxy, To: &v1.InjectTarget{Host: "api.anthropic.com"}}}
	if got := Check(ok, nil, nil); len(got) != 0 {
		t.Errorf("file, once, broker, sign and proxy on openshell: %v", got)
	}
	if p := ok.Spec.Secrets[1].FilePathOn(ok.Spec.Runtime, "v"); p != "/dev/shm/secrets/seed/v" {
		t.Errorf("once path on openshell: %s", p)
	}
	if !SelfEnforced("openshell-container") || SelfEnforced("cloud-hypervisor") {
		t.Error("SelfEnforced")
	}
}

// EgressPolicies and OpenShellPolicies are one file: egress rules stay kv_N, in host order, and each
// OpenShell rule is osp_<policy>_<rule>, in the silo's list order then the object's order.
// Nothing of either is the same deny-all. A name with no object is left out.
func TestEgressAndOpenShellPoliciesAreOneFile(t *testing.T) {
	s := &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: "box"},
		Spec: v1.SiloSpec{Runtime: "openshell", Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}, OpenShellPolicies: []string{"b", "gone", "a"}}}
	egress := []*v1.EgressPolicy{egress("web", nil, v1.EgressRule{To: "b.example.com"}, v1.EgressRule{To: "a.example.com"})}
	policies := []*v1.OpenShellPolicy{
		{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: "a"}, Spec: v1.OpenShellPolicySpec{NetworkPolicies: []v1.OpenShellNetworkPolicy{{
			Name: "web", Endpoints: []v1.OpenShellEndpoint{{Host: "example.com", Port: 443, Protocol: "rest", Path: "/", Access: v1.AccessReadOnly}},
		}}}},
		{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: "b"}, Spec: v1.OpenShellPolicySpec{NetworkPolicies: []v1.OpenShellNetworkPolicy{
			{Name: "z", Endpoints: []v1.OpenShellEndpoint{{Host: "z.example.com", Port: 443}}, Binaries: []v1.OpenShellBinary{{Path: "/usr/bin/curl"}}},
			{Name: "y", Endpoints: []v1.OpenShellEndpoint{{Host: "y.example.com", Port: 80}, {Host: "y.example.com", Port: 443, Path: "/v1"}}},
		}}},
		{ObjectMeta: meta.ObjectMeta{Namespace: "other", Name: "b"}},
	}
	p, problems := For(s, egress, policies)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if len(p.Rules) != 3 || p.Rules[0].Name != "osp_b_z" || p.Rules[1].Name != "osp_b_y" || p.Rules[2].Name != "osp_a_web" {
		t.Fatalf("rules %v", p.Rules)
	}
	if len(p.Rules[1].Endpoints) != 2 || p.Rules[1].Endpoints[0].Port != 80 || p.Rules[1].Endpoints[1].Path != "/v1" {
		t.Fatalf("endpoints reordered: %+v", p.Rules[1].Endpoints)
	}
	got := openshell.PolicyYAML(p)
	want := openshell.PolicyYAML(kri.Policy{}) + "network_policies:\n" +
		"  kv_0:\n    name: kv_0\n    endpoints:\n      - host: \"a.example.com\"\n        port: 443\n    binaries:\n      - path: \"/**\"\n" +
		"  kv_1:\n    name: kv_1\n    endpoints:\n      - host: \"b.example.com\"\n        port: 443\n    binaries:\n      - path: \"/**\"\n" +
		"  osp_b_z:\n    name: osp_b_z\n    endpoints:\n      - host: \"z.example.com\"\n        port: 443\n    binaries:\n      - path: \"/usr/bin/curl\"\n" +
		"  osp_b_y:\n    name: osp_b_y\n    endpoints:\n      - host: \"y.example.com\"\n        port: 80\n      - host: \"y.example.com\"\n        port: 443\n        path: \"/v1\"\n        enforcement: enforce\n    binaries:\n      - path: \"/**\"\n" +
		"  osp_a_web:\n    name: osp_a_web\n    endpoints:\n      - host: \"example.com\"\n        port: 443\n        protocol: rest\n        path: \"/\"\n        access: read-only\n        enforcement: enforce\n    binaries:\n      - path: \"/**\"\n"
	if got != want {
		t.Fatalf("policy file:\n%s\nwant:\n%s", got, want)
	}
	empty, _ := For(&v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: "box"}, Spec: v1.SiloSpec{Runtime: "openshell", Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}}}, nil, nil)
	if yaml := openshell.PolicyYAML(empty); yaml != openshell.PolicyYAML(kri.Policy{}) || strings.Contains(yaml, "network_policies") {
		t.Fatalf("no egress and no policies:\n%s", yaml)
	}
	missing, _ := For(s, nil, nil)
	if yaml := openshell.PolicyYAML(missing); strings.Contains(yaml, "network_policies") {
		t.Fatalf("a listed name with no object was rendered:\n%s", yaml)
	}
}
