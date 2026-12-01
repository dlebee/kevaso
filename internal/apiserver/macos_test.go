package apiserver

import (
	"slices"
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

func TestMacSiloProblems(t *testing.T) {
	ok := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "ios", Namespace: "dev"}, Spec: v1.SiloSpec{Runtime: "tart", Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}, Container: &v1.ContainerSource{Image: "ghcr.io/cirruslabs/macos-tahoe-base:latest"}}}
	other := []*v1.EgressPolicy{{ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "dev"}, Spec: v1.EgressPolicySpec{SiloSelector: map[string]string{"app": "db"}}}}
	if p := macSiloProblems(ok, other); len(p) != 0 {
		t.Fatalf("a plain macOS silo: %v", p)
	}
	bad := *ok
	bad.Spec.ServiceAccount = "app"
	bad.Spec.Secrets = []v1.SiloSecret{{Name: "github", Deliver: v1.DeliverFile}, {Name: "db", Key: "pw", Deliver: v1.DeliverIntercept, To: &v1.InjectTarget{Host: "api.example.com"}}}
	bad.Spec.Services = []v1.SiloService{{}}
	all := append(slices.Clone(other), &v1.EgressPolicy{ObjectMeta: meta.ObjectMeta{Name: "all", Namespace: "dev"}})
	p := strings.Join(macSiloProblems(&bad, all), "|")
	for _, want := range []string{"secret db: deliver intercept isn't on macOS silos yet", "cluster address", "egress policy all selects", "can't restrict its egress"} {
		if !strings.Contains(p, want) {
			t.Errorf("missing %q in %q", want, p)
		}
	}
	if strings.Contains(p, "policy db") || strings.Contains(p, "github") {
		t.Errorf("a policy that doesn't select it, or a file secret, was named: %q", p)
	}
	// file, once and env: written into the guest's RAM disk.
	fine := *ok
	fine.Spec.Secrets = []v1.SiloSecret{{Name: "github", Deliver: v1.DeliverFile}, {Name: "seed", Key: "v", Deliver: v1.DeliverOnce},
		{Name: "db", Key: "pw"}, {Name: "signer", Deliver: v1.DeliverSign}, {Name: "ai", Key: "t", Deliver: v1.DeliverProxy, To: &v1.InjectTarget{Host: "api.anthropic.com"}}}
	fine.Spec.Env = []v1.EnvVar{{Name: "TOKEN", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "github", Key: "token"}}}}
	if p := macSiloProblems(&fine, other); len(p) != 0 {
		t.Fatalf("file, once and env on a macOS silo: %v", p)
	}
}
