package apiserver

import (
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// A macOS silo takes every secret mode and EgressPolicy (ADR 0012); only ports and a service are
// refused (it has no cluster address).
func TestMacSiloProblems(t *testing.T) {
	ok := &v1.Silo{ObjectMeta: meta.ObjectMeta{Name: "ios", Namespace: "dev"}, Spec: v1.SiloSpec{Runtime: "tart", Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}, Container: &v1.ContainerSource{Image: "ghcr.io/cirruslabs/macos-tahoe-base:latest"}}}
	all := []*v1.EgressPolicy{{ObjectMeta: meta.ObjectMeta{Name: "all", Namespace: "dev"}, Spec: v1.EgressPolicySpec{Egress: []v1.EgressRule{{To: "api.github.com"}}}}}
	every := *ok
	every.Spec.Secrets = []v1.SiloSecret{{Name: "github", Deliver: v1.DeliverFile}, {Name: "seed", Key: "v", Deliver: v1.DeliverOnce},
		{Name: "db", Key: "pw"}, {Name: "signer", Deliver: v1.DeliverSign},
		{Name: "ai", Key: "t", Deliver: v1.DeliverProxy, To: &v1.InjectTarget{Host: "api.anthropic.com"}},
		{Name: "gh", Key: "t", Deliver: v1.DeliverIntercept, To: &v1.InjectTarget{Host: "api.github.com"}}}
	every.Spec.Env = []v1.EnvVar{{Name: "TOKEN", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "github", Key: "token"}}}}
	if p := macSiloProblems(&every, all); len(p) != 0 {
		t.Fatalf("every mode, selected by a policy: %v", p)
	}
	bad := *ok
	bad.Spec.Services = []v1.SiloService{{}}
	if p := strings.Join(macSiloProblems(&bad, nil), "|"); !strings.Contains(p, "cluster address") {
		t.Errorf("a service on a macOS silo: %q", p)
	}
}
