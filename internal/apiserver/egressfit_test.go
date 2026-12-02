package apiserver_test

import (
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// An EgressPolicy is refused when it selects an OpenShell silo with a rule OpenShell can't take (a
// range, UDP). One that selects a macOS silo is admitted (the Mac's pf and gate enforce it), and so
// is one that selects only what OpenShell can take.
func TestEgressPolicyFitsTheSilosItSelects(t *testing.T) {
	e := setupAuth(t)
	mustCreate(t, e, ns("dev"))
	res := v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}
	for _, s := range []*v1.Silo{
		{ObjectMeta: meta.ObjectMeta{Name: "mac", Namespace: "dev", Labels: map[string]string{"os": "mac"}},
			Spec: v1.SiloSpec{Runtime: "tart", Resources: res, Container: &v1.ContainerSource{Image: "ghcr.io/cirruslabs/macos-tahoe-base:latest"}}},
		{ObjectMeta: meta.ObjectMeta{Name: "agent", Namespace: "dev", Labels: map[string]string{"app": "agent"}},
			Spec: v1.SiloSpec{Runtime: "openshell", Resources: res, Container: &v1.ContainerSource{Image: "ubuntu-24.04"}}},
	} {
		s.TypeMeta = meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}
		mustCreate(t, e, s)
	}
	pol := func(name string, sel map[string]string, rules ...v1.EgressRule) *v1.EgressPolicy {
		return &v1.EgressPolicy{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "EgressPolicy"},
			ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "dev"}, Spec: v1.EgressPolicySpec{SiloSelector: sel, Egress: rules}}
	}
	for _, c := range []struct {
		p    *v1.EgressPolicy
		want string
	}{
		{pol("range", map[string]string{"app": "agent"}, v1.EgressRule{To: "10.0.0.0/8", Ports: []string{"443"}}), "address range"},
		{pol("udp", map[string]string{"app": "agent"}, v1.EgressRule{To: "198.51.100.9", Ports: []string{"53"}, Protocols: []string{"udp"}}), "no UDP"},
	} {
		err := e.admin.Create(e.ctx, c.p)
		if code(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want 422 saying %q", c.p.Name, err, c.want)
		}
	}
	if err := e.admin.Create(e.ctx, pol("github", map[string]string{"app": "agent"}, v1.EgressRule{To: "api.github.com"})); err != nil {
		t.Fatalf("a name OpenShell can enforce: %v", err)
	}
	if err := e.admin.Create(e.ctx, pol("mac", map[string]string{"os": "mac"}, v1.EgressRule{To: "10.0.0.0/8", Ports: []string{"443"}}, v1.EgressRule{To: "api.github.com"})); err != nil {
		t.Fatalf("a policy selecting a macOS silo: %v", err)
	}
}
