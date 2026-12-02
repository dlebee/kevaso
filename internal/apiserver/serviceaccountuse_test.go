package apiserver_test

import (
	"context"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// giveUse makes service account sa in ns, with use on secrets (every one, or those named): what a
// silo running as it needs before it is given a secret.
func giveUse(t *testing.T, ctx context.Context, c *client.Client, ns, sa string, names ...string) {
	t.Helper()
	tm := func(k string) meta.TypeMeta { return meta.TypeMeta{APIVersion: v1.APIVersion, Kind: k} }
	for _, o := range []meta.Object{
		&v1.ServiceAccount{TypeMeta: tm("ServiceAccount"), ObjectMeta: meta.ObjectMeta{Name: sa, Namespace: ns}},
		&v1.Role{TypeMeta: tm("Role"), ObjectMeta: meta.ObjectMeta{Name: sa + "-secrets", Namespace: ns},
			Rules: []v1.PolicyRule{{Verbs: []string{v1.VerbUse}, Resources: []string{"secrets"}, ResourceNames: names}}},
		&v1.RoleBinding{TypeMeta: tm("RoleBinding"), ObjectMeta: meta.ObjectMeta{Name: sa + "-secrets", Namespace: ns},
			RoleRef: v1.RoleRef{Kind: "Role", Name: sa + "-secrets"}, Subjects: []v1.Subject{{Kind: "ServiceAccount", Name: sa, Namespace: ns}}},
	} {
		if err := c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
}
