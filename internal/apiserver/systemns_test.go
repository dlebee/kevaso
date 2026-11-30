package apiserver_test

import (
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// A fresh cluster already has the protected namespace kevaso-system: the system owns it, so an
// admin puts a provider's secret there straight away, with no namespace to apply first.
func TestAFreshClusterHasTheSystemNamespace(t *testing.T) {
	e := setupAuth(t)
	var n v1.Namespace
	if err := e.admin.Get(e.ctx, "Namespace", "", v1.SystemNamespace, &n); err != nil {
		t.Fatalf("namespace %s on a fresh cluster: %v", v1.SystemNamespace, err)
	}
	sa := &v1.ServiceAccount{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "ServiceAccount"},
		ObjectMeta: meta.ObjectMeta{Name: "provider-juicefs", Namespace: v1.SystemNamespace}}
	if err := e.admin.Create(e.ctx, sa); err != nil {
		t.Fatalf("an object in %s on a fresh cluster: %v", v1.SystemNamespace, err)
	}
}
