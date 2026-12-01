package apiserver_test

import (
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// A worker reads a secret of kevaso-system only when a StorageClass names it (its node side
// mounts the class's volumes with it) or a Provider whose controller side may run on it names it;
// never another one, write-only or not.
func TestAWorkerReadsOnlyTheSecretsAClassOrProviderNames(t *testing.T) {
	e := setupAuthWithVault(t)
	if err := e.admin.Create(e.ctx, ns(v1.SystemNamespace)); err != nil && !client.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	for _, name := range []string{"class-keys", "provider-keys", "other"} {
		if err := e.admin.Create(e.ctx, &v1.Secret{TypeMeta: tmeta("Secret"), ObjectMeta: meta.ObjectMeta{Name: name, Namespace: v1.SystemNamespace},
			Spec: v1.SecretSpec{Data: map[string][]byte{"token": []byte("t-" + name)}}}); err != nil {
			t.Fatal(err)
		}
	}
	sha := strings.Repeat("ab", 32)
	if err := e.admin.Create(e.ctx, &v1.Provider{TypeMeta: tmeta("Provider"), ObjectMeta: meta.ObjectMeta{Name: "acme"},
		Spec: v1.ProviderSpec{Version: "1", Drivers: []string{"ksi"}, SecretRef: &v1.ClassSecretRef{Name: "provider-keys"},
			ControllerSide: &v1.ProviderSide{Runtime: v1.RuntimeProcess, Sources: []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "https://example.com/c", SHA256: sha}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.admin.Create(e.ctx, &v1.StorageClass{TypeMeta: tmeta("StorageClass"), ObjectMeta: meta.ObjectMeta{Name: "shared"},
		Spec: v1.StorageClassSpec{Provider: "acme", Driver: "acme", SecretRef: v1.ClassSecretRef{Name: "class-keys"}}}); err != nil {
		t.Fatal(err)
	}
	worker := enrollHost(t, e, "hv1", "worker")
	read := func(name string) (client.SecretValue, error) {
		var v client.SecretValue
		err := worker.Call(e.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/"+v1.SystemNamespace+"/secrets/"+name+"/value?key=*", nil, &v)
		return v, err
	}
	for _, name := range []string{"class-keys", "provider-keys"} {
		if v, err := read(name); err != nil || string(v.Data["token"]) != "t-"+name {
			t.Errorf("%s: %v %v", name, err, v.Data)
		}
	}
	if _, err := read("other"); code(err) != http.StatusForbidden {
		t.Errorf("a secret nothing names: %v, want 403", err)
	}
}
