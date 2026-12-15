package apiserver_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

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
		Spec: v1.StorageClassSpec{Provider: "acme", Driver: "acme", Parameters: v1.ClassParameters{
			"data": map[string]any{"bucket": "b", "accessKey": map[string]any{"secretRef": map[string]any{"name": "class-keys", "key": "token"}}}}}}); err != nil {
		t.Fatal(err)
	}
	worker := enrollHost(t, e, "hv1", "worker")
	setReady(t, e, "hv1", meta.ConditionTrue) // the provider's controller side runs on a ready worker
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

func setReady(t *testing.T, e *authEnv, name string, status meta.ConditionStatus) {
	t.Helper()
	var h v1.Host
	if err := e.admin.Get(e.ctx, "Host", "", name, &h); err != nil {
		t.Fatal(err)
	}
	meta.SetCondition(&h.Status.Conditions, meta.Condition{Type: "Ready", Status: status}, time.Now())
	if err := e.admin.UpdateStatus(e.ctx, &h); err != nil {
		t.Fatal(err)
	}
}

// A Provider's secret is read only by the worker that runs its controller side (one copy: the
// first ready worker by name), not by every worker its placement selects. When that worker is
// no longer ready the side moves, and the next worker reads it.
func TestOnlyTheWorkerRunningAProvidersControllerSideReadsItsSecret(t *testing.T) {
	e := setupAuthWithVault(t)
	if err := e.admin.Create(e.ctx, ns(v1.SystemNamespace)); err != nil && !client.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	if err := e.admin.Create(e.ctx, &v1.Secret{TypeMeta: tmeta("Secret"), ObjectMeta: meta.ObjectMeta{Name: "provider-keys", Namespace: v1.SystemNamespace},
		Spec: v1.SecretSpec{Data: map[string][]byte{"token": []byte("t")}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.admin.Create(e.ctx, &v1.Provider{TypeMeta: tmeta("Provider"), ObjectMeta: meta.ObjectMeta{Name: "acme"},
		Spec: v1.ProviderSpec{Version: "1", Drivers: []string{"ksi"}, SecretRef: &v1.ClassSecretRef{Name: "provider-keys"},
			ControllerSide: &v1.ProviderSide{Runtime: v1.RuntimeProcess, Placement: &v1.ProviderPlacement{On: v1.PlacementWorkers},
				Sources: []v1.ProviderSource{{OS: "linux", Arch: "amd64", URL: "https://example.com/c", SHA256: strings.Repeat("ab", 32)}}}}}); err != nil {
		t.Fatal(err)
	}
	workers := map[string]*client.Client{}
	for _, name := range []string{"w1", "w2", "w3"} {
		workers[name] = enrollHost(t, e, name, "worker")
		setReady(t, e, name, meta.ConditionTrue)
	}
	read := func(name string) error {
		var v client.SecretValue
		return workers[name].Call(e.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/"+v1.SystemNamespace+"/secrets/provider-keys/value?key=*", nil, &v)
	}
	if err := read("w1"); err != nil {
		t.Errorf("w1 runs the controller side: %v", err)
	}
	for _, name := range []string{"w2", "w3"} {
		if err := read(name); code(err) != http.StatusForbidden {
			t.Errorf("%s does not run the controller side: %v, want 403", name, err)
		}
	}
	setReady(t, e, "w1", meta.ConditionFalse) // the side moves to w2
	if err := read("w2"); err != nil {
		t.Errorf("w2 runs the controller side now: %v", err)
	}
	for _, name := range []string{"w1", "w3"} {
		if err := read(name); code(err) != http.StatusForbidden {
			t.Errorf("%s does not run the controller side now: %v, want 403", name, err)
		}
	}
}
