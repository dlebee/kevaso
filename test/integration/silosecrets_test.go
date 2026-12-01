package integration

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
)

// A silo's secrets in its own spec, through the API, the host's local endpoint and the broker: every
// way in (env, envFrom, file with a key and without, once, broker one key and every key, sign),
// each where the spec says and nowhere else.
func TestSiloSecretModes(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	saUses(t, c.ctx, c.admin, "web3", "app")
	for _, s := range []*v1.Secret{
		keyed("db", map[string]string{"username": "app", "password": "pw-1"}),
		keyed("api", map[string]string{"token": "tok-1", "id": "id-1"}),
		keyed("plain", map[string]string{"token": "only"}),
	} {
		if err := c.admin.Create(c.ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	key := secretObj("signer", nil, "")
	key.Spec.Type, key.Spec.Generate = v1.SecretEd25519, v1.PrivateKeyKey
	if err := c.admin.Create(c.ctx, key); err != nil {
		t.Fatal(err)
	}
	s := silo("node", "web3")
	s.Spec.ServiceAccount = "app"
	s.Spec.Env = []v1.EnvVar{{Name: "PGPASSWORD", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "db", Key: "password"}}}}
	s.Spec.EnvFrom = []v1.EnvFromSource{{SecretRef: &v1.SecretReference{Name: "api"}, Prefix: "API_"}}
	s.Spec.Secrets = []v1.SiloSecret{
		{Name: "db", Key: "password", Deliver: v1.DeliverFile, Path: "/run/pw"}, // one key, at a path
		{Name: "db", Deliver: v1.DeliverFile},                                   // every key, one file each
		{Name: "plain", Key: "token", Deliver: v1.DeliverOnce},                  // /run/secrets/plain/token
		{Name: "api", Deliver: v1.DeliverOnce, Path: "/run/once-api"},           // every key, in a folder
		{Name: "api", Key: "token"},                                             // broker, one key
		{Name: "db"},                                                            // broker, every key
		{Name: "signer", Deliver: v1.DeliverSign},
	}
	if err := c.admin.Create(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Status.Host = "hv1"
	if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
		t.Fatal(err)
	}

	// What the host writes: variables, files and read-once files, each from its entry.
	hv1 := c.host(t, "hv1")
	deliveries := func(op string) []string {
		t.Helper()
		var r client.BrokerResponse
		if err := hv1.Call(c.ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{Namespace: "web3", Name: "node", UID: s.UID,
			Request: client.BrokerRequest{Op: op}}, &r); err != nil || r.Error != "" {
			t.Fatalf("%s: %v %s", op, err, r.Error)
		}
		var out []string
		for _, d := range secretDeliveries(r.Deliveries) {
			where := d.Path
			if d.Mode == v1.DeliverEnv {
				where = "$" + d.Env
			}
			out = append(out, fmt.Sprintf("%s %s %s/%s=%s", d.Mode, where, d.Name, d.Key, d.Value))
		}
		sort.Strings(out)
		return out
	}
	want := []string{
		"env $API_ID api/id=id-1", "env $API_TOKEN api/token=tok-1", "env $PGPASSWORD db/password=pw-1",
		"file /run/pw db/password=pw-1", "file /run/secrets/db/password db/password=pw-1", "file /run/secrets/db/username db/username=app",
		"once /run/once-api/id api/id=id-1", "once /run/once-api/token api/token=tok-1", "once /run/secrets/plain/token plain/token=only",
	}
	if got := deliveries(client.OpDeliveryValues); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("delivery values:\n got %q\nwant %q", got, want)
	}
	for i, w := range want { // the same, without values
		want[i] = w[:strings.LastIndex(w, "=")+1]
	}
	if got := deliveries(client.OpDeliveries); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("deliveries:\n got %q\nwant %q", got, want)
	}

	// What the silo asks for: broker entries only, the keys they give.
	eps := c.endpoints(t, "hv1")
	eps.add(t, s)
	get := func(path string) epAnswer { return eps.call(t, s, http.MethodGet, path, nil) }
	every := func(path string) map[string]string {
		t.Helper()
		a := get(path)
		var all agent.SecretKeys
		if err := json.Unmarshal([]byte(a.body), &all); a.code != 200 || err != nil {
			t.Fatalf("%s: %d %q", path, a.code, a.body)
		}
		out := map[string]string{}
		for k, v := range all.Data {
			out[k] = string(v)
		}
		return out
	}
	if a := get("/v1/secrets/api/token"); a.code != 200 || a.body != "tok-1" {
		t.Fatalf("broker, one key: %d %q", a.code, a.body)
	}
	if d := every("/v1/secrets/api/*"); fmt.Sprint(d) != "map[token:tok-1]" {
		t.Fatalf("broker, every key of an entry naming one: %v", d)
	}
	if d := every("/v1/secrets/db/*"); fmt.Sprint(d) != "map[password:pw-1 username:app]" {
		t.Fatalf("broker, every key: %v", d)
	}
	if a := get("/v1/secrets/db/username"); a.code != 200 || a.body != "app" {
		t.Fatalf("broker, a key of an entry giving every key: %d %q", a.code, a.body)
	}
	for _, p := range []string{"/v1/secrets/api/id", "/v1/secrets/plain/token", "/v1/secrets/signer/" + v1.PrivateKeyKey} {
		if a := get(p); a.code != 404 {
			t.Fatalf("%s (not a broker key of this silo): %d %q", p, a.code, a.body)
		}
	}

	// Sign: each signature verifies; the same payload twice and payloads out of order are fine.
	pk := get("/v1/keys/signer")
	if pk.code != 200 {
		t.Fatalf("public key: %d %s", pk.code, pk.body)
	}
	pub, _ := hex.DecodeString(strings.TrimSpace(pk.body))
	for _, payload := range []string{"block 9", "block 7", "block 9", "block 8"} {
		a := eps.call(t, s, http.MethodPost, "/v1/sign/signer", []byte(payload))
		sig, _ := hex.DecodeString(strings.TrimSpace(a.body))
		if a.code != 200 || !ed25519.Verify(pub, []byte(payload), sig) {
			t.Fatalf("sign %q: %d %s", payload, a.code, a.body)
		}
	}
	if a := eps.call(t, s, http.MethodPost, "/v1/sign/api", []byte("x")); a.code != 404 {
		t.Fatalf("signing with a secret the silo has no sign entry for: %d %s", a.code, a.body)
	}
}

// A silo names any secret of its namespace, as in Kubernetes: whoever may write the silo may give
// it a secret, with no use on it, and the silo needs no service account for it (the namespace is
// the boundary). Its deliveries and the broker give it. A registry pull secret still needs use.
func TestSiloSecretsNeedNoUse(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	if err := c.admin.Create(c.ctx, keyed("db", map[string]string{"token": "pw-1"})); err != nil {
		t.Fatal(err)
	}
	if err := c.admin.Create(c.ctx, &v1.Role{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Role"},
		ObjectMeta: meta.ObjectMeta{Name: "silos-only", Namespace: "web3"},
		Rules:      []v1.PolicyRule{{Verbs: []string{"get", "list", "watch", "create", "update", "delete"}, Resources: []string{"silos"}}}}); err != nil {
		t.Fatal(err)
	}
	c.bind(t, "nouse", "Role", "silos-only")
	nouse := c.as(t, "nouse")

	s := silo("node", "web3")
	s.Spec.Secrets = []v1.SiloSecret{{Name: "db", Key: "token"}, {Name: "db", Key: "token", Deliver: v1.DeliverFile}}
	if err := nouse.Create(c.ctx, s); err != nil {
		t.Fatalf("a person with no use on the secret, a silo with no service account: %v", err)
	}
	env := silo("env", "web3")
	env.Spec.EnvFrom = []v1.EnvFromSource{{SecretRef: &v1.SecretReference{Name: "db"}}}
	if err := nouse.Create(c.ctx, env); err != nil {
		t.Fatalf("envFrom with no service account: %v", err)
	}
	s.Status.Host = "hv1"
	if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	hv1 := c.host(t, "hv1")
	broker := func(op string) client.BrokerResponse {
		t.Helper()
		var r client.BrokerResponse
		if err := hv1.Call(c.ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{Namespace: "web3", Name: "node", UID: s.UID,
			Request: client.BrokerRequest{Op: op, Name: "db", Key: "token"}}, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := broker(client.OpGetSecret); string(r.Value) != "pw-1" {
		t.Fatalf("the broker gives it: %+v", r)
	}
	if ds := secretDeliveries(broker(client.OpDeliveryValues).Deliveries); len(ds) != 1 || string(ds[0].Value) != "pw-1" {
		t.Fatalf("its file is delivered: %+v", ds)
	}

	// A registry pull secret still needs use.
	reg := &v1.Secret{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Secret"}, ObjectMeta: meta.ObjectMeta{Name: "pull", Namespace: "web3"},
		Spec: v1.SecretSpec{Type: v1.SecretRegistry, Server: "ghcr.io", Username: "bot", Data: map[string][]byte{v1.PasswordKey: []byte("x")}}}
	if err := c.admin.Create(c.ctx, reg); err != nil {
		t.Fatal(err)
	}
	pulled := containerSilo("pulled", "web3", "docker")
	pulled.Spec.Container = &v1.ContainerSource{Image: "ghcr.io/acme/app:1", Pull: &v1.ImagePull{Secrets: []string{"pull"}}}
	if err := nouse.Create(c.ctx, pulled); status(err) != http.StatusForbidden || !strings.Contains(err.Error(), "may not use secret pull") {
		t.Fatalf("a pull secret without use: want 403, got %v", err)
	}
}

// saUses makes service account sa of namespace ns and lets it use every secret of ns: a Role
// with use on secrets, bound to it. A silo naming sa may then be given ns's secrets.
func saUses(t *testing.T, ctx context.Context, cl *client.Client, ns, sa string) {
	t.Helper()
	if err := cl.Create(ctx, &v1.ServiceAccount{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "ServiceAccount"},
		ObjectMeta: meta.ObjectMeta{Name: sa, Namespace: ns}}); err != nil && !client.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	role := &v1.Role{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Role"}, ObjectMeta: meta.ObjectMeta{Name: "use-secrets", Namespace: ns},
		Rules: []v1.PolicyRule{{Verbs: []string{v1.VerbUse}, Resources: []string{"secrets"}}}}
	if err := cl.Create(ctx, role); err != nil && !client.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	if err := cl.Create(ctx, &v1.RoleBinding{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "RoleBinding"},
		ObjectMeta: meta.ObjectMeta{Name: "use-secrets-" + sa, Namespace: ns}, RoleRef: v1.RoleRef{Kind: "Role", Name: "use-secrets"},
		Subjects: []v1.Subject{{Kind: "ServiceAccount", Name: sa}}}); err != nil {
		t.Fatal(err)
	}
}

// egressPolicy is an EgressPolicy of ns selecting the silos with labels sel (nil: every silo of
// ns), opening rules.
func egressPolicy(name, ns string, sel map[string]string, rules ...v1.EgressRule) *v1.EgressPolicy {
	return &v1.EgressPolicy{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "EgressPolicy"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: ns},
		Spec: v1.EgressPolicySpec{SiloSelector: sel, Egress: rules}}
}

// secretDeliveries are ds without the silo's service account identity files (every silo with
// secrets names a service account, so every one gets them).
func secretDeliveries(ds []client.Delivery) []client.Delivery {
	var out []client.Delivery
	for _, d := range ds {
		if d.Name != v1.ServiceAccountDelivery {
			out = append(out, d)
		}
	}
	return out
}
