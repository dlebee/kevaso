package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
)

// Secrets with named keys (hack/design/secret-keys.md): keys are always explicit. Writes, reads
// back, admission, and every delivery naming one key or every key.

func keyed(name string, data map[string]string) *v1.Secret {
	s := secretObj(name, nil, "")
	s.Spec.Data = map[string][]byte{}
	for k, v := range data {
		s.Spec.Data[k] = []byte(v)
	}
	return s
}

func TestSecretKeysWriteAndRead(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	db := keyed("db", map[string]string{"username": "app", "password": "pw-1"})
	if err := c.admin.Create(c.ctx, db); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(db.Status.Keys, []string{"password", "username"}) || db.Status.Size != len("app")+len("pw-1") || db.Status.Version != 1 {
		t.Fatalf("status: %+v", db.Status)
	}
	var raw json.RawMessage
	if err := c.admin.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/db", nil, &raw); err != nil || strings.Contains(string(raw), "pw-1") || strings.Contains(string(raw), `"data":`) {
		t.Fatalf("get carries a value: %s %v", raw, err)
	}
	read := func(q string) (client.SecretValue, error) {
		var v client.SecretValue
		err := c.admin.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/db/value"+q, nil, &v)
		return v, err
	}
	// The value read names its key, or every key: no key at all is refused, not guessed.
	if _, err := read(""); status(err) != http.StatusBadRequest || !strings.Contains(err.Error(), "?key=KEY") || !strings.Contains(err.Error(), "?key=*") {
		t.Fatalf("no key named: %v", err)
	}
	if v, err := read("?key=*"); err != nil || string(v.Data["username"]) != "app" || string(v.Data["password"]) != "pw-1" || len(v.Data) != 2 {
		t.Fatalf("every key: %v %v", v.Data, err)
	}
	if v, err := read("?key=password"); err != nil || string(v.Value) != "pw-1" || v.Data != nil {
		t.Fatalf("one key: %+v %v", v, err)
	}
	if _, err := read("?key=nope"); status(err) != http.StatusNotFound {
		t.Fatalf("unknown key: %v", err)
	}

	// spec.value is gone: a manifest that still carries it is refused, never read as some key.
	obj := map[string]any{"apiVersion": v1.APIVersion, "kind": "Secret", "metadata": map[string]any{"name": "old", "namespace": "web3"},
		"spec": map[string]any{"value": "c2VjcmV0"}}
	if err := c.admin.Call(c.ctx, http.MethodPost, "/apis/kevaso/v1/namespaces/web3/secrets", obj, nil); err == nil || !strings.Contains(err.Error(), "value") {
		t.Fatalf("spec.value: %v", err)
	}
	// setData changes one key and keeps the others; removeKeys removes; each is one version.
	var cur *v1.Secret
	update := func(f func(s *v1.Secret)) error {
		cur = &v1.Secret{} // decoding into a used one would keep its write-only fields
		if err := c.admin.Get(c.ctx, "Secret", "web3", "db", cur); err != nil {
			t.Fatal(err)
		}
		f(cur)
		return c.admin.Update(c.ctx, cur)
	}
	if err := update(func(s *v1.Secret) {
		s.Spec.SetData = map[string][]byte{"password": []byte("pw-2"), "host": []byte("db.local")}
	}); err != nil {
		t.Fatal(err)
	}
	if v, _ := read("?key=*"); string(v.Data["password"]) != "pw-2" || string(v.Data["username"]) != "app" || string(v.Data["host"]) != "db.local" || v.Version != 2 {
		t.Fatalf("after setData: %v v%d", v.Data, v.Version)
	}
	if err := update(func(s *v1.Secret) { s.Spec.RemoveKeys = []string{"host"} }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cur.Status.Keys, []string{"password", "username"}) || cur.Status.Version != 3 {
		t.Fatalf("after removeKeys: %+v", cur.Status)
	}
	for _, bad := range []struct {
		why string
		f   func(s *v1.Secret)
	}{
		{"one of them", func(s *v1.Secret) {
			s.Spec.Data, s.Spec.SetData = map[string][]byte{"x": []byte("x")}, map[string][]byte{"a": []byte("b")}
		}},
		{"no key", func(s *v1.Secret) { s.Spec.RemoveKeys = []string{"host"} }},
		{"both", func(s *v1.Secret) {
			s.Spec.SetData, s.Spec.RemoveKeys = map[string][]byte{"username": []byte("x")}, []string{"username"}
		}},
		{"at least one key", func(s *v1.Secret) { s.Spec.RemoveKeys = []string{"password", "username"} }},
		{"same variable name", func(s *v1.Secret) { s.Spec.SetData = map[string][]byte{"user-name": nil, "USER_NAME": nil} }},
		{"letters, digits", func(s *v1.Secret) { s.Spec.SetData = map[string][]byte{"../x": []byte("y")} }},
		{"letters, digits", func(s *v1.Secret) { s.Spec.SetData = map[string][]byte{"*": []byte("y")} }},
	} {
		if err := update(bad.f); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), bad.why) {
			t.Fatalf("%s: %v", bad.why, err)
		}
	}
	// data replaces every key.
	if err := update(func(s *v1.Secret) { s.Spec.Data = map[string][]byte{"dsn": []byte("pg://x")} }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cur.Status.Keys, []string{"dsn"}) {
		t.Fatalf("data replaces every key: %+v", cur.Status)
	}

	// generate names its key; a fixed-shape secret's key is its own name.
	gen := secretObj("gen", nil, "")
	gen.Spec.Generate = "token"
	if err := c.admin.Create(c.ctx, gen); err != nil || !slices.Equal(gen.Status.Keys, []string{"token"}) {
		t.Fatalf("generate token: %+v %v", gen.Status, err)
	}
	bad := secretObj("gen-bad", nil, "")
	bad.Spec.Generate = "*"
	if err := c.admin.Create(c.ctx, bad); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "spec.generate") {
		t.Fatalf("generate *: %v", err)
	}
	k := keyed("signer", map[string]string{"a": "b"})
	k.Spec.Type = v1.SecretEd25519
	if err := c.admin.Create(c.ctx, k); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), `"private-key"`) {
		t.Fatalf("a signing key with keys: %v", err)
	}
	k = secretObj("signer", nil, "")
	k.Spec.Type, k.Spec.Generate = v1.SecretEd25519, "token"
	if err := c.admin.Create(c.ctx, k); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "generate: private-key") {
		t.Fatalf("a signing key generated as token: %v", err)
	}
	k = secretObj("signer", nil, "")
	k.Spec.Type, k.Spec.Generate = v1.SecretEd25519, v1.PrivateKeyKey
	if err := c.admin.Create(c.ctx, k); err != nil || !slices.Equal(k.Status.Keys, []string{v1.PrivateKeyKey}) || k.Status.PublicKey == "" {
		t.Fatalf("a signing key: %+v %v", k.Status, err)
	}
	r := keyed("pull", map[string]string{"token": "x"})
	r.Spec.Type, r.Spec.Server, r.Spec.Username = v1.SecretRegistry, "ghcr.io", "bot"
	if err := c.admin.Create(c.ctx, r); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), `"password"`) {
		t.Fatalf("a registry secret without its password key: %v", err)
	}
	r = keyed("pull", map[string]string{v1.PasswordKey: "x"})
	r.Spec.Type, r.Spec.Server, r.Spec.Username = v1.SecretRegistry, "ghcr.io", "bot"
	if err := c.admin.Create(c.ctx, r); err != nil || !slices.Equal(r.Status.Keys, []string{v1.PasswordKey}) {
		t.Fatalf("a registry secret: %+v %v", r.Status, err)
	}
}

// A write that changes some keys can't loosen the secret (make it readable): only a write
// bringing every key can (K-018). The vault's tests show a setData keeps a write-only value so.
func TestSecretKeysWriteOnlySticks(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	s := keyed("wo", map[string]string{"a": "1", "b": "2"})
	f := false
	s.Spec.ValueReadable = &f
	if err := c.admin.Create(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	cur := &v1.Secret{}
	_ = c.admin.Get(c.ctx, "Secret", "web3", "wo", cur)
	tr := true
	cur.Spec.ValueReadable = &tr
	cur.Spec.SetData = map[string][]byte{"a": []byte("new")}
	if err := c.admin.Update(c.ctx, cur); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "every key again") {
		t.Fatalf("loosening with setData: %v", err)
	}
	var v client.SecretValue
	if err := c.admin.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/wo/value?key=*", nil, &v); status(err) != http.StatusForbidden {
		t.Fatalf("write-only read: %v", err)
	}
	// Readable with every key again: fine, and that value is readable.
	cur = &v1.Secret{}
	_ = c.admin.Get(c.ctx, "Secret", "web3", "wo", cur)
	cur.Spec.ValueReadable = &tr
	cur.Spec.Data = map[string][]byte{"a": []byte("x")}
	if err := c.admin.Update(c.ctx, cur); err != nil {
		t.Fatal(err)
	}
	if err := c.admin.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/wo/value?key=*", nil, &v); err != nil || string(v.Data["a"]) != "x" {
		t.Fatalf("readable after a whole write: %v %v", v.Data, err)
	}
}

// Admission: env names one key, envFrom and an entry without key take every key; a key named
// must be one of the secret's, never "*". Signing keys have no keys to name.
func TestSecretKeysAdmission(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	saUses(t, c.ctx, c.admin, "web3", "app")
	if err := c.admin.Create(c.ctx, keyed("api", map[string]string{"token": "t", "id": "i"})); err != nil {
		t.Fatal(err)
	}
	k := secretObj("signer", nil, "")
	k.Spec.Type, k.Spec.Generate = v1.SecretEd25519, v1.PrivateKeyKey
	if err := c.admin.Create(c.ctx, k); err != nil {
		t.Fatal(err)
	}
	env := func(name, secret, key string) v1.EnvVar {
		return v1.EnvVar{Name: name, ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: secret, Key: key}}}
	}
	mk := func(name string, f func(*v1.SiloSpec)) *v1.Silo {
		s := silo(name, "web3")
		s.Spec.ServiceAccount = "app"
		f(&s.Spec)
		return s
	}
	for _, bad := range []struct {
		why string
		f   func(*v1.SiloSpec)
	}{
		{`secretKeyRef.key "": name one key`, func(sp *v1.SiloSpec) { sp.Env = []v1.EnvVar{env("API", "api", "")} }},
		{`secretKeyRef.key "*": name one key`, func(sp *v1.SiloSpec) { sp.Env = []v1.EnvVar{env("API", "api", v1.AllKeys)} }}, // the format's message, before the stored secret's
		{"env API is set twice", func(sp *v1.SiloSpec) { sp.Env = []v1.EnvVar{env("API", "api", "id"), env("API", "api", "token")} }},
		{`prefix "1X"`, func(sp *v1.SiloSpec) {
			sp.EnvFrom = []v1.EnvFromSource{{SecretRef: &v1.SecretReference{Name: "api"}, Prefix: "1X"}}
		}},
		{`has no key "nope"`, func(sp *v1.SiloSpec) { sp.Env = []v1.EnvVar{env("API", "api", "nope")} }},
		{`has no key "nope"`, func(sp *v1.SiloSpec) { sp.Secrets = []v1.SiloSecret{{Name: "api", Key: "nope"}} }},
		{`has no key "nope"`, func(sp *v1.SiloSpec) {
			sp.Secrets = []v1.SiloSecret{{Name: "api", Key: "nope", Deliver: v1.DeliverFile}}
		}},
		{`key "*": letters, digits, - _ and . (starting and ending with a letter or a digit); leave it out for every key`, func(sp *v1.SiloSpec) {
			sp.Secrets = []v1.SiloSecret{{Name: "api", Key: v1.AllKeys, Deliver: v1.DeliverFile}}
		}},
		{"bad/key", func(sp *v1.SiloSpec) {
			sp.Secrets = []v1.SiloSecret{{Name: "api", Key: "bad/key", Deliver: v1.DeliverFile}}
		}},
		{"deliver env goes in env", func(sp *v1.SiloSpec) { sp.Secrets = []v1.SiloSecret{{Name: "api", Deliver: v1.DeliverEnv}} }},
		{"is also", func(sp *v1.SiloSpec) {
			sp.Secrets = []v1.SiloSecret{{Name: "api", Key: "id", Deliver: v1.DeliverFile, Path: "/run/x"}, {Name: "api", Key: "token", Deliver: v1.DeliverOnce, Path: "/run/x"}}
		}},
		{"doesn't allow delivery broker", func(sp *v1.SiloSpec) { sp.Secrets = []v1.SiloSecret{{Name: "signer", Key: v1.PrivateKeyKey}} }},
		{"doesn't allow delivery file", func(sp *v1.SiloSpec) { sp.Secrets = []v1.SiloSecret{{Name: "signer", Deliver: v1.DeliverFile}} }},
		{"doesn't allow delivery env", func(sp *v1.SiloSpec) {
			sp.EnvFrom = []v1.EnvFromSource{{SecretRef: &v1.SecretReference{Name: "signer"}}}
		}},
		{"sign uses the key's one private key", func(sp *v1.SiloSpec) {
			sp.Secrets = []v1.SiloSecret{{Name: "signer", Key: v1.PrivateKeyKey, Deliver: v1.DeliverSign}}
		}},
		{"doesn't allow delivery sign", func(sp *v1.SiloSpec) { sp.Secrets = []v1.SiloSecret{{Name: "api", Deliver: v1.DeliverSign}} }},
	} {
		if err := c.admin.Create(c.ctx, mk("bad", bad.f)); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), bad.why) {
			t.Errorf("want %q, got %v", bad.why, err)
		}
	}
	for i, f := range []func(*v1.SiloSpec){
		func(sp *v1.SiloSpec) { sp.Secrets = []v1.SiloSecret{{Name: "api"}} },
		func(sp *v1.SiloSpec) { sp.Secrets = []v1.SiloSecret{{Name: "api", Deliver: v1.DeliverFile}} },
		func(sp *v1.SiloSpec) { sp.Secrets = []v1.SiloSecret{{Name: "api", Key: "id", Deliver: v1.DeliverOnce}} },
		func(sp *v1.SiloSpec) { sp.Env = []v1.EnvVar{env("API_ID", "api", "id")} },
		func(sp *v1.SiloSpec) {
			sp.EnvFrom = []v1.EnvFromSource{{SecretRef: &v1.SecretReference{Name: "api"}, Prefix: "API_"}}
		},
		func(sp *v1.SiloSpec) { sp.Secrets = []v1.SiloSecret{{Name: "signer", Deliver: v1.DeliverSign}} },
	} {
		if err := c.admin.Create(c.ctx, mk(fmt.Sprintf("ok-%d", i), f)); err != nil {
			t.Errorf("ok-%d: %v", i, err)
		}
	}
}

// Every delivery with keys, end to end through the broker: the endpoint (one key, every key, an
// entry limited to one key, no key refused), files and variables the host writes (one key, every
// key as a folder or a set of variables), and a key rotated, added and removed reaching it all.
func TestSecretKeysDeliveries(t *testing.T) {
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
	s := silo("node", "web3")
	s.Spec.ServiceAccount = "app"
	s.Spec.Secrets = []v1.SiloSecret{
		{Name: "db"},                          // broker, every key
		{Name: "api", Key: "id"},              // broker, one key only
		{Name: "plain", Key: "token"},         // broker, its one key, named
		{Name: "db", Deliver: v1.DeliverFile}, // a folder
		{Name: "db", Key: "password", Deliver: v1.DeliverFile, Path: "/run/pw"}, // one file at a path
		{Name: "plain", Key: "token", Deliver: v1.DeliverFile},                  // one file, /run/secrets/plain/token
		{Name: "plain", Deliver: v1.DeliverFile, Path: "/run/p"},                // a folder even with one key
	}
	s.Spec.EnvFrom = []v1.EnvFromSource{
		{SecretRef: &v1.SecretReference{Name: "db"}, Prefix: "DB_"},   // DB_USERNAME, DB_PASSWORD
		{SecretRef: &v1.SecretReference{Name: "api"}, Prefix: "API_"}, // a prefix
	}
	s.Spec.Env = []v1.EnvVar{
		{Name: "PGPASSWORD", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "db", Key: "password"}}},  // one variable
		{Name: "PLAIN_TOKEN", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "plain", Key: "token"}}}, // its one key
	}
	if err := c.admin.Create(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Status.Host = "hv1"
	if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
		t.Fatal(err)
	}
	eps := c.endpoints(t, "hv1")
	eps.add(t, s)
	get := func(path string) epAnswer { return eps.call(t, s, http.MethodGet, path, nil) }
	every := func(path string) map[string][]byte {
		t.Helper()
		a := get(path)
		var all agent.SecretKeys
		if err := json.Unmarshal([]byte(a.body), &all); a.code != 200 || err != nil || a.header.Get("Content-Type") != "application/json" {
			t.Fatalf("%s: %d %q", path, a.code, a.body)
		}
		return all.Data
	}

	if a := get("/v1/secrets/db/password"); a.code != 200 || a.body != "pw-1" || a.header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("one key: %d %q", a.code, a.body)
	}
	if d := every("/v1/secrets/db/*"); len(d) != 2 || string(d["username"]) != "app" || string(d["password"]) != "pw-1" {
		t.Fatalf("every key: %v", d)
	}
	if d := every("/v1/secrets/api/*"); len(d) != 1 || string(d["id"]) != "id-1" {
		t.Fatalf("every key of an entry naming one: %v", d)
	}
	if d := every("/v1/secrets/plain/*"); len(d) != 1 || string(d["token"]) != "only" {
		t.Fatalf("every key of a one-key secret is still JSON: %v", d)
	}
	if a := get("/v1/secrets/plain/token"); a.code != 200 || a.body != "only" {
		t.Fatalf("a one-key secret, its key named: %d %q", a.code, a.body)
	}
	// No key: refused, with both forms; never a guess, whatever the secret holds.
	for _, p := range []string{"/v1/secrets/plain", "/v1/secrets/db", "/v1/secrets/missing"} {
		if a := get(p); a.code != http.StatusBadRequest || !strings.Contains(a.msg(), p+"/KEY") || !strings.Contains(a.msg(), p+"/*") {
			t.Fatalf("%s: %d %q", p, a.code, a.msg())
		}
	}
	if a, b := get("/v1/secrets/api/token"), get("/v1/secrets/missing/token"); a.code != 404 || b.code != 404 || strings.ReplaceAll(a.msg(), "api", "X") != strings.ReplaceAll(b.msg(), "missing", "X") {
		t.Fatalf("a key the entry doesn't give must look like nothing: %d %q / %d %q", a.code, a.msg(), b.code, b.msg())
	}
	if a := get("/v1/secrets/db/nope"); a.code != 404 {
		t.Fatalf("unknown key: %d", a.code)
	}
	if a := get("/v1/secrets/db/Bad%2Fkey"); a.code != 404 && a.code != 400 {
		t.Fatalf("a bad key: %d", a.code)
	}

	hv1 := c.host(t, "hv1")
	ask := func(op, key string) client.BrokerResponse {
		t.Helper()
		var r client.BrokerResponse
		if err := hv1.Call(c.ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{Namespace: "web3", Name: "node", UID: s.UID,
			Request: client.BrokerRequest{Op: op, Name: "db", Key: key}}, &r); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		return r
	}
	// The broker itself refuses a get with no key (an old host would send one).
	if r := ask(client.OpGetSecret, ""); r.Error == "" || r.Value != nil || r.Data != nil {
		t.Fatalf("a get with no key: %+v", r)
	}
	got := func() map[string]string {
		t.Helper()
		r := ask(client.OpDeliveryValues, "")
		if r.Error != "" {
			t.Fatal(r.Error)
		}
		out := map[string]string{}
		for _, d := range secretDeliveries(r.Deliveries) {
			where := d.Path
			if d.Mode == v1.DeliverEnv {
				where = "$" + d.Env
			}
			out[where] = string(d.Value)
		}
		return out
	}
	want := map[string]string{
		"/run/secrets/db/username": "app", "/run/secrets/db/password": "pw-1", "/run/pw": "pw-1",
		"/run/secrets/plain/token": "only", "/run/p/token": "only",
		"$DB_USERNAME": "app", "$DB_PASSWORD": "pw-1", "$PGPASSWORD": "pw-1", "$PLAIN_TOKEN": "only", "$API_TOKEN": "tok-1", "$API_ID": "id-1",
	}
	if g := got(); fmt.Sprint(g) != fmt.Sprint(want) {
		t.Fatalf("deliveries:\n got %v\nwant %v", g, want)
	}

	// One key rotated: every delivery of it changes, the others stay, one new version.
	cur := &v1.Secret{}
	_ = c.admin.Get(c.ctx, "Secret", "web3", "db", cur)
	cur.Spec.SetData = map[string][]byte{"password": []byte("pw-2")}
	if err := c.admin.Update(c.ctx, cur); err != nil {
		t.Fatal(err)
	}
	for k, v := range want {
		if v == "pw-1" {
			want[k] = "pw-2"
		}
	}
	if g := got(); fmt.Sprint(g) != fmt.Sprint(want) {
		t.Fatalf("after rotating one key:\n got %v\nwant %v", g, want)
	}
	if a := get("/v1/secrets/db/password"); a.body != "pw-2" || a.header.Get("Kevaso-Version") != "2" {
		t.Fatalf("endpoint after rotation: %q v%s", a.body, a.header.Get("Kevaso-Version"))
	}
	// The secret reaches this silo, which names it: the fan-out is per secret.
	if aff := agent.Affected([]*v1.Silo{s}, "Secret", "web3", "db"); len(aff) != 1 {
		t.Fatalf("fan-out: %d", len(aff))
	}

	// A key added: "*" gives it (a new file in the folder, a new variable, in the JSON); an
	// entry naming one key doesn't change. A key removed goes from "*" the same way.
	p := &v1.Secret{}
	_ = c.admin.Get(c.ctx, "Secret", "web3", "plain", p)
	p.Spec.SetData = map[string][]byte{"other": []byte("o")}
	if err := c.admin.Update(c.ctx, p); err != nil {
		t.Fatal(err)
	}
	want["/run/p/other"] = "o"
	if g := got(); fmt.Sprint(g) != fmt.Sprint(want) {
		t.Fatalf("after adding a key:\n got %v\nwant %v", g, want)
	}
	if d := every("/v1/secrets/plain/*"); len(d) != 1 || string(d["token"]) != "only" {
		t.Fatalf("an entry naming one key gives that key alone, whatever is added: %v", d)
	}
	_ = c.admin.Get(c.ctx, "Secret", "web3", "db", cur)
	cur.Spec.SetData, cur.Spec.RemoveKeys = nil, []string{"username"}
	if err := c.admin.Update(c.ctx, cur); err != nil {
		t.Fatal(err)
	}
	delete(want, "/run/secrets/db/username")
	delete(want, "$DB_USERNAME")
	if g := got(); fmt.Sprint(g) != fmt.Sprint(want) {
		t.Fatalf("after removing a key:\n got %v\nwant %v", g, want)
	}
	if d := every("/v1/secrets/db/*"); len(d) != 1 || string(d["password"]) != "pw-2" {
		t.Fatalf("every key after removing one: %v", d)
	}
}
