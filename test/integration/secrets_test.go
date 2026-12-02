package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/kms"
	"kevaso.com/core/internal/login"
	"kevaso.com/core/internal/secrets"
	"kevaso.com/core/internal/store"
)

func secretObj(name string, labels map[string]string, value string) *v1.Secret {
	s := &v1.Secret{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Secret"}, ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "web3", Labels: labels}}
	if value != "" {
		s.Spec.Data = map[string][]byte{"token": []byte(value)}
	}
	return s
}

func status(err error) int {
	var ce *client.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return 0
}

func (c *cluster) as(t *testing.T, user string) *client.Client {
	t.Helper()
	tok, err := login.Login(c.ctx, c.url, c.ca, login.Options{Open: browser(t, c.invite(t, user))})
	if err != nil {
		t.Fatal(err)
	}
	cl, _ := client.NewTLS(c.url, c.ca, nil, nil)
	cl.Token = func(context.Context) (string, error) { return tok.AccessToken, nil }
	return cl
}

func (c *cluster) bind(t *testing.T, user, kind, role string) {
	t.Helper()
	if err := c.admin.Create(c.ctx, &v1.RoleBinding{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "RoleBinding"},
		ObjectMeta: meta.ObjectMeta{Name: user, Namespace: "web3"}, RoleRef: v1.RoleRef{Kind: kind, Name: role},
		Subjects: []v1.Subject{{Kind: "User", Name: user}}}); err != nil {
		t.Fatal(err)
	}
}

// Design §8.4–8.6 through the API: values are never in reads, read-value is its own power,
// write-only means nobody, rules by label and by name, and no back door through silos.
func TestSecretsAccess(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	// The design's web3-dev role: everyday secrets by label, one key by name.
	if err := c.admin.Create(c.ctx, &v1.Role{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Role"},
		ObjectMeta: meta.ObjectMeta{Name: "web3-dev", Namespace: "web3"}, Rules: []v1.PolicyRule{
			{Verbs: []string{"list", "use"}, Resources: []string{"secrets"}, Selector: map[string]string{"sensitivity": "normal"}},
			{Verbs: []string{"use"}, Resources: []string{"secrets"}, ResourceNames: []string{"validator-1-key"}},
			{Verbs: []string{"get", "list", "watch", "create", "update", "delete"}, Resources: []string{"silos"}},
		}}); err != nil {
		t.Fatal(err)
	}
	saUses(t, c.ctx, c.admin, "web3", "app")
	c.bind(t, "ada", "ClusterRole", "admin")
	c.bind(t, "ed", "ClusterRole", "editor")
	c.bind(t, "dev", "Role", "web3-dev")
	ada, ed, dev := c.as(t, "ada"), c.as(t, "ed"), c.as(t, "dev")

	normal := map[string]string{"sensitivity": "normal"}
	critical := map[string]string{"sensitivity": "critical"}
	infura := secretObj("infura-key", normal, "sk-infura-value-1")
	if err := ada.Create(c.ctx, infura); err != nil {
		t.Fatal(err)
	}
	if infura.Status.Version != 1 || infura.Status.Size != len("sk-infura-value-1") {
		t.Fatalf("create response: status %+v", infura.Status)
	}
	var raw json.RawMessage
	if err := ada.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/infura-key", nil, &raw); err != nil || strings.Contains(string(raw), `"value":`) {
		t.Fatalf("get carries a value: %s %v", raw, err)
	}
	key := secretObj("validator-1-key", critical, "")
	key.Spec.Type, key.Spec.Generate = v1.SecretEd25519, v1.PrivateKeyKey
	if err := ada.Create(c.ctx, key); err != nil {
		t.Fatal(err)
	}
	if key.Status.PublicKey == "" || key.Status.Version != 1 {
		t.Fatalf("generated key: %+v", key.Status)
	}
	// Re-applying the same object (generate: true) keeps the key: it's made only once.
	_ = ada.Get(c.ctx, "Secret", "web3", "validator-1-key", key)
	pub := key.Status.PublicKey
	if err := ada.Update(c.ctx, key); err != nil || key.Status.PublicKey != pub || key.Status.Version != 1 {
		t.Fatalf("re-apply regenerated the key: %+v %v", key.Status, err)
	}
	dbRoot := secretObj("db-root", critical, "root-password-1")
	if err := ada.Create(c.ctx, dbRoot); err != nil {
		t.Fatal(err)
	}

	// Rotation: a new value is a new version.
	_ = ada.Get(c.ctx, "Secret", "web3", "infura-key", infura)
	infura.Spec.Data = map[string][]byte{"token": []byte("sk-infura-value-2")}
	if err := ada.Update(c.ctx, infura); err != nil || infura.Status.Version != 2 {
		t.Fatalf("rotate: %+v %v", infura.Status, err)
	}

	// No read returns a value: get, list.
	for _, cl := range []*client.Client{ada, ed, c.admin} {
		if err := cl.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets", nil, &raw); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "c2staW5mdXJh") || strings.Contains(string(raw), "sk-infura") || strings.Contains(string(raw), `"value":`) {
			t.Fatalf("a list carries a value: %s", raw)
		}
	}

	// read-value: the admin may, the editor may not; nobody for a write-only key.
	var v client.SecretValue
	if err := ada.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/infura-key/value?key=token", nil, &v); err != nil || string(v.Value) != "sk-infura-value-2" || v.Version != 2 {
		t.Fatalf("admin read-value: %q v%d %v", v.Value, v.Version, err)
	}
	if err := ed.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/infura-key/value?key=token", nil, &v); status(err) != http.StatusForbidden {
		t.Fatalf("editor read-value: want 403, got %v", err)
	}
	for _, cl := range []*client.Client{ada, c.admin} {
		if err := cl.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/validator-1-key/value?key=token", nil, &v); status(err) != http.StatusForbidden || !strings.Contains(err.Error(), "write-only") {
			t.Fatalf("reading a signing key: want 403 write-only, got %v", err)
		}
	}

	// Rules by label: dev sees only the normal secrets.
	l, err := dev.List(c.ctx, "Secret", "web3")
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Items) != 1 || !strings.Contains(string(l.Items[0]), `"infura-key"`) {
		t.Fatalf("dev lists %d secrets: %s", len(l.Items), l.Items)
	}
	if err := dev.Get(c.ctx, "Secret", "web3", "db-root", &v1.Secret{}); status(err) != http.StatusForbidden {
		t.Fatalf("dev reading a critical secret's metadata: want 403, got %v", err)
	}

	// Silos name any secret of their namespace (the namespace is the boundary, as in Kubernetes);
	// the secret's own rules (its allowed deliveries) still win.
	uses := func(name string, f func(*v1.SiloSpec)) *v1.Silo {
		s := silo(name, "web3")
		s.Spec.ServiceAccount = "app"
		f(&s.Spec)
		return s
	}
	if err := dev.Create(c.ctx, uses("rpc-node", func(sp *v1.SiloSpec) {
		sp.Env = []v1.EnvVar{{Name: "INFURA", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "infura-key", Key: "token"}}}}
	})); err != nil {
		t.Fatalf("dev giving a silo a normal secret: %v", err)
	}
	if err := dev.Create(c.ctx, uses("thief", func(sp *v1.SiloSpec) {
		sp.Secrets = []v1.SiloSecret{{Name: "db-root", Key: "token", Deliver: v1.DeliverFile}}
	})); err != nil {
		t.Fatalf("dev giving a silo a secret it can't read: %v", err)
	}
	if err := dev.Create(c.ctx, uses("copy-key", func(sp *v1.SiloSpec) {
		sp.Secrets = []v1.SiloSecret{{Name: "validator-1-key", Key: v1.PrivateKeyKey, Deliver: v1.DeliverFile}}
	})); status(err) != http.StatusUnprocessableEntity {
		t.Fatalf("delivering a signing key as a file: want 422, got %v", err)
	}
	if err := dev.Create(c.ctx, uses("validator", func(sp *v1.SiloSpec) {
		sp.Secrets = []v1.SiloSecret{{Name: "validator-1-key", Deliver: v1.DeliverSign}}
	})); err != nil {
		t.Fatalf("dev letting a silo sign with the key it may use: %v", err)
	}
	// Adding a secret on update is the same.
	rpc := &v1.Silo{}
	_ = dev.Get(c.ctx, "Silo", "web3", "rpc-node", rpc)
	rpc.Spec.EnvFrom = []v1.EnvFromSource{{SecretRef: &v1.SecretReference{Name: "db-root"}}}
	if err := dev.Update(c.ctx, rpc); err != nil {
		t.Fatalf("dev adding a secret to a silo: %v", err)
	}
	if err := ed.Create(c.ctx, uses("db-client", func(sp *v1.SiloSpec) {
		sp.Secrets = []v1.SiloSecret{{Name: "db-root", Key: "token", Deliver: v1.DeliverFile}}
	})); err != nil {
		t.Fatalf("editor (use on every secret) giving a silo db-root: %v", err)
	}

	// Deleting a secret drops its value: a new one of the same name starts empty.
	if err := ada.Delete(c.ctx, "Secret", "web3", "db-root"); err != nil {
		t.Fatal(err)
	}
	if err := ada.Create(c.ctx, secretObj("db-root", critical, "")); err != nil {
		t.Fatal(err)
	}
	if err := ada.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/db-root/value?key=token", nil, &v); status(err) != http.StatusNotFound {
		t.Fatalf("re-created secret: want 404 no value, got %v (%q)", err, v.Value)
	}

	// Every value read is in the audit log, allowed or not.
	reads := 0
	for _, e := range c.audit.Entries() {
		if e.Verb == "read-value" {
			reads++
		}
	}
	if reads < 5 {
		t.Fatalf("%d read-value entries in the audit log", reads)
	}
}

// The recovery key is made once, through the admin socket only; rotating the master key keeps every
// value readable.
func TestRecoveryKeyAndRotation(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	if err := c.admin.Create(c.ctx, secretObj("a", nil, "value-a")); err != nil {
		t.Fatal(err)
	}
	var rk client.RecoveryKey
	if err := c.admin.Call(c.ctx, http.MethodPost, "/admin/kms/recovery-key", nil, &rk); err != nil || !strings.HasPrefix(rk.RecoveryKey, "KVR1-") {
		t.Fatalf("recovery key: %q %v", rk.RecoveryKey, err)
	}
	if err := c.admin.Call(c.ctx, http.MethodPost, "/admin/kms/recovery-key", nil, &rk); status(err) != http.StatusConflict {
		t.Fatalf("second recovery key: want 409, got %v", err)
	}
	c.bind(t, "ada", "ClusterRole", "admin")
	if err := c.as(t, "ada").Call(c.ctx, http.MethodPost, "/admin/kms/rotate", nil, nil); status(err) != http.StatusForbidden {
		t.Fatalf("rotate over the network: want 403, got %v", err)
	}
	var rot client.KMSRotation
	if err := c.admin.Call(c.ctx, http.MethodPost, "/admin/kms/rotate", nil, &rot); err != nil || rot.Rewrapped != 1 {
		t.Fatalf("rotate: %+v %v", rot, err)
	}
	var v client.SecretValue
	if err := c.admin.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/a/value?key=token", nil, &v); err != nil || string(v.Value) != "value-a" {
		t.Fatalf("after rotation: %q %v", v.Value, err)
	}
	// A plain rotation keeps the recovery key: the escrow (a backup's way back) still opens with it.
	oldRK, err := kms.ParseRecoveryKey(rk.RecoveryKey)
	if err != nil {
		t.Fatal(err)
	}
	if rot.RecoveryKey != "" {
		t.Fatal("a plain rotation made a new recovery key")
	}
	restore := func(rk kms.RecoveryKey) ([]byte, error) {
		o, err := c.store.Get(c.ctx, store.Key{Kind: secrets.KindEscrow, Name: "local"})
		if err != nil {
			return nil, err
		}
		var esc kms.Escrow
		_ = json.Unmarshal(o.Data, &esc)
		var current string
		for id := range esc.Keys {
			current = id
		}
		l, err := kms.Recover(filepath.Join(t.TempDir(), "restored.json"), esc, rk, current)
		if err != nil {
			return nil, err
		}
		var sec v1.Secret
		_ = c.admin.Get(c.ctx, "Secret", "web3", "a", &sec)
		val, _, err := (&secrets.Vault{Store: c.store, KMS: l, Now: time.Now}).KeyValue(c.ctx, &sec, "token")
		return val, err
	}
	if got, err := restore(oldRK); err != nil || string(got) != "value-a" {
		t.Fatalf("restore with the recovery key after a plain rotation: %q %v", got, err)
	}

	// The recovery key leaked: a new one, with a new master key escrowed only to it.
	if err := c.admin.Call(c.ctx, http.MethodPost, "/admin/kms/rotate", client.KMSRotateRequest{NewRecoveryKey: true}, &rot); err != nil || !strings.HasPrefix(rot.RecoveryKey, "KVR1-") || rot.RecoveryKey == rk.RecoveryKey {
		t.Fatalf("rotate with a new recovery key: %+v %v", rot, err)
	}
	newRK, _ := kms.ParseRecoveryKey(rot.RecoveryKey)
	if _, err := restore(oldRK); err == nil {
		t.Fatal("the leaked recovery key still opens the escrow")
	}
	if got, err := restore(newRK); err != nil || string(got) != "value-a" {
		t.Fatalf("restore with the new recovery key: %q %v", got, err)
	}
}

// OpenShell silos have no network card, enforce egress in OpenShell's policy and take no secret:
// what it can't do is refused at admission, not accepted and silently never opened.
func TestOpenShellAdmission(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	saUses(t, c.ctx, c.admin, "web3", "app")
	for _, p := range []*v1.EgressPolicy{
		egressPolicy("p2p-anywhere", "web3", map[string]string{"app": "p2p"}, v1.EgressRule{To: "0.0.0.0/0", Ports: []string{"30303"}, Protocols: []string{"tcp", "udp"}}),
		egressPolicy("agent", "web3", map[string]string{"app": "agent"}, v1.EgressRule{To: "api.github.com"}),
	} {
		if err := c.admin.Create(c.ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(name string, f func(*v1.Silo)) error {
		s := containerSilo(name, "web3", "openshell")
		f(s)
		return c.admin.Create(c.ctx, s)
	}
	for _, tc := range []struct {
		name string
		f    func(*v1.Silo)
		want string
	}{
		{"svc", func(s *v1.Silo) {
			s.Spec.Ports = []v1.SiloPort{{Name: "http", Port: 8080}}
			s.Spec.Services = []v1.SiloService{{Ports: []v1.ServicePort{{Port: "http", AllowFrom: []string{"x"}}}}}
		}, "no network interface"},
		{"p2p", func(s *v1.Silo) { s.Labels = map[string]string{"app": "p2p"} }, "address range"},
		{"file", func(s *v1.Silo) {
			s.Spec.ServiceAccount = "app"
			s.Spec.Secrets = []v1.SiloSecret{{Name: "db-password", Key: "token", Deliver: v1.DeliverFile, Path: "/run/secrets/db"}}
		}, "must be a clean path under /dev/shm/"},
		{"intercept", func(s *v1.Silo) {
			s.Spec.Secrets = []v1.SiloSecret{{Name: "db-password", Key: "token", Deliver: v1.DeliverIntercept, To: &v1.InjectTarget{Host: "api.example.com"}}}
		}, "not supported by this runtime"},
	} {
		if err := mk(tc.name, tc.f); status(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want 422 %q, got %v", tc.name, tc.want, err)
		}
	}
	// broker, sign and proxy reach Kevaso through the sandbox endpoint, and env goes with the
	// sandbox's create, so OpenShell takes them.
	if err := mk("broker", func(s *v1.Silo) {
		s.Spec.Secrets = []v1.SiloSecret{{Name: "db-password", Key: "token"}}
	}); err != nil {
		t.Fatalf("a broker secret on OpenShell: %v", err)
	}
	if err := mk("env", func(s *v1.Silo) {
		s.Spec.Env = []v1.EnvVar{{Name: "DB", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "db-password", Key: "token"}}}}
	}); err != nil {
		t.Fatalf("an env secret on OpenShell: %v", err)
	}
	if err := mk("agent", func(s *v1.Silo) { s.Labels = map[string]string{"app": "agent"} }); err != nil {
		t.Fatalf("an OpenShell silo a name-only egress policy selects: %v", err)
	}
	// The same p2p policy is fine on a runtime with a network card.
	s := silo("node", "web3")
	s.Labels = map[string]string{"app": "p2p"}
	if err := c.admin.Create(c.ctx, s); err != nil {
		t.Fatalf("cloud-hypervisor selected by p2p-anywhere: %v", err)
	}
}

// K-018: a write-only secret stays write-only, and a restricted one stays restricted, until a
// write brings a new value: the original value can't be read by loosening the settings.
func TestWriteOnlySecretStaysWriteOnly(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	c.bind(t, "ada", "ClusterRole", "admin")
	ada := c.as(t, "ada")
	no := false
	sec := secretObj("wo", nil, "write-only-value")
	sec.Spec.ValueReadable = &no
	sec.Spec.AllowedDelivery = []string{v1.DeliverBroker}
	if err := ada.Create(c.ctx, sec); err != nil {
		t.Fatal(err)
	}
	cur := func() *v1.Secret {
		s := &v1.Secret{}
		if err := ada.Get(c.ctx, "Secret", "web3", "wo", s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	yes := true
	readable := cur()
	readable.Spec.ValueReadable = &yes
	if err := ada.Update(c.ctx, readable); status(err) != http.StatusUnprocessableEntity {
		t.Errorf("making it readable without a new value: %v, want 422", err)
	}
	wider := cur()
	wider.Spec.AllowedDelivery = nil
	if err := ada.Update(c.ctx, wider); status(err) != http.StatusUnprocessableEntity {
		t.Errorf("widening allowedDelivery without a new value: %v, want 422", err)
	}
	wider = cur()
	wider.Spec.AllowedDelivery = []string{v1.DeliverBroker, v1.DeliverFile}
	if err := ada.Update(c.ctx, wider); status(err) != http.StatusUnprocessableEntity {
		t.Errorf("adding a delivery mode without a new value: %v, want 422", err)
	}
	var v client.SecretValue
	if err := ada.Call(c.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/web3/secrets/wo/value?key=token", nil, &v); status(err) != http.StatusForbidden || len(v.Value) != 0 {
		t.Errorf("reading the value of a write-only secret: %v, want 403", err)
	}
	// Narrowing is fine, and a write that brings a new value may loosen both.
	narrow := cur()
	if err := ada.Update(c.ctx, narrow); err != nil {
		t.Errorf("an update that changes nothing: %v", err)
	}
	fresh := cur()
	fresh.Spec.ValueReadable = &yes
	fresh.Spec.AllowedDelivery = nil
	fresh.Spec.Data = map[string][]byte{"token": []byte("new-value")}
	if err := ada.Update(c.ctx, fresh); err != nil {
		t.Errorf("loosening with a new value: %v", err)
	}
}
