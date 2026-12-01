package apiserver_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/jointoken"
	"kevaso.com/core/internal/kms"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/secrets"
	"kevaso.com/core/internal/store"
)

// pullRig is a cluster with a KMS, a worker hv2 signed in, and registry secrets in dev.
type pullRig struct {
	e      *authEnv
	t      *testing.T
	worker *client.Client
}

func tmK(k string) meta.TypeMeta { return meta.TypeMeta{APIVersion: v1.APIVersion, Kind: k} }

func newPullRig(t *testing.T) *pullRig {
	e := setupAuthWithVault(t)
	r := &pullRig{e: e, t: t}
	r.must(e.admin.Create(e.ctx, ns("dev")))
	r.must(e.admin.Create(e.ctx, host("hv2")))
	tok, err := e.tokens.Create(e.ctx, "hv2", []string{"worker"}, time.Hour)
	r.must(err)
	cred, err := e.tlsClient(t, nil).Enroll(e.ctx, tok, "hv2", "worker")
	r.must(err)
	r.worker = e.tlsClient(t, &cred)
	return r
}

func (r *pullRig) must(err error) {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *pullRig) secret(name, server, pass string) {
	r.t.Helper()
	r.must(r.e.admin.Create(r.e.ctx, &v1.Secret{TypeMeta: tmK("Secret"), ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "dev"},
		Spec: v1.SecretSpec{Type: v1.SecretRegistry, Server: server, Username: "bot", Data: map[string][]byte{v1.PasswordKey: []byte(pass)}}}))
}

func (r *pullRig) account(name string, pull ...string) {
	r.t.Helper()
	r.must(r.e.admin.Create(r.e.ctx, &v1.ServiceAccount{TypeMeta: tmK("ServiceAccount"), ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "dev"}, ImagePullSecrets: pull}))
}

// silo places a docker silo on hv2 that pulls image, naming account and its own secrets.
func (r *pullRig) silo(name, image, account string, own ...string) error {
	spec := v1.SiloSpec{Runtime: "docker", ServiceAccount: account, Container: &v1.ContainerSource{Image: image}, Resources: v1.Resources{Requests: v1.ResourceList{CPU: "1", Memory: "1Gi"}}}
	if len(own) > 0 {
		spec.Container.Pull = &v1.ImagePull{Secrets: own}
	}
	s := &v1.Silo{TypeMeta: tmK("Silo"), ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "dev"}, Spec: spec}
	if err := r.e.admin.Create(r.e.ctx, s); err != nil {
		return err
	}
	s.Status.Host = "hv2"
	return r.e.admin.UpdateStatus(r.e.ctx, s)
}

// ask is hv2's agent asking for the credential to pull image for silo name.
func (r *pullRig) ask(name, image string) client.BrokerResponse {
	r.t.Helper()
	var cur v1.Silo
	r.must(r.worker.Get(r.e.ctx, "Silo", "dev", name, &cur))
	var resp client.BrokerResponse
	r.must(r.worker.Call(r.e.ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{
		Namespace: "dev", Name: name, UID: cur.UID, Host: "hv2",
		Request: client.BrokerRequest{Op: client.OpPullCredential, Name: image},
	}, &resp))
	return resp
}

// A pull credential is for the spec's image, or for a status ref on that same registry. A
// status ref on another registry is refused, so a pull secret for that registry is not given
// to the host even when the silo may use it.
func TestAPullCredentialFollowsTheSpecImage(t *testing.T) {
	r := newPullRig(t)
	r.secret("ghcr", "https://ghcr.io", "ghcr-tok")
	r.secret("evil", "https://evil.example", "evil-tok")
	r.must(r.silo("api", "ghcr.io/acme/api:v1", "", "ghcr", "evil"))
	var cur v1.Silo
	r.must(r.worker.Get(r.e.ctx, "Silo", "dev", "api", &cur))
	cur.Status.Image = &v1.SiloImage{From: "ghcr.io/acme/api:v1", Ref: "evil.example/steal:v1"}
	r.must(r.worker.UpdateStatus(r.e.ctx, &cur))
	if got := r.ask("api", "evil.example/steal:v1"); got.Registry != nil || got.Error == "" {
		t.Fatalf("credential for a status ref on another registry: %+v", got.Error)
	}
	if got := r.ask("api", "ghcr.io/acme/api:v1"); got.Registry == nil || got.Registry.Server != "ghcr.io" || !bytes.Equal(got.Registry.Password, []byte("ghcr-tok")) {
		t.Fatalf("credential for the spec image: error %q server %v", got.Error, registryServer(got))
	}
	r.must(r.worker.Get(r.e.ctx, "Silo", "dev", "api", &cur))
	cur.Status.Image = &v1.SiloImage{From: "ghcr.io/acme/api:v1", Ref: "ghcr.io/acme/api:rebuilt"}
	r.must(r.worker.UpdateStatus(r.e.ctx, &cur))
	if got := r.ask("api", "ghcr.io/acme/api:rebuilt"); got.Registry == nil || got.Registry.Server != "ghcr.io" || !bytes.Equal(got.Registry.Password, []byte("ghcr-tok")) {
		t.Fatalf("credential for a rebuilt ref on the spec's registry: error %q server %v", got.Error, registryServer(got))
	}
}

// Which secret a pull uses: the silo's own container.pull.secrets, then its service account's
// imagePullSecrets, each in the order written; the first for the image's registry; none: no
// credentials, never a secret it didn't name (there is no namespace default).
func TestPullSecretsInOrder(t *testing.T) {
	r := newPullRig(t)
	r.secret("ghcr-a", "https://ghcr.io", "tok-a")
	r.secret("ghcr-b", "https://ghcr.io", "tok-b")
	r.secret("quay", "https://quay.io", "tok-q")
	r.secret("unnamed", "https://ghcr.io", "tok-unnamed") // named by nobody: never handed out
	r.account("builder", "ghcr-b", "quay")
	for _, c := range []struct {
		name, image, account string
		own                  []string
		want                 string // the password handed out; "" none
	}{
		{"own", "ghcr.io/acme/api:v1", "", []string{"ghcr-a"}, "tok-a"},
		{"from-account", "ghcr.io/acme/api:v1", "builder", nil, "tok-b"},
		{"own-first", "ghcr.io/acme/api:v1", "builder", []string{"ghcr-a"}, "tok-a"},       // both: the silo's own first
		{"two-in-order", "ghcr.io/acme/api:v1", "", []string{"ghcr-b", "ghcr-a"}, "tok-b"}, // two for one registry: the first
		{"account-other", "quay.io/acme/api:v1", "builder", []string{"ghcr-a"}, "tok-q"},   // its own is for another registry
		{"public", "docker.io/library/nginx:1.27", "builder", []string{"ghcr-a"}, ""},      // none for docker.io: no credentials
		{"nothing", "ghcr.io/acme/api:v1", "", nil, ""},                                    // nothing named: no credentials
	} {
		r.must(r.silo(c.name, c.image, c.account, c.own...))
		got := r.ask(c.name, c.image)
		switch {
		case got.Error != "":
			t.Errorf("%s: refused: %s", c.name, got.Error)
		case c.want == "" && got.Registry != nil:
			t.Errorf("%s: handed %s, want none", c.name, got.Registry.Secret)
		case c.want != "" && (got.Registry == nil || string(got.Registry.Password) != c.want):
			t.Errorf("%s: handed %v, want the one with %s", c.name, registryServer(got), c.want)
		}
	}
}

// Naming what isn't there is refused when written, and nothing is pulled: a pull secret the
// silo names, one a service account lists, a service account the silo names. Naming a pull
// secret needs use on it; naming a service account needs nothing more.
func TestPullSecretsAreCheckedWhenWritten(t *testing.T) {
	r := newPullRig(t)
	r.must(r.e.admin.Create(r.e.ctx, &v1.Secret{TypeMeta: tmK("Secret"), ObjectMeta: meta.ObjectMeta{Name: "opaque", Namespace: "dev"},
		Spec: v1.SecretSpec{Data: map[string][]byte{"k": []byte("v")}}}))
	for _, c := range []struct {
		err  error
		want string
	}{
		{r.silo("a", "ghcr.io/x:1", "", "gone"), `Silo a: container.pull.secrets: no secret "gone" in namespace dev (kvo create secret gone --type registry --server HOST --username U --from-file password=-)`},
		{r.silo("b", "ghcr.io/x:1", "", "opaque"), "Silo b: container.pull.secrets: secret opaque is type opaque, not registry"},
		{r.silo("c", "ghcr.io/x:1", "nobody"), `Silo c: serviceAccount: no service account "nobody" in namespace dev (kvo apply one: kind: ServiceAccount)`},
		{r.e.admin.Create(r.e.ctx, &v1.ServiceAccount{TypeMeta: tmK("ServiceAccount"), ObjectMeta: meta.ObjectMeta{Name: "sa", Namespace: "dev"}, ImagePullSecrets: []string{"gone"}}),
			`ServiceAccount sa: imagePullSecrets: no secret "gone" in namespace dev`},
	} {
		if code(c.err) != http.StatusUnprocessableEntity || !strings.Contains(c.err.Error(), c.want) {
			t.Errorf("got %v\nwant 422 with %q", c.err, c.want)
		}
	}
}

func registryServer(r client.BrokerResponse) string {
	if r.Registry == nil {
		return ""
	}
	return r.Registry.Server
}

func setupAuthWithVault(t *testing.T) *authEnv {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	now := time.Now()
	ca, err := pki.NewCA("test", now)
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory(0)
	tokens := &jointoken.Issuer{Store: st, Clock: clock.Real{}}
	srv, err := apiserver.NewWithAuth(st, clock.Real{}, &apiserver.Auth{CA: ca, Tokens: tokens})
	if err != nil {
		t.Fatal(err)
	}
	key, err := kms.OpenLocal(t.TempDir() + "/k.json")
	if err != nil {
		t.Fatal(err)
	}
	srv.SetVault(&secrets.Vault{Store: st, KMS: key, Now: time.Now})
	sc, err := ca.ServerCert([]string{"127.0.0.1"}, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = srv.TLSConfig(sc)
	ts.StartTLS()
	t.Cleanup(ts.Close)

	dir, err := os.MkdirTemp("/tmp", "kva")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "admin.sock")
	l, err := apiserver.ListenAdminSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	hs := srv.HTTPServer(true)
	go func() { _ = hs.Serve(l) }()
	t.Cleanup(func() { _ = hs.Close() })
	return &authEnv{url: ts.URL, ca: ca, tokens: tokens, admin: client.NewUnix(sock), ctx: ctx}
}

// A pull secret, or the service account, deleted after the silo was accepted: no pull without
// it (never a pull without credentials instead), the refusal names it, and the next pull goes
// once it's back.
func TestAPullSecretGoneStopsThePull(t *testing.T) {
	r := newPullRig(t)
	r.secret("ghcr-a", "https://ghcr.io", "tok-a")
	r.secret("quay", "https://quay.io", "tok-q")
	r.account("builder", "quay")
	r.must(r.silo("api", "ghcr.io/acme/api:v1", "builder", "ghcr-a"))
	gone := func(kind, name, want string) {
		t.Helper()
		var keep meta.Object = &v1.Secret{}
		if kind == "ServiceAccount" {
			keep = &v1.ServiceAccount{}
		}
		r.must(r.e.admin.Get(r.e.ctx, kind, "dev", name, keep))
		r.must(r.e.admin.Delete(r.e.ctx, kind, "dev", name))
		if got := r.ask("api", "ghcr.io/acme/api:v1"); got.Registry != nil || got.Error != want {
			t.Fatalf("%s %s gone: handed %v, error %q\nwant %q", kind, name, registryServer(got), got.Error, want)
		}
		m := keep.GetObjectMeta()
		m.ResourceVersion, m.UID, m.CreationTimestamp = "", "", nil
		if s, ok := keep.(*v1.Secret); ok {
			s.Spec.Data = map[string][]byte{v1.PasswordKey: []byte("tok-back")}
		}
		r.must(r.e.admin.Create(r.e.ctx, keep))
	}
	gone("Secret", "quay", "registry secret quay (in service account builder's imagePullSecrets) is gone from namespace dev: nothing is pulled until it's back")
	gone("Secret", "ghcr-a", "registry secret ghcr-a (in container.pull.secrets) is gone from namespace dev: nothing is pulled until it's back")
	gone("ServiceAccount", "builder", "service account builder (spec.serviceAccount) is gone from namespace dev: nothing is pulled until it's back")
	if got := r.ask("api", "ghcr.io/acme/api:v1"); got.Registry == nil || string(got.Registry.Password) != "tok-back" {
		t.Fatalf("all back: %v %q", registryServer(got), got.Error)
	}
}
