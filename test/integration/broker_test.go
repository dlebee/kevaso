package integration

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/agent"
)

func (c *cluster) host(t *testing.T, name string) *client.Client {
	t.Helper()
	var jt client.JoinTokenResponse
	if err := c.admin.Call(c.ctx, http.MethodPost, "/admin/join-tokens", client.JoinTokenRequest{Host: name, Roles: []string{"worker"}}, &jt); err != nil {
		t.Fatal(err)
	}
	anon, _ := client.NewTLS(c.url, c.ca, nil, nil)
	cred, err := anon.Enroll(c.ctx, jt.Token, name, "worker")
	if err != nil {
		t.Fatal(err)
	}
	hc, err := client.NewTLS(c.url, c.ca, cred.Certificate, cred.Key)
	if err != nil {
		t.Fatal(err)
	}
	return hc
}

// The broker end to end in one process (design §8.2, E014/E015 on the real thing come in e2e): a
// silo gets exactly what its spec gives, the way it gives it; another silo gets nothing; a host
// gets nothing for silos placed elsewhere; signing keys never come out; every call is audited.
func TestBroker(t *testing.T) {
	c := newCluster(t)
	_ = c.admin.Create(c.ctx, ns("web3"))
	saUses(t, c.ctx, c.admin, "web3", "app")
	put := func(s *v1.Secret) *v1.Secret {
		t.Helper()
		if err := c.admin.Create(c.ctx, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	put(secretObj("db-password", nil, "pw-1"))
	put(secretObj("tls-key", nil, "-----BEGIN KEY-----"))
	put(secretObj("legacy-token", nil, "tok'en"))
	key := secretObj("validator-1-key", nil, "")
	key.Spec.Type, key.Spec.Generate = v1.SecretEd25519, v1.PrivateKeyKey
	put(key)
	app := func(sp *v1.SiloSpec) {
		sp.ServiceAccount = "app"
		sp.Env = []v1.EnvVar{{Name: "LEGACY_TOKEN", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "legacy-token", Key: "token"}}}}
		sp.Secrets = []v1.SiloSecret{
			{Name: "db-password", Key: "token"},
			{Name: "tls-key", Key: "token", Deliver: v1.DeliverFile, Path: "/run/secrets/tls.pem"},
			{Name: "validator-1-key", Deliver: v1.DeliverSign},
		}
	}
	place := func(name, host string, f func(*v1.SiloSpec)) *v1.Silo {
		t.Helper()
		s := silo(name, "web3")
		if f != nil {
			f(&s.Spec)
		}
		if err := c.admin.Create(c.ctx, s); err != nil {
			t.Fatal(err)
		}
		s.Status.Host = host
		if err := c.admin.UpdateStatus(c.ctx, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	node := place("node", "hv1", app)
	other := place("other", "hv1", nil)
	elsewhere := place("elsewhere", "hv2", app)

	eps := c.endpoints(t, "hv1")
	for _, s := range []*v1.Silo{node, other, elsewhere} { // hv1 serves them all, even the one on hv2
		eps.add(t, s)
	}
	get := func(s *v1.Silo, path string) epAnswer { return eps.call(t, s, http.MethodGet, path, nil) }

	// The node gets its broker secret; the same name from another silo is "no secret", like a
	// name that doesn't exist, word for word.
	if a := get(node, "/v1/secrets/db-password/token"); a.code != 200 || a.body != "pw-1" || a.header.Get("Kevaso-Version") != "1" {
		t.Fatalf("node get db-password: %d %q", a.code, a.body)
	}
	aOther, aMissing := get(other, "/v1/secrets/db-password/token"), get(node, "/v1/secrets/does-not-exist/token")
	if aOther.code != 404 || aMissing.code != 404 || strings.ReplaceAll(aOther.msg(), "db-password", "X") != strings.ReplaceAll(aMissing.msg(), "does-not-exist", "X") {
		t.Fatalf("not given vs missing must look the same: %d %q / %d %q", aOther.code, aOther.msg(), aMissing.code, aMissing.msg())
	}
	// Signing keys never go to the silo, nor do file and env secrets (the host writes them).
	for _, name := range []string{"validator-1-key", "tls-key", "legacy-token"} {
		if a := get(node, "/v1/secrets/"+name+"/token"); a.code != 404 {
			t.Fatalf("%s reached the silo through its endpoint: %d %q", name, a.code, a.body)
		}
	}
	// The host's own ops aren't routes a silo has.
	for _, path := range []string{"/v1/deliveries", "/v1/delivery-values", "/v1/panes"} {
		if a := get(node, path); a.code != 404 {
			t.Fatalf("silo reached %s: %d", path, a.code)
		}
	}
	// A host only gets secrets for silos placed on it.
	if a := get(elsewhere, "/v1/secrets/db-password/token"); a.code != 404 || !strings.Contains(a.msg(), "no access") {
		t.Fatalf("hv1 fetching for a silo on hv2: %d %q", a.code, a.body)
	}

	// Sign: verifiable with the public key; a silo not given the key signs nothing.
	pk := get(node, "/v1/keys/validator-1-key")
	if pk.code != 200 {
		t.Fatalf("public key: %d %s", pk.code, pk.body)
	}
	pub, _ := hex.DecodeString(strings.TrimSpace(pk.body))
	sig := eps.call(t, node, http.MethodPost, "/v1/sign/validator-1-key", []byte("block 7"))
	sigBytes, _ := hex.DecodeString(strings.TrimSpace(sig.body))
	if sig.code != 200 || !ed25519.Verify(pub, []byte("block 7"), sigBytes) {
		t.Fatalf("sign: %d %s", sig.code, sig.body)
	}
	if a := eps.call(t, other, http.MethodPost, "/v1/sign/validator-1-key", []byte("x")); a.code != 404 {
		t.Fatalf("a silo not given the key signed: %d", a.code)
	}

	// File and env secrets: the host asks for them for its own silo (with their values), never a silo.
	hv1 := c.host(t, "hv1")
	var dv client.BrokerResponse
	if err := hv1.Call(c.ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{Namespace: "web3", Name: "node", UID: node.UID,
		Request: client.BrokerRequest{Op: client.OpDeliveryValues}}, &dv); err != nil || dv.Error != "" {
		t.Fatalf("delivery values: %v %s", err, dv.Error)
	}
	ds := secretDeliveries(dv.Deliveries)
	if len(ds) != 2 || len(dv.Deliveries) != 6 || string(ds[0].Value) != "tok'en" || ds[0].Env != "LEGACY_TOKEN" ||
		string(ds[1].Value) != "-----BEGIN KEY-----" || ds[1].Path != "/run/secrets/tls.pem" {
		t.Fatalf("delivery values: %+v", ds)
	}
	var dv2 client.BrokerResponse
	if err := hv1.Call(c.ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{Namespace: "web3", Name: "elsewhere", UID: elsewhere.UID,
		Request: client.BrokerRequest{Op: client.OpDeliveryValues}}, &dv2); err != nil || dv2.Error == "" || len(dv2.Deliveries) != 0 {
		t.Fatalf("hv1 got another host's silo's file secrets: %+v %v", dv2, err)
	}

	// Every broker call is in the audit log, as the silo, allowed or not.
	var allowed, denied int
	for _, e := range c.audit.Entries() {
		if e.Event == "broker" {
			if !strings.HasPrefix(e.User, "system:silo:web3:") || !strings.Contains(e.Reason, "via host hv1") {
				t.Errorf("audit entry %+v", e)
			}
			if e.Allowed {
				allowed++
			} else {
				denied++
			}
		}
	}
	if allowed < 4 || denied < 7 {
		t.Fatalf("audit: %d allowed, %d denied broker calls", allowed, denied)
	}
}

func TestAffected(t *testing.T) {
	mk := func(ns, name string, secrets ...string) *v1.Silo {
		s := silo(name, ns)
		for _, n := range secrets {
			s.Spec.Secrets = append(s.Spec.Secrets, v1.SiloSecret{Name: n, Key: "token"})
		}
		return s
	}
	silos := []*v1.Silo{mk("web3", "a", "infura-key"), mk("web3", "b", "infura-key", "db"), mk("web3", "c"), mk("other", "d", "infura-key")}
	silos[2].Spec.EnvFrom = []v1.EnvFromSource{{SecretRef: &v1.SecretReference{Name: "db"}}}
	names := func(ss []*v1.Silo) string {
		var out []string
		for _, s := range ss {
			out = append(out, s.Name)
		}
		return strings.Join(out, ",")
	}
	if got := names(agent.Affected(silos, "Secret", "web3", "infura-key")); got != "a,b" {
		t.Errorf("rotating infura-key reaches %q, want a,b (not d: another namespace's secret of the same name)", got)
	}
	if got := names(agent.Affected(silos, "Secret", "web3", "db")); got != "b,c" {
		t.Errorf("rotating db reaches %q, want b,c (c through envFrom)", got)
	}
	if got := names(agent.Affected(silos, "Secret", "web3", "nothing")); got != "" {
		t.Errorf("an unused secret reaches %q", got)
	}
	if got := names(agent.Affected(silos, "EgressPolicy", "web3", "any")); got != "a,b,c" {
		t.Errorf("changing an egress policy reaches %q, want every silo of web3", got)
	}
	silos[0].Spec.OpenShellPolicies = []string{"web"}
	silos[3].Spec.OpenShellPolicies = []string{"web"}
	if got := names(agent.Affected(silos, "OpenShellPolicy", "web3", "web")); got != "a" {
		t.Errorf("changing policy web reaches %q, want a (not d: another namespace)", got)
	}
	if got := names(agent.Affected(silos, "OpenShellPolicy", "web3", "other")); got != "" {
		t.Errorf("an unlisted policy reaches %q", got)
	}
}
