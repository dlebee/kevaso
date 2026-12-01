package gate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func poolOf(t *testing.T, bundle []byte) *x509.CertPool {
	t.Helper()
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(bundle) {
		t.Fatal("no certificate in the bundle")
	}
	return p
}

func verifies(pool *x509.CertPool, leaf *x509.Certificate, host string, at time.Time) error {
	_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

// A silo's intercept CA is name-constrained to its intercept hosts: the leaves it serves verify
// for them, and a leaf it signed for any other host is rejected by a standard client, as is a
// leaf the gate refuses to make at all.
func TestInterceptCAIsNameConstrained(t *testing.T) {
	cas := &SiloCAs{Dir: t.TempDir()}
	bundle, err := cas.Bundle("u1", []string{"api.github.com", "API.example.com."})
	if err != nil {
		t.Fatal(err)
	}
	pool := poolOf(t, bundle)
	for _, h := range []string{"api.github.com", "api.example.com"} {
		c, err := cas.Leaf("u1", h)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifies(pool, c.Leaf, h, time.Now()); err != nil {
			t.Fatalf("%s: %v", h, err)
		}
	}
	if _, err := cas.Leaf("u1", "evil.example.com"); err == nil {
		t.Fatal("the gate made a leaf for a host the silo doesn't intercept")
	}
	// Even a leaf signed by the CA's own key for another host (as if the key leaked) is rejected.
	sc := cas.silos["u1"]
	ca := sc.cas[0]
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, host := range []string{"evil.example.com", "github.com", "x.api.github.com"} {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert(), &key.PublicKey, ca.key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(der)
		if err := verifies(pool, leaf, host, time.Now()); err == nil || !strings.Contains(err.Error(), "constraint") {
			t.Errorf("%s: a leaf outside the constraints verified (%v)", host, err)
		}
	}
	if !ca.Cert().PermittedDNSDomainsCritical || ca.Cert().NotAfter.Sub(ca.Cert().NotBefore) > CALifetime+time.Hour {
		t.Fatalf("constraints critical %v, lifetime %s", ca.Cert().PermittedDNSDomainsCritical, ca.Cert().NotAfter.Sub(ca.Cert().NotBefore))
	}
}

// Rotation: the successor is in the bundle days before it signs, so at every moment the leaf
// served verifies against the bundle the silo got the day before; an expired CA leaves the bundle.
func TestInterceptCARotatesWithNoBreak(t *testing.T) {
	now := time.Now()
	cas := &SiloCAs{Dir: t.TempDir(), Now: func() time.Time { return now }}
	hosts := []string{"api.github.com"}
	prev, err := cas.Bundle("u1", hosts)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for step := 0; step < 30*4; step++ { // a month, every 6 hours
		now = now.Add(6 * time.Hour)
		// What the silo trusts is the bundle it was given at the last delivery (a day ago, at most).
		c, err := cas.Leaf("u1", "api.github.com")
		if err != nil {
			t.Fatalf("after %d steps: %v", step, err)
		}
		if err := verifies(poolOf(t, prev), c.Leaf, "api.github.com", now); err != nil {
			t.Fatalf("after %d steps: the leaf served doesn't verify against the bundle the silo has: %v", step, err)
		}
		seen[string(c.Leaf.AuthorityKeyId)] = true
		if step%4 == 3 { // a delivery a day
			b, err := cas.Bundle("u1", hosts)
			if err != nil {
				t.Fatal(err)
			}
			if n := bytes.Count(b, []byte("BEGIN CERTIFICATE")); n > 2 {
				t.Fatalf("%d CAs in the bundle: expired ones stay", n)
			}
			prev = b
		}
	}
	if len(seen) < 4 {
		t.Fatalf("a month signed by %d CAs: it doesn't rotate", len(seen))
	}
	// A restart (a fresh store over the same folder) serves the same CAs.
	again := &SiloCAs{Dir: cas.Dir, Now: func() time.Time { return now }}
	b1, _ := cas.Bundle("u1", hosts)
	b2, _ := again.Bundle("u1", hosts)
	if !bytes.Equal(b1, b2) {
		t.Fatal("a restart changed the silo's CAs")
	}
}

// Two silos never share a CA, even with the same hosts; Forget removes a silo's, on disk too; a
// change of hosts adds a new CA covering them.
func TestInterceptCAsAreOnePerSilo(t *testing.T) {
	dir := t.TempDir()
	cas := &SiloCAs{Dir: dir}
	a, _ := cas.Bundle("ua", []string{"api.github.com"})
	b, _ := cas.Bundle("ub", []string{"api.github.com"})
	if bytes.Equal(a, b) {
		t.Fatal("two silos share a CA")
	}
	la, _ := cas.Leaf("ua", "api.github.com")
	if verifies(poolOf(t, b), la.Leaf, "api.github.com", time.Now()) == nil {
		t.Fatal("silo b trusts a leaf of silo a's CA")
	}
	more, _ := cas.Bundle("ua", []string{"api.github.com", "api.anthropic.com"})
	if bytes.Count(more, []byte("BEGIN CERTIFICATE")) != 2 {
		t.Fatalf("a new host: %d CAs", bytes.Count(more, []byte("BEGIN CERTIFICATE")))
	}
	if c, err := cas.Leaf("ua", "api.anthropic.com"); err != nil || verifies(poolOf(t, more), c.Leaf, "api.anthropic.com", time.Now()) != nil {
		t.Fatalf("the new host: %v", err)
	}
	cas.Forget("ua")
	if got := (&SiloCAs{Dir: dir}).Known(); len(got) != 1 || got[0] != "ub" {
		t.Fatalf("after forgetting ua: %v", got)
	}
	if none, _ := cas.Bundle("ub", nil); none != nil {
		t.Fatal("a silo with no intercept hosts keeps a CA")
	}
	if got := cas.Known(); len(got) != 0 {
		t.Fatalf("left: %v", got)
	}
	_ = pem.Block{}
}
