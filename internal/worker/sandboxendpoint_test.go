package worker

import (
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The sandbox endpoint's key and certificate: made once (key and private keys 0600), the same on
// the next start, a certificate for exactly 10.66.0.1 from a CA that signs for that address only,
// made again before it ends.
func TestSandboxEndpointPieces(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sandbox-endpoint")
	now := time.Now()
	a, err := loadSandboxEndpoint(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"identity.key", "ca.key", "endpoint.key"} {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	b, err := loadSandboxEndpoint(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.key) != string(b.key) || string(a.caPEM) != string(b.caPEM) || len(a.key) != 32 {
		t.Fatal("a second start made new pieces")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(a.caPEM)
	leaf := a.tls.Certificates[0].Leaf
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now}); err != nil || !leaf.IPAddresses[0].Equal(net.ParseIP("10.66.0.1")) {
		t.Fatalf("the certificate: %v %v", leaf.IPAddresses, err)
	}
	// Close to its end, the certificate is made again from the same CA.
	later := leaf.NotAfter.Add(-24 * time.Hour)
	c, err := loadSandboxEndpoint(dir, later)
	if err != nil {
		t.Fatal(err)
	}
	if c.tls.Certificates[0].Leaf.SerialNumber.Cmp(leaf.SerialNumber) == 0 || string(c.caPEM) != string(a.caPEM) {
		t.Fatal("not made again near its end")
	}
}
