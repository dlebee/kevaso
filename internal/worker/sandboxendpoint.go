package worker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	v1 "kevaso.com/core/api/v1"
)

// The sandbox endpoint's own pieces on a worker with an OpenShell runtime (agent
// sandboxendpoint.go): a key for the silos' identity tokens, and a certificate for
// v1.SandboxEndpointAddress from a CA of this host's that OpenShell's gateway trusts (its upstream
// CA bundle), both kept in DATA/sandbox-endpoint (0600). The address itself is on a dummy
// interface (kni.SandboxIface): only this host's own processes, OpenShell's proxy among them, reach
// it.

// sandboxEndpoint is what the worker gives the agent for OpenShell silos' endpoint.
type sandboxEndpoint struct {
	key   []byte      // the silos' identity tokens are HMAC(key, uid)
	tls   *tls.Config // the endpoint's certificate
	caPEM []byte      // its CA, for OpenShell's gateway to trust
}

// loadSandboxEndpoint reads (or makes) dir's key, CA and certificate. The certificate is made
// again a week before it ends; the CA lives ten years (it signs for this one address of this host
// only, and only this host's processes reach it).
func loadSandboxEndpoint(dir string, now time.Time) (*sandboxEndpoint, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key, err := os.ReadFile(filepath.Join(dir, "identity.key"))
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		err = writeWhole(filepath.Join(dir, "identity.key"), key, 0o600)
	}
	if err != nil {
		return nil, err
	}
	if len(key) < 32 {
		return nil, fmt.Errorf("%s/identity.key: too short", dir)
	}
	caCert, caKey, caPEM, err := loadOrMakeCA(dir, now)
	if err != nil {
		return nil, err
	}
	leaf, err := loadOrMakeLeaf(dir, caCert, caKey, now)
	if err != nil {
		return nil, err
	}
	return &sandboxEndpoint{key: key, caPEM: caPEM,
		tls: &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}}, nil
}

func writeWhole(p string, b []byte, mode os.FileMode) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func readPair(dir, name string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	cb, err := os.ReadFile(filepath.Join(dir, name+".crt"))
	if err != nil {
		return nil, nil, nil, err
	}
	kb, err := os.ReadFile(filepath.Join(dir, name+".key"))
	if err != nil {
		return nil, nil, nil, err
	}
	cp, _ := pem.Decode(cb)
	kp, _ := pem.Decode(kb)
	if cp == nil || kp == nil {
		return nil, nil, nil, fmt.Errorf("%s/%s: bad PEM", dir, name)
	}
	cert, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	k, err := x509.ParseECPrivateKey(kp.Bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	return cert, k, cb, nil
}

func writePair(dir, name string, der []byte, key *ecdsa.PrivateKey) ([]byte, error) {
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeWhole(filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return nil, err
	}
	return certPEM, writeWhole(filepath.Join(dir, name+".crt"), certPEM, 0o644)
}

func loadOrMakeCA(dir string, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	if c, k, p, err := readPair(dir, "ca"); err == nil && now.Before(c.NotAfter.Add(-30*24*time.Hour)) {
		return c, k, p, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Kevaso sandbox endpoint CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign, PermittedIPRanges: []*net.IPNet{{IP: net.ParseIP(v1.SandboxEndpointAddress).To4(), Mask: net.CIDRMask(32, 32)}},
		PermittedDNSDomainsCritical: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	p, err := writePair(dir, "ca", der, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	_ = os.Remove(filepath.Join(dir, "endpoint.crt")) // a new CA: a new certificate
	return cert, key, p, nil
}

func loadOrMakeLeaf(dir string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, now time.Time) (tls.Certificate, error) {
	if c, k, _, err := readPair(dir, "endpoint"); err == nil && now.Before(c.NotAfter.Add(-7*24*time.Hour)) && c.CheckSignatureFrom(ca) == nil {
		der := c.Raw
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: c}, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: v1.SandboxEndpointAddress},
		IPAddresses: []net.IP{net.ParseIP(v1.SandboxEndpointAddress)}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 3, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	if _, err := writePair(dir, "endpoint", der, key); err != nil {
		return tls.Certificate{}, err
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}
