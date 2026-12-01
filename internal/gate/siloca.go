package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Intercept CAs (deliver: intercept). Each silo with intercept entries has CAs of its own, made on
// its host and never shared with another silo:
//
//   - name-constrained (X.509 name constraints, critical) to exactly the hosts the silo's
//     intercept entries name: each is permitted, and the names under it excluded (a permitted
//     name alone would cover them), so it can't sign for anything else, and a silo that trusts it
//     trusts it for those hosts only;
//   - short-lived (CALifetime) and rotated with no break: a successor is made while the current
//     one has CARenewBefore left, the silo's trust store gets both (Bundle), and leaves are signed
//     by the successor from CASwitchBefore on, by when the silo has trusted it for days;
//   - made when the silo first needs one and removed with it (Forget): kept on the host's disk
//     (0600) so a restart of kevasod changes nothing the silo trusts.
//
// A change in the silo's intercept hosts makes a new CA at once (the old one can't sign for a new
// host); the old one stays in the bundle until it expires.

// CA lifetimes: a CA lives a week; its successor is made with 3 days left and signs from 1 day
// left, so the silo trusts it 2 days before it is used, and a bundle holds 2 CAs at most.
const (
	CALifetime     = 7 * 24 * time.Hour
	CARenewBefore  = 3 * 24 * time.Hour
	CASwitchBefore = 24 * time.Hour
	leafLifetime   = 24 * time.Hour
)

// SiloCAs are one host's intercept CAs, by silo UID.
type SiloCAs struct {
	Dir string           // where each silo's are kept ("": memory only)
	Now func() time.Time // nil: time.Now

	mu    sync.Mutex
	silos map[string]*siloCAs
}

type siloCAs struct {
	hosts []string
	cas   []*CA // oldest first
}

// CA is one intercept CA.
type CA struct {
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	PEM   []byte
	hosts []string

	mu     sync.Mutex
	leaves map[string]tls.Certificate
}

func (s *SiloCAs) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Bundle is what silo uid must trust for its intercept hosts (PEM, every CA it may be served a
// leaf from, oldest first): made or rotated as needed. No hosts: none, and its CAs are forgotten.
func (s *SiloCAs) Bundle(uid string, hosts []string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hosts = normHosts(hosts)
	if len(hosts) == 0 {
		s.forgetLocked(uid)
		return nil, nil
	}
	sc, err := s.loadLocked(uid)
	if err != nil {
		return nil, err
	}
	now := s.now()
	changed := false
	var live []*CA
	for _, ca := range sc.cas {
		if now.Before(ca.cert.NotAfter) {
			live = append(live, ca)
		} else {
			changed = true
		}
	}
	sc.cas = live
	newest := lastOf(sc.cas)
	if newest == nil || !slices.Equal(newest.hosts, hosts) || newest.cert.NotAfter.Sub(now) < CARenewBefore {
		ca, err := newSiloCA(uid, hosts, now)
		if err != nil {
			return nil, err
		}
		sc.cas = append(sc.cas, ca)
		changed = true
	}
	sc.hosts = hosts
	if changed {
		if err := s.saveLocked(uid, sc); err != nil {
			return nil, err
		}
	}
	var b []byte
	for _, ca := range sc.cas {
		b = append(b, ca.PEM...)
	}
	return b, nil
}

// Leaf is a certificate for host from silo uid's CA that signs now: the oldest one covering host
// with more than CASwitchBefore left (so a successor is used only once it has been trusted for
// days), else the newest covering it. Bundle must have been asked first: a silo with no CA, or
// none covering host, gets an error.
func (s *SiloCAs) Leaf(uid, host string) (tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	s.mu.Lock()
	sc, err := s.loadLocked(uid)
	now := s.now()
	s.mu.Unlock()
	if err != nil {
		return tls.Certificate{}, err
	}
	var pick *CA
	for _, ca := range sc.cas {
		if !slices.Contains(ca.hosts, host) || !now.Before(ca.cert.NotAfter) {
			continue
		}
		if ca.cert.NotAfter.Sub(now) > CASwitchBefore {
			pick = ca
			break
		}
		pick = ca // the newest covering it so far
	}
	if pick == nil {
		return tls.Certificate{}, fmt.Errorf("no intercept CA of this silo covers %s", host)
	}
	return pick.Leaf(host, now)
}

// Forget removes silo uid's CAs (the silo is gone from this host, or intercepts nothing now).
func (s *SiloCAs) Forget(uid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgetLocked(uid)
}

// Known are the UIDs with CAs on this host (memory and disk).
func (s *SiloCAs) Known() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for uid := range s.silos {
		out = append(out, uid)
	}
	if s.Dir != "" {
		ents, _ := os.ReadDir(s.Dir)
		for _, e := range ents {
			if n := strings.TrimSuffix(e.Name(), ".json"); n != e.Name() && !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *SiloCAs) forgetLocked(uid string) {
	delete(s.silos, uid)
	if s.Dir != "" && validUID(uid) {
		_ = os.Remove(filepath.Join(s.Dir, uid+".json"))
	}
}

func validUID(uid string) bool {
	return uid != "" && !strings.ContainsAny(uid, `/\.`) && len(uid) <= 128
}

type storedCA struct {
	Cert, Key string
	Hosts     []string
}

func (s *SiloCAs) loadLocked(uid string) (*siloCAs, error) {
	if !validUID(uid) {
		return nil, fmt.Errorf("intercept CA: silo uid %q", uid)
	}
	if s.silos == nil {
		s.silos = map[string]*siloCAs{}
	}
	if sc, ok := s.silos[uid]; ok {
		return sc, nil
	}
	sc := &siloCAs{}
	if s.Dir != "" {
		b, err := os.ReadFile(filepath.Join(s.Dir, uid+".json"))
		if err == nil {
			var stored []storedCA
			if err := json.Unmarshal(b, &stored); err != nil {
				return nil, fmt.Errorf("intercept CA of %s: %w", uid, err)
			}
			for _, st := range stored {
				ca, err := parseCA([]byte(st.Cert), []byte(st.Key))
				if err != nil {
					return nil, fmt.Errorf("intercept CA of %s: %w", uid, err)
				}
				ca.hosts = st.Hosts
				sc.cas = append(sc.cas, ca)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	s.silos[uid] = sc
	return sc, nil
}

func (s *SiloCAs) saveLocked(uid string, sc *siloCAs) error {
	if s.Dir == "" {
		return nil
	}
	var stored []storedCA
	for _, ca := range sc.cas {
		kder, err := x509.MarshalPKCS8PrivateKey(ca.key)
		if err != nil {
			return err
		}
		stored = append(stored, storedCA{Cert: string(ca.PEM), Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})), Hosts: ca.hosts})
	}
	b, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	return writeWhole(filepath.Join(s.Dir, uid+".json"), b, 0o600)
}

// writeWhole writes p next to it, synced, then renames it into place.
func writeWhole(p string, b []byte, mode os.FileMode) error {
	tmp := filepath.Join(filepath.Dir(p), "."+filepath.Base(p)+".tmp")
	if err := os.WriteFile(tmp, b, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if f, err := os.Open(tmp); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
	return os.Rename(tmp, p)
}

func normHosts(hosts []string) []string {
	var out []string
	for _, h := range hosts {
		if h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")); h != "" {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func lastOf(cas []*CA) *CA {
	if len(cas) == 0 {
		return nil
	}
	return cas[len(cas)-1]
}

// newSiloCA makes one CA for silo uid, constrained to hosts, valid CALifetime from now.
func newSiloCA(uid string, hosts []string, now time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{CommonName: "Kevaso intercept CA for silo " + uid},
		NotBefore:                   now.Add(-5 * time.Minute),
		NotAfter:                    now.Add(CALifetime),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         hosts,
		ExcludedDNSDomains:          excludedUnder(hosts),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	ca, err := parseCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
	if err != nil {
		return nil, err
	}
	ca.hosts = slices.Clone(hosts)
	return ca, nil
}

// excludedUnder are the names under each host (".HOST": a leading dot is the subdomains only),
// unless another host is one of them.
func excludedUnder(hosts []string) []string {
	var out []string
	for _, h := range hosts {
		under := false
		for _, o := range hosts {
			if o != h && strings.HasSuffix(o, "."+h) {
				under = true
			}
		}
		if !under {
			out = append(out, "."+h)
		}
	}
	return out
}

func parseCA(certPEM, keyPEM []byte) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("intercept CA: bad PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("intercept CA: not an ECDSA key")
	}
	return &CA{cert: cert, key: key, PEM: certPEM, hosts: cert.PermittedDNSDomains, leaves: map[string]tls.Certificate{}}, nil
}

// Leaf is a certificate for host (one the CA covers), minted once and kept until an hour before
// it, or the CA, expires.
func (ca *CA) Leaf(host string, now time.Time) (tls.Certificate, error) {
	if !slices.Contains(ca.hosts, host) {
		return tls.Certificate{}, fmt.Errorf("the intercept CA doesn't cover %s", host)
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c, ok := ca.leaves[host]; ok && now.Before(c.Leaf.NotAfter.Add(-time.Hour)) {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	notAfter := now.Add(leafLifetime)
	if notAfter.After(ca.cert.NotAfter) {
		notAfter = ca.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	c := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	if ca.leaves == nil {
		ca.leaves = map[string]tls.Certificate{}
	}
	ca.leaves[host] = c
	return c, nil
}

// Cert is the CA's certificate (tests).
func (ca *CA) Cert() *x509.Certificate { return ca.cert }
