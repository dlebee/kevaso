package apiserver

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/store"
)

// A user's certificates are revoked by replacing them: kvoadm signs a new one through the admin
// socket with replace set (kvoadm init --from, kvoadm users resign --revoke-older), and every
// certificate of that name issued before the new one is refused from then on, whatever its role:
// the cluster-admin certificate in the lost folder and kvo's plain user certificate beside it,
// since a lost laptop has both. Nothing
// else revokes a user certificate. A certificate can't be revoked by its serial here: the person
// who lost a laptop no longer has it, and the cluster keeps no list of what it issued.
//
// userCertKind is the store kind of that record, one per user name. Like HostRemoval it is
// not an API kind: every control-plane member reads it from the store.
const userCertKind = "UserCertReplaced"

// userCertRecord is what a replacing sign stores. Before is a whole second (an x509
// certificate's precision); a certificate of that name whose NotBefore is earlier is
// refused. The new certificate is signed with NotBefore one second after it, and so is every
// renewal from then on.
type userCertRecord struct {
	Before time.Time `json:"before"`
	Serial string    `json:"serial"` // the certificate that replaced the others (for the audit)
}

func userCertKey(name string) store.Key { return store.Key{Kind: userCertKind, Name: name} }

// userCertReplaced reads the record for name (ok false: none).
func (s *Server) userCertReplaced(ctx context.Context, name string) (userCertRecord, bool, error) {
	o, err := s.store.Get(ctx, userCertKey(name))
	if errors.Is(err, store.ErrNotFound) {
		return userCertRecord{}, false, nil
	}
	if err != nil {
		return userCertRecord{}, false, err
	}
	var rec userCertRecord
	if err := json.Unmarshal(o.Data, &rec); err != nil || rec.Before.IsZero() {
		return userCertRecord{}, false, fmt.Errorf("user %s: the record of its replaced certificates can't be read (%v)", name, err)
	}
	return rec, true, nil
}

// checkUserCert refuses a user certificate issued before its name was replaced. A
// record that can't be read refuses too (503, try again): it may revoke this certificate.
func (s *Server) checkUserCert(ctx context.Context, id pki.Identity, cert *x509.Certificate) error {
	rec, ok, err := s.userCertReplaced(ctx, id.Name)
	if err != nil {
		return errf(http.StatusServiceUnavailable, "Unavailable", "%s; try again", err)
	}
	if ok && cert.NotBefore.Before(rec.Before) {
		return errf(http.StatusUnauthorized, client.ReasonUserCertReplaced,
			"the certificates of %s were replaced on %s and this one is no longer accepted: an admin gets a new one with kvoadm users resign SYSTEM-NODE --name %s (kvo's: add --kvo), or kvoadm init --from SYSTEM-NODE when the cluster folder is lost",
			id.Name, rec.Before.UTC().Format(time.RFC3339), id.Name)
	}
	return nil
}

// userCertEarliest is the NotBefore a new certificate for name must have: after its
// replacement, or zero when there was none (the usual backdate).
func (s *Server) userCertEarliest(ctx context.Context, name string) (time.Time, error) {
	rec, ok, err := s.userCertReplaced(ctx, name)
	if err != nil || !ok {
		return time.Time{}, err
	}
	return rec.Before.Add(time.Second), nil
}

// replaceUserCerts signs csr for id and records that every certificate of id's name issued
// before it is refused, of any role. The certificate is returned only once the record is stored.
func (s *Server) replaceUserCerts(ctx context.Context, csr []byte, id pki.Identity) ([]byte, error) {
	// One second back, so the new certificate (NotBefore = before + 1s) is valid at once. Every
	// certificate signed earlier is backdated by a minute, so it is before the cutoff.
	before := s.clock.Now().UTC().Truncate(time.Second).Add(-time.Second)
	cert, err := s.auth.CA.SignCSRNotBefore(csr, id, s.clock.Now(), s.certTTL(), before.Add(time.Second))
	if err != nil {
		return nil, errf(http.StatusBadRequest, "BadRequest", "%s", err)
	}
	parsed, err := pki.ParseCertificatePEM(cert)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(userCertRecord{Before: before, Serial: parsed.SerialNumber.Text(16)})
	if err != nil {
		return nil, err
	}
	key := userCertKey(id.Name)
	for attempt := 0; attempt < 5; attempt++ {
		o, err := s.store.Get(ctx, key)
		if errors.Is(err, store.ErrNotFound) {
			if _, err := s.store.Create(ctx, key, data); errors.Is(err, store.ErrExists) {
				continue
			} else if err != nil {
				return nil, err
			}
			return cert, nil
		}
		if err != nil {
			return nil, err
		}
		if _, err := s.store.Update(ctx, key, data, o.Revision); errors.Is(err, store.ErrConflict) {
			continue
		} else if err != nil {
			return nil, err
		}
		return cert, nil
	}
	return nil, fmt.Errorf("user %s: recording the replacement kept conflicting; try again", id.Name)
}
