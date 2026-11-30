package apiserver_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/internal/pki"
)

func reason(err error) string {
	var e *client.Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

// A replacing sign (kvoadm init --from, users resign --revoke-older) revokes every older
// certificate of that name, of any role: the lost admin one, kvo's plain one beside it, and what
// they would renew into. The new one, its renewals, later ones and other users keep working.
func TestReplacingAUserCertificateRevokesTheOlderOnes(t *testing.T) {
	e := setupAuth(t)
	old, err := e.admin.IssueUserCert(e.ctx, "david")
	if err != nil {
		t.Fatal(err)
	}
	erin, err := e.admin.IssueUserCert(e.ctx, "erin")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, plainCSR, _ := client.NewKeyAndCSR("david")
	plainCert, _, err := e.admin.SignUserCSRAs(e.ctx, "david", "user", plainCSR)
	if err != nil {
		t.Fatal(err)
	}
	oldC := e.tlsClient(t, &old)
	if _, err := oldC.List(e.ctx, "Namespace", ""); err != nil {
		t.Fatalf("the old certificate before the replacement: %v", err)
	}

	key, csr, _ := client.NewKeyAndCSR("david")
	cert, _, err := e.admin.ReplaceUserCSR(e.ctx, "david", "", csr)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := pki.IdentityOfPEM(cert); err != nil || id.Name != "david" || id.Role != "cluster-admin" {
		t.Fatalf("the new certificate: %+v %v", id, err)
	}

	// The old one: refused, with what to do.
	_, err = e.tlsClient(t, &old).List(e.ctx, "Namespace", "")
	if code(err) != http.StatusUnauthorized || reason(err) != client.ReasonUserCertReplaced || !strings.Contains(err.Error(), "kvoadm users resign") {
		t.Fatalf("the old certificate after the replacement: %v", err)
	}
	if _, err := e.tlsClient(t, &old).Renew(e.ctx); code(err) != http.StatusUnauthorized {
		t.Fatalf("renewing the old certificate: want 401, got %v", err)
	}

	// The new one works, and so does what it renews into (signed after the replacement).
	newCred := client.Credentials{Certificate: cert, Key: key}
	if _, err := e.tlsClient(t, &newCred).List(e.ctx, "Namespace", ""); err != nil {
		t.Fatalf("the new certificate: %v", err)
	}
	renewed, err := e.tlsClient(t, &newCred).Renew(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.tlsClient(t, &renewed).List(e.ctx, "Namespace", ""); err != nil {
		t.Fatalf("the renewed certificate: %v", err)
	}
	// A certificate signed later without replace works too.
	later, err := e.admin.IssueUserCert(e.ctx, "david")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.tlsClient(t, &later).List(e.ctx, "Namespace", ""); err != nil {
		t.Fatalf("a certificate signed after the replacement: %v", err)
	}

	// The same name's plain user certificate (kvo's) is refused too; another user isn't touched.
	plain := client.Credentials{Certificate: plainCert, Key: plainKey}
	if _, err := e.tlsClient(t, &plain).Renew(e.ctx); code(err) != http.StatusUnauthorized || reason(err) != client.ReasonUserCertReplaced {
		t.Fatalf("david's plain user certificate after the replacement: %v", err)
	}
	if _, err := e.tlsClient(t, &erin).List(e.ctx, "Namespace", ""); err != nil {
		t.Fatalf("another user: %v", err)
	}
	newPlainKey, newPlainCSR, _ := client.NewKeyAndCSR("david")
	newPlain, _, err := e.admin.SignUserCSRAs(e.ctx, "david", "user", newPlainCSR)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.tlsClient(t, &client.Credentials{Certificate: newPlain, Key: newPlainKey}).Renew(e.ctx); err != nil {
		t.Fatalf("a new plain user certificate: %v", err)
	}

	// Only the admin socket replaces.
	if _, _, err := e.tlsClient(t, &newCred).ReplaceUserCSR(e.ctx, "david", "", csr); code(err) != http.StatusForbidden {
		t.Fatalf("replacing over TLS: want 403, got %v", err)
	}
}
