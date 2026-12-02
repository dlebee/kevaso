package v1

import (
	"strings"
	"testing"
)

func TestSecretKeyNames(t *testing.T) {
	for _, k := range []string{"value", "password", "tls.crt", "DB_HOST", "a", "a-b_c.d"} {
		if !ValidKey(k) {
			t.Errorf("%q should be a key", k)
		}
	}
	for _, k := range []string{"", ".", "..", ".hidden", "a/b", "a b", "-a", "a-", "x=y", strings.Repeat("a", 254)} {
		if ValidKey(k) {
			t.Errorf("%q shouldn't be a key", k)
		}
	}
	if p := KeyProblems([]string{"db-host", "DB_HOST"}); len(p) != 1 || !strings.Contains(p[0], "same variable name") {
		t.Fatalf("colliding variables: %v", p)
	}
	if p := KeyProblems([]string{"username", "password"}); p != nil {
		t.Fatalf("fine keys: %v", p)
	}
}

func TestFixedKey(t *testing.T) {
	for typ, want := range map[string]string{"": "", SecretOpaque: "", SecretRegistry: PasswordKey, SecretEd25519: PrivateKeyKey, SecretECDSAP256: PrivateKeyKey} {
		if got := FixedKey(typ); got != want {
			t.Errorf("FixedKey(%q) = %q, want %q", typ, got, want)
		}
	}
	if PasswordKey != "password" || PrivateKeyKey != "private-key" || CertificateKey != "tls.pem" || AllKeys != "*" {
		t.Fatal("the fixed key names changed")
	}
	for _, k := range []string{PasswordKey, PrivateKeyKey, CertificateKey} {
		if !ValidKey(k) {
			t.Errorf("%q must be a valid key", k)
		}
	}
	if ValidKey(AllKeys) {
		t.Fatal(`"*" must never be a key`)
	}
}
