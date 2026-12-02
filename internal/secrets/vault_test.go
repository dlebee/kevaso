package secrets

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/kms"
	"kevaso.com/core/internal/store"
)

func newVault(t *testing.T) (*Vault, *kms.Local) {
	t.Helper()
	l, err := kms.OpenLocal(filepath.Join(t.TempDir(), "kms.json"))
	if err != nil {
		t.Fatal(err)
	}
	return &Vault{Store: store.NewMemory(100), KMS: l, Now: time.Now}, l
}

func secret(name, uid, typ string) *v1.Secret {
	return &v1.Secret{ObjectMeta: meta.ObjectMeta{Namespace: "web3", Name: name, UID: uid}, Spec: v1.SecretSpec{Type: typ}}
}

func TestPutValueVersions(t *testing.T) {
	ctx := context.Background()
	v, _ := newVault(t)
	s := secret("infura", "u1", "")
	if v.Has(ctx, s) {
		t.Fatal("has a value before Put")
	}
	st, err := v.Put(ctx, s, map[string][]byte{"token": []byte("key-1")}, false)
	if err != nil || st.Version != 1 || st.Size != 5 {
		t.Fatalf("put: %+v %v", st, err)
	}
	st, _ = v.Put(ctx, s, map[string][]byte{"token": []byte("key-2")}, false)
	if st.Version != 2 {
		t.Fatalf("rotation: version %d", st.Version)
	}
	got, ver, err := v.KeyValue(ctx, s, "token")
	if err != nil || string(got) != "key-2" || ver != 2 {
		t.Fatalf("value = %q v%d %v", got, ver, err)
	}
	// Nothing in the store holds the plain value.
	objs, _, _ := v.Store.List(ctx, store.Selector{Kind: KindValue})
	for _, o := range objs {
		if bytes.Contains(o.Data, []byte("key-2")) {
			t.Fatal("plain value in the store")
		}
	}
	// A new secret with the same name (another uid) doesn't get the old value.
	again := secret("infura", "u2", "")
	if _, _, err := v.KeyValue(ctx, again, "token"); !errors.Is(err, ErrNoValue) {
		t.Fatalf("re-created secret read the old value: %v", err)
	}
	if st, _ := v.Put(ctx, again, map[string][]byte{"token": []byte("fresh")}, false); st.Version != 1 {
		t.Fatalf("re-created secret starts at version %d", st.Version)
	}
	v.Forget(ctx, "web3", "infura")
	if v.Has(ctx, again) {
		t.Fatal("value kept after Forget")
	}
}

func TestSignKeysNeverReadable(t *testing.T) {
	s := secret("validator", "u1", v1.SecretEd25519)
	if s.Readable() || s.Allows(v1.DeliverBroker) || !s.Allows(v1.DeliverSign) {
		t.Fatal("a signing key must only allow sign and never be readable")
	}
	yes := true
	o := secret("token", "u1", "")
	o.Spec.ValueReadable = &yes
	if !o.Readable() || o.Allows(v1.DeliverSign) {
		t.Fatal("opaque secrets: readable by default, never sign")
	}
	o.Spec.AllowedDelivery = []string{v1.DeliverOnce}
	if o.Allows(v1.DeliverFile) || !o.Allows(v1.DeliverOnce) {
		t.Fatal("allowedDelivery not applied")
	}
}

func TestSign(t *testing.T) {
	ctx := context.Background()
	v, _ := newVault(t)
	for _, typ := range []string{v1.SecretEd25519, v1.SecretECDSAP256} {
		s := secret("k-"+typ, "u1", typ)
		key, err := Generate(typ)
		if err != nil {
			t.Fatal(err)
		}
		st, err := v.Put(ctx, s, map[string][]byte{v1.PrivateKeyKey: key}, false)
		if err != nil || st.PublicKey == "" {
			t.Fatalf("%s: put %+v %v", typ, st, err)
		}
		msg := []byte("transfer 10 to alice")
		sig, err := v.Sign(ctx, s, SignRequest{Payload: msg})
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := hex.DecodeString(st.PublicKey)
		switch typ {
		case v1.SecretEd25519:
			if !ed25519.Verify(pub, msg, sig) || ed25519.Verify(pub, append(msg, '!'), sig) {
				t.Fatal("ed25519 signature doesn't verify (or verifies a changed message)")
			}
		case v1.SecretECDSAP256:
			pk, err := x509.ParsePKIXPublicKey(pub)
			if err != nil {
				t.Fatal(err)
			}
			h := sha256.Sum256(msg)
			if !ecdsa.VerifyASN1(pk.(*ecdsa.PublicKey), h[:], sig) {
				t.Fatal("ecdsa signature doesn't verify")
			}
		}
	}
	if _, err := v.Sign(ctx, secret("x", "u", ""), SignRequest{Payload: []byte("a")}); err == nil {
		t.Fatal("signed with an opaque secret")
	}
	if _, err := PublicKey(v1.SecretEd25519, []byte("short")); err == nil {
		t.Fatal("accepted a 5-byte ed25519 key")
	}
}

// TestSignWithoutSlot: a signing key signs any payload, in any order, with no slot and no
// state kept between signatures (slashing protection is the validator client's).
func TestSignWithoutSlot(t *testing.T) {
	ctx := context.Background()
	for _, typ := range []string{v1.SecretEd25519, v1.SecretECDSAP256} {
		v, _ := newVault(t)
		s := secret("validator-1-key", "u1", typ)
		key, _ := Generate(typ)
		if _, err := v.Put(ctx, s, map[string][]byte{v1.PrivateKeyKey: key}, false); err != nil {
			t.Fatal(err)
		}
		pubHex, err := PublicKey(typ, key)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := hex.DecodeString(pubHex)
		for _, payload := range []string{"block-10-a", "block-10-b", "block-9", "block-10-a"} {
			sig, err := v.Sign(ctx, s, SignRequest{Payload: []byte(payload)})
			if err != nil {
				t.Fatalf("%s %s: %v", typ, payload, err)
			}
			if !verifies(t, typ, pub, []byte(payload), sig) {
				t.Fatalf("%s %s: the signature does not verify", typ, payload)
			}
		}
		if objs, _, _ := v.Store.List(ctx, store.Selector{Kind: "SignState"}); len(objs) != 0 {
			t.Fatalf("%s: signing kept state: %d records", typ, len(objs))
		}
	}
}

// verifies checks sig over payload with a public key as Status.PublicKey holds it (raw ed25519,
// or PKIX DER for ecdsa).
func verifies(t *testing.T, typ string, pub, payload, sig []byte) bool {
	t.Helper()
	if typ == v1.SecretEd25519 {
		return ed25519.Verify(pub, payload, sig)
	}
	pk, err := x509.ParsePKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(payload)
	return ecdsa.VerifyASN1(pk.(*ecdsa.PublicKey), h[:], sig)
}

func TestRewrapAll(t *testing.T) {
	ctx := context.Background()
	v, l := newVault(t)
	a, b := secret("a", "u1", ""), secret("b", "u2", "")
	_, _ = v.Put(ctx, a, map[string][]byte{"token": []byte("va")}, false)
	_, _ = v.Put(ctx, b, map[string][]byte{"token": []byte("vb")}, false)
	if _, err := l.Rotate(); err != nil {
		t.Fatal(err)
	}
	n, err := v.RewrapAll(ctx)
	if err != nil || n != 2 {
		t.Fatalf("rewrap: %d %v", n, err)
	}
	if err := l.Retire(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*v1.Secret{a, b} {
		got, ver, err := v.KeyValue(ctx, s, "token")
		if err != nil || !strings.HasPrefix(string(got), "v") || ver != 1 {
			t.Fatalf("%s after rotation: %q v%d %v", s.Name, got, ver, err)
		}
	}
	if n, _ := v.RewrapAll(ctx); n != 0 {
		t.Fatalf("second rewrap changed %d", n)
	}
}

// Keys are sealed together; status lists their names; a write that changes some keys of a value
// written write-only stays write-only for people (sticky), whatever the secret says now.
func TestPutKeysAndStickyWriteOnly(t *testing.T) {
	ctx := context.Background()
	v, _ := newVault(t)
	s := secret("db", "u1", "")
	st, err := v.Put(ctx, s, map[string][]byte{"username": []byte("app"), "password": []byte("pw")}, false)
	if err != nil || strings.Join(st.Keys, ",") != "password,username" || st.Size != 5 || st.Version != 1 {
		t.Fatalf("put: %+v %v", st, err)
	}
	d, _, err := v.PersonValue(ctx, s)
	if err != nil || string(d["password"]) != "pw" || len(d) != 2 {
		t.Fatalf("read: %v %v", d, err)
	}
	if b, _, err := v.KeyValue(ctx, s, "username"); err != nil || string(b) != "app" {
		t.Fatalf("one key: %q %v", b, err)
	}
	if _, _, err := v.KeyValue(ctx, s, "nope"); !errors.Is(err, ErrNoValue) {
		t.Fatalf("missing key: %v", err)
	}
	if v.WrittenWriteOnly(ctx, s) {
		t.Fatal("written readable")
	}
	if _, err := v.Put(ctx, s, map[string][]byte{"password": []byte("pw2")}, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.PersonValue(ctx, s); !errors.Is(err, ErrWriteOnly) || !v.WrittenWriteOnly(ctx, s) {
		t.Fatalf("sticky: %v", err)
	}
	if b, _, err := v.KeyValue(ctx, s, "password"); err != nil || string(b) != "pw2" { // silos still use it
		t.Fatalf("silos' read: %q %v", b, err)
	}
}
