package v1

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	"kevaso.com/core/api/meta"
)

// Secrets (design §8, hack/design/secret-keys.md). A Secret holds named keys, sealed together at
// rest with envelope encryption; the API never returns them, except through /value to someone
// with read-value, and never for a write-only secret. A silo says which secrets it uses, and how
// each reaches it, in its own spec (env, envFrom, secrets: silosecrets.go).

// Secret types.
const (
	SecretOpaque    = "opaque"     // any bytes (a token, a password, a file)
	SecretEd25519   = "ed25519"    // a signing key: used through Sign only
	SecretECDSAP256 = "ecdsa-p256" // a signing key: used through Sign only
)

// Delivery modes: how a secret reaches a silo (design §8.5).
const (
	DeliverEnv    = "env"    // an environment variable (written by the host): spec.env and spec.envFrom
	DeliverFile   = "file"   // a tmpfs file the host writes in the silo, rewritten on rotation
	DeliverOnce   = "once"   // a tmpfs file the host writes in the silo, removed after its first read
	DeliverBroker = "broker" // the silo asks its local endpoint for it when it needs it
	DeliverSign   = "sign"   // the silo asks for signatures: the key never leaves Kevaso
	// DeliverProxy: the silo sends plain HTTP for the host to the egress proxy on its own worker
	// (forward proxy, or base URL); the proxy adds the header and makes the HTTPS call itself,
	// verifying the host. Never in the silo; no CA in the silo.
	DeliverProxy = "proxy"
	// DeliverIntercept: the silo's own HTTPS to the host is intercepted by the egress gate, which
	// ends TLS with a CA the silo trusts (its own, name-constrained to its intercepted hosts and
	// short-lived), adds the header and calls the host. Never in the silo.
	DeliverIntercept = "intercept"
)

// Deliveries lists every delivery mode.
var Deliveries = []string{DeliverEnv, DeliverFile, DeliverOnce, DeliverBroker, DeliverSign, DeliverProxy, DeliverIntercept}

// InjectTarget is where the egress gate or proxy adds a secret to a silo's requests (proxy,
// intercept).
type InjectTarget struct {
	Host   string `json:"host"`
	Header string `json:"header,omitempty"` // default Authorization
	// Format is the header's value, with {{value}} standing for the key's value (it is not a key
	// name). Default "Bearer {{value}}".
	Format string `json:"format,omitempty"`
}

// HeaderOrDefault is the header, Authorization when it names none.
func (t InjectTarget) HeaderOrDefault() string {
	if t.Header == "" {
		return "Authorization"
	}
	return t.Header
}

// FormatOrDefault is the format, "Bearer {{value}}" when it names none.
func (t InjectTarget) FormatOrDefault() string {
	if t.Format == "" {
		return "Bearer {{value}}"
	}
	return t.Format
}

const (
	// AllKeys, asked of the local endpoint (/v1/secrets/NAME/*), is every key the silo's entry
	// gives. A silo's entry itself gives every key by leaving its key out.
	AllKeys = "*"
	// PasswordKey is a registry secret's one key: the password or token.
	PasswordKey = "password"
	// PrivateKeyKey is a signing key's one key: the private key, never read, never delivered
	// except through sign.
	PrivateKeyKey = "private-key"
	// CertificateKey is the key a Certificate's secret holds its PEM bundle (chain and key) in.
	CertificateKey = "tls.pem"
)

// FixedKey is the one key a secret of type t must hold ("" for opaque, which takes any keys).
func FixedKey(t string) string {
	switch t {
	case SecretRegistry:
		return PasswordKey
	case SecretEd25519, SecretECDSAP256:
		return PrivateKeyKey
	}
	return ""
}

// Secret is one secret: named keys. Namespaced.
type Secret struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            SecretSpec   `json:"spec,omitempty"`
	Status          SecretStatus `json:"status,omitempty"`
}

// SecretSpec is the secret's rules. Value, Data, SetData and RemoveKeys are write-only: the keys
// are sealed and the fields removed before the object is stored, so reads never carry them.
type SecretSpec struct {
	Type string `json:"type,omitempty"` // opaque (default) | ed25519 | ecdsa-p256 | registry
	// Server and Username: a registry secret's registry host (e.g. ghcr.io) and user; the key
	// password is the password or token.
	Server   string `json:"server,omitempty"`
	Username string `json:"username,omitempty"`
	// AllowedDelivery restricts how silos may have it delivered, whatever they ask (default:
	// every mode the type supports; signing keys only allow sign).
	AllowedDelivery []string `json:"allowedDelivery,omitempty"`
	// ValueReadable false makes the secret write-only: nobody can read the value back, not even
	// admins (default true for opaque secrets, false for registry secrets, always false for
	// signing keys).
	ValueReadable *bool `json:"valueReadable,omitempty"`
	// Generate names a key the server makes when the secret has no value yet: a random 32-byte
	// token (opaque, any key name) or a new private key (signing keys: the key private-key).
	// Nobody ever sees a generated signing key.
	Generate  string     `json:"generate,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"` // when the value stops working; kvo warns before
	// Data replaces every key (a key left out is removed). SetData adds or replaces the keys it
	// names and keeps the others; RemoveKeys removes keys. A write carries Data, or SetData and
	// RemoveKeys. All write-only (base64 in JSON).
	Data       map[string][]byte `json:"data,omitempty"`
	SetData    map[string][]byte `json:"setData,omitempty"`
	RemoveKeys []string          `json:"removeKeys,omitempty"`
}

// SecretStatus is what the server records about the value, never the value itself.
type SecretStatus struct {
	Version   int64      `json:"version,omitempty"` // bumps on every write of a value, whichever key: rotation
	UpdatedAt *time.Time `json:"updatedAt,omitempty"`
	Keys      []string   `json:"keys,omitempty"`      // the keys' names, sorted; never a value
	Size      int        `json:"size,omitempty"`      // every key's bytes
	PublicKey string     `json:"publicKey,omitempty"` // signing keys: hex (ed25519) or PKIX DER hex
}

// KeyType reports whether the secret is a signing key.
func (s *Secret) KeyType() bool {
	return s.Spec.Type == SecretEd25519 || s.Spec.Type == SecretECDSAP256
}

// Readable reports whether a person may ever read the value back.
func (s *Secret) Readable() bool {
	if s.KeyType() {
		return false
	}
	if s.Spec.Type == SecretRegistry {
		return s.Spec.ValueReadable != nil && *s.Spec.ValueReadable
	}
	return s.Spec.ValueReadable == nil || *s.Spec.ValueReadable
}

// Allows reports whether the secret may be delivered in mode.
func (s *Secret) Allows(mode string) bool {
	if s.Spec.Type == SecretRegistry {
		return false // only hosts' agents get it, for a pull: never a silo
	}
	if s.KeyType() && mode != DeliverSign {
		return false
	}
	if !s.KeyType() && mode == DeliverSign {
		return false
	}
	if len(s.Spec.AllowedDelivery) == 0 {
		return true
	}
	for _, m := range s.Spec.AllowedDelivery {
		if m == mode {
			return true
		}
	}
	return false
}

// cleanPathRE is a path an engine's mount argument can carry as it is: absolute, plain characters
// only (no comma, colon, equals, quote, space or control character: those split or extend the
// argument), no empty segment.
var cleanPathRE = regexp.MustCompile(`^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)

// CleanMountPath reports whether p is one clean absolute path: plain characters, no "." or ".."
// segment, not the root. Pure.
func CleanMountPath(p string) bool {
	if !cleanPathRE.MatchString(p) {
		return false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// ContainerFileProblem says why a file secret can't be delivered at p on a container silo (""
// if it can): it must be in a folder under /run, since the host mounts that folder into the
// container read-only (/run itself stays the container's own, writable tmpfs), and it must be a
// clean path (CleanMountPath), since it goes into the engine's mount argument. Pure.
func ContainerFileProblem(p string) string {
	switch {
	case !CleanMountPath(p) || !strings.HasPrefix(p, "/run/"):
		return p + " must be a clean path under /run/ (letters, digits, . _ - and / only)"
	case path.Dir(p) == "/run":
		return p + " must be in a folder under /run (like /run/secrets/NAME), not in /run itself: on a container the host mounts that folder read-only"
	}
	return ""
}

// keyRE is a key's name: letters, digits, - _ and ., starting and ending with a letter or a digit.
var keyRE = regexp.MustCompile(`^[A-Za-z0-9]([-_.A-Za-z0-9]{0,251}[A-Za-z0-9])?$`)

// ValidKey reports whether k may name a secret's key.
func ValidKey(k string) bool { return keyRE.MatchString(k) }

// envPart is a name upper-cased, - and . as _.
func envPart(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(s))
}

// KeyProblems says what's wrong with a set of key names (nil: nothing): each must be ValidKey,
// and no two may give the same variable name. Pure.
func KeyProblems(keys []string) []string {
	var out []string
	seen := map[string]string{}
	for _, k := range keys {
		if !ValidKey(k) {
			out = append(out, fmt.Sprintf("key %q: letters, digits, - _ and . (starting and ending with a letter or a digit), at most 253", k))
			continue
		}
		if o, ok := seen[envPart(k)]; ok {
			out = append(out, fmt.Sprintf("keys %q and %q give the same variable name (%s)", o, k, envPart(k)))
			continue
		}
		seen[envPart(k)] = k
	}
	return out
}
