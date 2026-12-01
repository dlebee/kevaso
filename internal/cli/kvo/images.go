package kvo

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	v1 "kevaso.com/core/api/v1"
)

// Images in kvo (design §0.2): a VMImage is a bootable disk; a container silo's container.image
// is a registry reference, which describe flags as mutable unless it's pinned by digest, next to the digest the
// host actually pulled.

// describePull adds a silo's pull lines: whether its image is pinned, what was pulled, its
// service account, and which secret pulls it (its own container.pull.secrets first, then its
// service account's imagePullSecrets: the first for the image's registry; none, no credentials).
// env nil, or what this person can't read: the names it tries, in order.
func describePull(kv func(int, string, any), o *v1.Silo, env *netEnv) {
	kv(0, "Service account", dash(o.Spec.ServiceAccount))
	if !v1.RegistryRuntime(o.Spec.Runtime) || o.Spec.From() == "" {
		return
	}
	if note := MutableNote(o.Spec.From()); note != "" {
		kv(0, "Pinned", note)
	}
	if im := o.Status.Image; im != nil && im.Digest != "" {
		kv(0, "Pulled", im.Digest)
	}
	if !v1.PullRuntime(o.Spec.Runtime) {
		return
	}
	kv(0, "Pull secret", PullSecretLine(o, env))
}

// PullSecretLine says which secret pulls a silo's image, and why. Pure.
func PullSecretLine(o *v1.Silo, env *netEnv) string {
	var sa *v1.ServiceAccount
	if env != nil {
		for _, a := range env.accounts {
			if a.Name == o.Spec.ServiceAccount {
				sa = a
			}
		}
	}
	names := v1.PullSecrets(o.Spec, sa)
	reg := "?"
	if r, err := v1.ParseImageRef(v1.PullRef(o.Spec.From())); err == nil {
		reg = r.Registry
	}
	if env == nil || env.secrets == nil || (o.Spec.ServiceAccount != "" && env.accounts == nil) {
		if len(names) == 0 && o.Spec.ServiceAccount == "" {
			return "none for " + reg + ": pulled without credentials"
		}
		return fmt.Sprintf("the first for %s of: %s (couldn't read them)", reg, dash(strings.Join(names, ", ")))
	}
	byName := map[string]*v1.Secret{}
	for _, s := range env.secrets {
		byName[s.Name] = s
	}
	name := v1.PullSecretFor(names, o.Spec.From(), byName)
	if name == "" {
		return "none for " + reg + ": pulled without credentials"
	}
	from := "its own container.pull.secrets"
	if p := o.Spec.Pull(); p == nil || !slices.Contains(p.Secrets, name) {
		from = "service account " + o.Spec.ServiceAccount + "'s imagePullSecrets"
	}
	return fmt.Sprintf("%s for %s (from %s)", name, reg, from)
}

// MutableNote says why a registry image isn't immutable ("" when it's pinned by digest, or
// Kevaso's own). Pure.
func MutableNote(image string) string {
	if v1.BuiltinImage(image) {
		return "no: " + image + " is " + v1.PullRef(image) + ", a tag (mutable): pin a digest for immutability"
	}
	r, err := v1.ParseImageRef(image)
	if err != nil || r.Pinned() {
		return ""
	}
	tag := r.Tag
	if tag == "" {
		tag = "latest"
	}
	return "no: tag " + tag + " is mutable (it can move to another image); pin it by digest, " + r.Registry + "/" + r.Repository + "@sha256:…"
}

// diskOf is a VMImage version's disk, shortened.
func diskOf(v v1.VMImageVersion) string {
	if v.Disk == nil {
		return "-"
	}
	sum := v.Disk.SHA256
	if len(sum) > 12 {
		sum = sum[:12] + "…"
	}
	return v.Disk.URL + " (sha256 " + sum + ")"
}

// registryServer: on `kvo create secret --type registry`, --server is the registry's host, not
// the API server's (that one comes from --context or $KVO_SERVER there). --registry says it
// either way.
func registryServer(cmd string, o *opts) {
	if cmd == "create" && o.secret.typ == v1.SecretRegistry && o.secret.server == "" && o.serverFlag != "" {
		o.secret.server, o.server = o.serverFlag, ""
		if v := os.Getenv("KVO_SERVER"); v != "" {
			o.server = v
		}
	}
}

// registrySecret fills in a registry secret's server and user.
func registrySecret(s *v1.Secret, so secretOpts) error {
	if so.typ != v1.SecretRegistry {
		if so.server != "" || so.username != "" {
			return errors.New("--registry and --username are for --type registry")
		}
		return nil
	}
	if so.server == "" || so.username == "" {
		return errors.New("a registry secret needs --server HOST (e.g. ghcr.io) and --username U; the password or token is its key password: --from-file password=FILE or --from-file password=- (stdin)")
	}
	if so.generate != "" {
		return errors.New("a registry secret's value is the registry's password or token: --from-file password=FILE, not --generate")
	}
	host, err := v1.RegistryHost(so.server)
	if err != nil {
		return fmt.Errorf("--server %q: %w", so.server, err)
	}
	s.Spec.Server, s.Spec.Username = host, so.username
	return nil
}

// sourceLabel names what a silo starts from, as its block says: a container image, a VM image (a
// VMImage), or a VM disk stated inline.
func sourceLabel(spec v1.SiloSpec) string {
	switch {
	case spec.VM != nil && spec.VM.Disk != nil:
		return "VM disk"
	case spec.VM != nil:
		return "VM image"
	case spec.Container != nil:
		return "Container image"
	}
	return "Starts from"
}
