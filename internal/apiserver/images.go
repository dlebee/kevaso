package apiserver

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/store"
)

// Images and pulls (design §0.2): a silo's source fits its runtime (vm: a VMImage, an inline disk
// or a built-in OS image for cloud-hypervisor; container: a registry reference for the rest). A
// pull uses the silo's own container.pull.secrets, then its service account's imagePullSecrets,
// the first one for the image's registry (v1.PullSecretFor); none: no credentials. There is no
// namespace default. A silo names a pull secret only with use on it, and only where Kevaso pulls
// the image itself. The credential reaches a host's agent alone (brokerPull), for silos placed on
// that host.

// checkImages is the guard for images and pull secrets on silos, sets and service accounts.
func (s *Server) checkImages(ctx context.Context, t target, obj meta.Object) error {
	if t.status {
		return nil
	}
	switch o := obj.(type) {
	case *v1.Silo:
		var had []string
		if prev, ok := s.stored(ctx, t).(*v1.Silo); ok {
			had = v1.PullSecrets(prev.Spec, nil)
		}
		return s.checkSiloImage(ctx, t.namespace, "Silo "+o.Name, o.Spec, had)
	case *v1.SiloSet:
		var had []string
		if prev, ok := s.stored(ctx, t).(*v1.SiloSet); ok {
			had = v1.PullSecrets(prev.InstanceSpec(), nil)
		}
		return s.checkSiloImage(ctx, t.namespace, "SiloSet "+o.Name, o.InstanceSpec(), had)
	case *v1.ServiceAccount:
		for _, n := range o.ImagePullSecrets {
			if err := s.registrySecretNamed(ctx, t.namespace, "ServiceAccount "+o.Name, "imagePullSecrets", n); err != nil {
				return err
			}
		}
	case *v1.Secret:
		if o.Spec.Type == v1.SecretRegistry {
			if _, err := v1.RegistryHost(o.Spec.Server); err != nil {
				return errf(http.StatusUnprocessableEntity, "Invalid", "Secret %s: spec.server %q: %v", o.Name, o.Spec.Server, err)
			}
		}
	}
	return nil
}

// registrySecretNamed refuses a pull secret that isn't there or isn't a registry secret.
func (s *Server) registrySecretNamed(ctx context.Context, ns, what, field, name string) error {
	sec := s.secretNamed(ctx, ns, name)
	if sec == nil {
		return errf(http.StatusUnprocessableEntity, "Invalid", "%s: %s: no secret %q in namespace %s (kvo create secret %s --type registry --server HOST --username U --from-file password=-)", what, field, name, ns, name)
	}
	if sec.Spec.Type != v1.SecretRegistry {
		return errf(http.StatusUnprocessableEntity, "Invalid", "%s: %s: secret %s is type %s, not registry", what, field, sec.Name, dash(sec.Spec.Type, v1.SecretOpaque))
	}
	return nil
}

// serviceAccountNamed is the ServiceAccount ns/name as stored (nil when there's none).
func (s *Server) serviceAccountNamed(ctx context.Context, ns, name string) *v1.ServiceAccount {
	if name == "" {
		return nil
	}
	o, err := s.store.Get(ctx, store.Key{Kind: "ServiceAccount", Namespace: ns, Name: name})
	if err != nil {
		return nil
	}
	obj, _, err := v1.Decode(o.Data)
	if err != nil {
		return nil
	}
	sa, _ := obj.(*v1.ServiceAccount)
	return sa
}

// stored is the object as it's stored now (nil on create).
func (s *Server) stored(ctx context.Context, t target) meta.Object {
	if t.name == "" {
		return nil
	}
	cur, err := s.store.Get(ctx, t.key())
	if err != nil {
		return nil
	}
	o, _, err := v1.Decode(cur.Data)
	if err != nil {
		return nil
	}
	return o
}

func (s *Server) checkSiloImage(ctx context.Context, ns, what string, spec v1.SiloSpec, had []string) error {
	isImage := func(name string) bool {
		_, err := s.store.Get(ctx, store.Key{Kind: "VMImage", Namespace: ns, Name: name})
		return err == nil
	}
	if p := v1.SourceProblems(spec, isImage); len(p) > 0 {
		return errf(http.StatusUnprocessableEntity, "Invalid", "%s: %s", what, joinMessages(p))
	}
	if n := spec.ServiceAccount; n != "" && s.serviceAccountNamed(ctx, ns, n) == nil {
		return errf(http.StatusUnprocessableEntity, "Invalid", "%s: serviceAccount: no service account %q in namespace %s (kvo apply one: kind: ServiceAccount)", what, n, ns)
	}
	pull := spec.Pull()
	if pull == nil || len(pull.Secrets) == 0 {
		return nil
	}
	rt := spec.Runtime
	switch {
	case v1.DiskRuntime(rt):
		return errf(http.StatusUnprocessableEntity, "Invalid", "%s: container.pull is for registry images; %s boots a VM disk", what, rt)
	case !v1.PullRuntime(rt):
		return errf(http.StatusUnprocessableEntity, "Invalid",
			"%s: container.pull isn't available on %s: OpenShell pulls images through its own gateway, whose CLI takes no registry credential, so Kevaso can't hand it one for a pull without leaving it in OpenShell's config (use a public image, or docker or podman)", what, rt)
	}
	if _, err := v1.ParseImageRef(v1.PullRef(spec.From())); err != nil {
		return errf(http.StatusUnprocessableEntity, "Invalid", "%s: container.pull: %v", what, err)
	}
	uses := map[string][]v1.SecretUse{}
	for _, n := range pull.Secrets {
		if err := s.registrySecretNamed(ctx, ns, what, "container.pull.secrets", n); err != nil {
			return err
		}
		if !slices.Contains(had, n) { // named already: the writer changes something else
			uses[n] = nil
		}
	}
	if len(uses) == 0 {
		return nil
	}
	if err := s.canUseSecrets(ctx, ns, "", "", uses, true); err != nil {
		return fmt.Errorf("%s: pulling with %s: %w", what, strings.Join(slices.Sorted(maps.Keys(uses)), ", "), err)
	}
	return nil
}

// brokerPull answers a host's agent asking for the credential to pull one of its silos' images
// (OpPullCredential, never forwarded from a silo). op.Name is the image. It must be the spec's
// image, or the status ref when that ref is on the same registry (a runtime may rebuild the
// reference it was given). A status ref on another registry is not this silo's image, so the
// silo's pull secrets are not handed out for it. No credential applies: an empty answer.
func (s *Server) brokerPull(ctx context.Context, call *brokerCall, op client.BrokerRequest) (client.BrokerResponse, string, bool) {
	silo := call.silo
	if !pullImageOf(silo, op.Name) {
		return client.BrokerResponse{Error: "not this silo's image"}, "pull of " + op.Name + ": not the silo's image", false
	}
	if !v1.PullRuntime(silo.Spec.Runtime) {
		return client.BrokerResponse{}, "no pull credential: " + silo.Spec.Runtime + " pulls by itself", true
	}
	// What it names must be there: a pull secret or a service account gone since the silo was
	// accepted stops the pull (never a pull without it), and the next one goes once it's back.
	stop := func(why string) (client.BrokerResponse, string, bool) {
		return client.BrokerResponse{Error: why + ": nothing is pulled until it's back"}, why, false
	}
	sa := s.serviceAccountNamed(ctx, silo.Namespace, silo.Spec.ServiceAccount)
	if silo.Spec.ServiceAccount != "" && sa == nil {
		return stop(fmt.Sprintf("service account %s (spec.serviceAccount) is gone from namespace %s", silo.Spec.ServiceAccount, silo.Namespace))
	}
	names := v1.PullSecrets(silo.Spec, sa)
	own := len(v1.PullSecrets(silo.Spec, nil))
	byName := map[string]*v1.Secret{}
	for i, n := range names {
		where := "container.pull.secrets"
		if i >= own {
			where = "service account " + sa.Name + "'s imagePullSecrets"
		}
		sec := s.secretNamed(ctx, silo.Namespace, n)
		if sec == nil || sec.Spec.Type != v1.SecretRegistry {
			return stop(fmt.Sprintf("registry secret %s (in %s) is gone from namespace %s", n, where, silo.Namespace))
		}
		byName[n] = sec
	}
	name := v1.PullSecretFor(names, op.Name, byName)
	if name == "" {
		return client.BrokerResponse{}, "no pull secret for " + op.Name + ": pulled without credentials", true
	}
	refuse := func(why string) (client.BrokerResponse, string, bool) {
		return client.BrokerResponse{Error: "pull secret " + name + ": " + why}, why, false
	}
	ref, err := v1.ParseImageRef(v1.PullRef(op.Name))
	if err != nil {
		return refuse(err.Error())
	}
	sec := byName[name]
	if sec == nil || sec.Spec.Type != v1.SecretRegistry {
		return refuse("no registry secret " + name + " in namespace " + silo.Namespace)
	}
	host, _ := v1.RegistryHost(sec.Spec.Server)
	if host != ref.Registry {
		return refuse("it's for " + host + "; the image is on " + ref.Registry)
	}
	if s.vault == nil {
		return refuse("this server has no KMS")
	}
	value, ver, err := s.vault.KeyValue(ctx, sec, v1.PasswordKey) // a registry secret's password
	if err != nil {
		return refuse(err.Error())
	}
	return client.BrokerResponse{Registry: &client.RegistryCredential{Secret: name, Server: host, Username: sec.Spec.Username, Password: value}, Version: ver},
		fmt.Sprintf("pull credential %s (version %d) for %s", name, ver, op.Name), true
}

// pullImageOf reports whether name is the image this silo pulls. The spec's image always is.
// The status ref is, only when it names the same registry as the spec: a runtime may rebuild
// the reference it was given, and that rebuild stays on the registry the spec named.
func pullImageOf(silo *v1.Silo, name string) bool {
	if name == "" || silo == nil {
		return false
	}
	if name == silo.Spec.From() { // the image the spec names
		return true
	}
	if silo.Status.Image == nil || name != silo.Status.Image.Ref {
		return false
	}
	want, err1 := v1.ParseImageRef(v1.PullRef(silo.Spec.From()))
	got, err2 := v1.ParseImageRef(v1.PullRef(name))
	return err1 == nil && err2 == nil && want.Registry == got.Registry // same registry as the spec image
}

func dash(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// pullOf is a silo's pull secrets and service account, for privileges.
func pullOf(spec v1.SiloSpec) string {
	p := v1.PullSecrets(spec, nil)
	if len(p) == 0 && spec.ServiceAccount == "" {
		return ""
	}
	return fmt.Sprint("|pull:", p, "|serviceAccount:", spec.ServiceAccount)
}
