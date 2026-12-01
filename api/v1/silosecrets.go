package v1

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// A silo's secrets (design §8.5), in its own spec, as Kubernetes does: env sets one variable from
// one key, envFrom sets one variable per key, and secrets lists the other ways in (file, once,
// broker, sign, proxy, intercept). A silo names any secret of its namespace: the namespace is the
// boundary, and a Secret's allowedDelivery limits the ways it may be used.

// EnvVar is one environment variable from one key of a secret.
type EnvVar struct {
	Name      string       `json:"name"`
	ValueFrom EnvVarSource `json:"valueFrom"`
}

// EnvVarSource is where a variable's value comes from.
type EnvVarSource struct {
	SecretKeyRef *SecretKeySelector `json:"secretKeyRef,omitempty"`
}

// SecretKeySelector names one key of a secret in the silo's namespace.
type SecretKeySelector struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// EnvFromSource sets one variable per key of a secret: PREFIX + the key, upper-cased, with - and .
// as _ (prefix DB_ and key password: DB_PASSWORD).
type EnvFromSource struct {
	SecretRef *SecretReference `json:"secretRef,omitempty"`
	Prefix    string           `json:"prefix,omitempty"`
}

// SecretReference names a secret in the silo's namespace.
type SecretReference struct {
	Name string `json:"name"`
}

// SiloSecret is one secret used another way than an environment variable.
type SiloSecret struct {
	Name string `json:"name"`
	// Key names one of the secret's keys; left out, every key (file and once: one file each;
	// broker: any of them). Not for sign (a signing key has one key); required for proxy and
	// intercept (one header carries one key).
	Key string `json:"key,omitempty"`
	// Deliver: file | once | broker (default) | sign | proxy | intercept.
	Deliver string `json:"deliver,omitempty"`
	// To (proxy, intercept): the host the secret is added for, and how.
	To *InjectTarget `json:"to,omitempty"`
	// Path (file, once): with a key, the file (default /run/secrets/NAME/KEY); without, the folder
	// with a file per key (default /run/secrets/NAME).
	Path string `json:"path,omitempty"`
	// Approval: each use waits for a person's yes (broker, sign, proxy and intercept, §8.7).
	Approval *ApprovalRule `json:"approval,omitempty"`
}

// Delivery is the entry's mode, broker by default.
func (e SiloSecret) Delivery() string {
	if e.Deliver == "" {
		return DeliverBroker
	}
	return e.Deliver
}

// NeedsApproval reports whether each use waits for a person's yes.
func (e SiloSecret) NeedsApproval() bool { return e.Approval != nil && e.Approval.Required }

// Gives reports whether the entry gives key k (a key, not "*"). Pure.
func (e SiloSecret) Gives(k string) bool { return e.Key == "" || e.Key == k }

// Keys are the keys the entry gives of a secret holding have: its one key (when the secret has
// it), or every one. Pure.
func (e SiloSecret) Keys(have []string) []string {
	if e.Key == "" {
		return have
	}
	if slices.Contains(have, e.Key) {
		return []string{e.Key}
	}
	return nil
}

// TmpfsRoot is where a runtime's silos have a tmpfs the host can write secrets on: /run, except
// an OpenShell sandbox, whose /run its own user can't write (Kevaso writes as that user there):
// /dev/shm; and a macOS silo, which has no tmpfs: TartRoot.
func TmpfsRoot(runtime string) string {
	switch runtime {
	case "openshell", "openshell-container":
		return "/dev/shm"
	case RuntimeTart:
		return TartRoot
	}
	return "/run"
}

// TartRoot is a macOS silo's secrets root: a RAM disk the host makes in the guest (macOS has no
// tmpfs), mounted at /Volumes/kevaso. Nothing on it reaches the guest's disk.
const TartRoot = "/Volumes/kevaso"

// FilePath is where key k is written (file, once) on most runtimes: FilePathOn("", k).
func (e SiloSecret) FilePath(k string) string { return e.FilePathOn("", k) }

// FilePathOn is where key k is written (file, once) on runtime. With a key: its path (default
// ROOT/secrets/NAME/KEY). Without: FOLDER/KEY, the folder its path (default ROOT/secrets/NAME).
// ROOT is TmpfsRoot(runtime). Pure.
func (e SiloSecret) FilePathOn(runtime, k string) string {
	root := TmpfsRoot(runtime) + "/secrets/"
	switch {
	case e.Key != "" && e.Path != "":
		return e.Path
	case e.Key != "":
		return root + e.Name + "/" + k
	}
	p := e.Path
	if p == "" {
		p = root + e.Name
	}
	return p + "/" + k
}

// EnvFromName is the variable key k gets through envFrom with prefix. Pure.
func EnvFromName(prefix, k string) string { return prefix + envPart(k) }

// headerRE is an HTTP header's name.
var headerRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// injectProblems: a proxy or intercept entry names one key and one host (no wildcard, no
// address), a header name, and a format with {{value}} once.
func injectProblems(where string, e SiloSecret) []string {
	var out []string
	if e.Key == "" {
		out = append(out, fmt.Sprintf("%s: %s adds one key: name it (key: KEY)", where, e.Delivery()))
	}
	switch {
	case e.To == nil || e.To.Host == "":
		out = append(out, fmt.Sprintf("%s: %s needs to.host: the host it is added for", where, e.Delivery()))
	default:
		if p, err := (EgressRule{To: e.To.Host}).Parse(); err != nil || p.Host == "" || strings.Contains(e.To.Host, "*") {
			out = append(out, fmt.Sprintf("%s: to.host %q must be one host name", where, e.To.Host))
		}
		if h := e.To.Header; h != "" && !headerRE.MatchString(h) {
			out = append(out, fmt.Sprintf("%s: to.header %q isn't a header name", where, h))
		}
		if f := e.To.Format; f != "" && (strings.Count(f, "{{value}}") != 1 || strings.ContainsAny(f, "\r\n")) {
			out = append(out, fmt.Sprintf("%s: to.format must contain {{value}} once (and no line break)", where))
		}
	}
	return out
}

// Injects reports whether the entry adds its secret to the silo's requests (proxy, intercept).
func (e SiloSecret) Injects() bool {
	return e.Delivery() == DeliverProxy || e.Delivery() == DeliverIntercept
}

// InterceptHosts are the hosts the silo's intercept entries name, lower-case, sorted, once each:
// what its intercept CA may sign for. Pure.
func (sp *SiloSpec) InterceptHosts() []string {
	var out []string
	for _, e := range sp.Secrets {
		if e.Delivery() == DeliverIntercept && e.To != nil && e.To.Host != "" {
			out = append(out, strings.ToLower(strings.TrimSuffix(e.To.Host, ".")))
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// envNameRE is a variable's name.
var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidEnvName reports whether n may name an environment variable.
func ValidEnvName(n string) bool { return envNameRE.MatchString(n) }

// SecretUse is one way a silo uses one secret: a delivery, and the key it names ("" for every key).
type SecretUse struct {
	Mode, Key string
}

// SecretUses is what the silo asks of each secret it names: name → its uses, in spec order. Pure.
func (sp *SiloSpec) SecretUses() map[string][]SecretUse {
	out := map[string][]SecretUse{}
	for _, e := range sp.Env {
		if r := e.ValueFrom.SecretKeyRef; r != nil {
			out[r.Name] = append(out[r.Name], SecretUse{DeliverEnv, r.Key})
		}
	}
	for _, e := range sp.EnvFrom {
		if e.SecretRef != nil {
			out[e.SecretRef.Name] = append(out[e.SecretRef.Name], SecretUse{DeliverEnv, ""})
		}
	}
	for _, e := range sp.Secrets {
		out[e.Name] = append(out[e.Name], SecretUse{e.Delivery(), e.Key})
	}
	return out
}

// SecretNames are the secrets the silo names, sorted. Pure.
func (sp *SiloSpec) SecretNames() []string {
	u := sp.SecretUses()
	out := make([]string, 0, len(u))
	for n := range u {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// UsesSecrets reports whether the silo names any secret.
func (sp *SiloSpec) UsesSecrets() bool {
	return len(sp.Env) > 0 || len(sp.EnvFrom) > 0 || len(sp.Secrets) > 0
}

// SecretProblems says what's wrong with the silo's env, envFrom and secrets on their own (nil:
// nothing): names, keys, modes, approval only on broker and sign, paths, and no two variables or
// files the same. Pure: whether each secret exists, allows the mode and holds the key is checked
// against the store.
func (sp *SiloSpec) SecretProblems() []string {
	var out []string
	vars := map[string]string{}
	addVar := func(name, from string) {
		if o, ok := vars[name]; ok {
			out = append(out, fmt.Sprintf("env %s is set twice (%s and %s)", name, o, from))
			return
		}
		vars[name] = from
	}
	for i, e := range sp.Env {
		where := fmt.Sprintf("env[%d]", i)
		r := e.ValueFrom.SecretKeyRef
		switch {
		case !ValidEnvName(e.Name):
			out = append(out, fmt.Sprintf("%s: name %q: letters, digits and _, not starting with a digit", where, e.Name))
		case r == nil:
			out = append(out, fmt.Sprintf("%s %s: valueFrom.secretKeyRef is required", where, e.Name))
		case r.Name == "":
			out = append(out, fmt.Sprintf("%s %s: secretKeyRef.name is required", where, e.Name))
		case !ValidKey(r.Key):
			out = append(out, fmt.Sprintf("%s %s: secretKeyRef.key %q: name one key (letters, digits, - _ and .)", where, e.Name, r.Key))
		default:
			addVar(e.Name, where)
		}
	}
	for i, e := range sp.EnvFrom {
		where := fmt.Sprintf("envFrom[%d]", i)
		switch {
		case e.SecretRef == nil || e.SecretRef.Name == "":
			out = append(out, where+": secretRef.name is required")
		case e.Prefix != "" && !ValidEnvName(e.Prefix):
			out = append(out, fmt.Sprintf("%s: prefix %q: letters, digits and _, not starting with a digit", where, e.Prefix))
		}
	}
	files := map[string]string{}
	for i, e := range sp.Secrets {
		where := fmt.Sprintf("secrets[%d]", i)
		if e.Name != "" {
			where += " " + e.Name
		}
		mode := e.Delivery()
		switch {
		case e.Name == "":
			out = append(out, where+": name is required")
			continue
		case mode == DeliverEnv:
			out = append(out, where+": deliver env goes in env (one key) or envFrom (every key)")
			continue
		case !slices.Contains(Deliveries, mode):
			out = append(out, fmt.Sprintf("%s: deliver %q: file, once, broker, sign, proxy or intercept", where, e.Deliver))
			continue
		case e.Key != "" && !ValidKey(e.Key):
			out = append(out, fmt.Sprintf("%s: key %q: letters, digits, - _ and . (starting and ending with a letter or a digit); leave it out for every key", where, e.Key))
		case mode == DeliverSign && e.Key != "":
			out = append(out, where+": sign uses the key's one private key: leave key out")
		}
		if e.Approval != nil && (mode == DeliverFile || mode == DeliverOnce) {
			out = append(out, fmt.Sprintf("%s: approval is for broker, sign, proxy and intercept (the host writes a %s secret without asking)", where, mode))
		}
		if mode == DeliverProxy || mode == DeliverIntercept {
			out = append(out, injectProblems(where, e)...)
		} else if e.To != nil {
			out = append(out, fmt.Sprintf("%s: to is for proxy and intercept only", where))
		}
		if e.Path != "" && mode != DeliverFile && mode != DeliverOnce {
			out = append(out, fmt.Sprintf("%s: path is for file and once only", where))
		}
		if mode == DeliverFile || mode == DeliverOnce {
			p := e.FilePathOn(sp.Runtime, "KEY")
			if e.Key != "" {
				p = e.FilePathOn(sp.Runtime, e.Key)
			}
			if root := TmpfsRoot(sp.Runtime) + "/"; !CleanMountPath(p) || !strings.HasPrefix(p, root) {
				out = append(out, fmt.Sprintf("%s: path %s must be a clean path under %s", where, p, root))
			}
			dir := e.Path
			if dir == "" || e.Key != "" {
				dir = p
			}
			if o, ok := files[dir]; ok {
				out = append(out, fmt.Sprintf("%s: %s is also %s's", where, dir, o))
			}
			files[dir] = where
		}
	}
	return out
}

// ReasonEnvResetPending is SecretsDelivered's reason when a silo's env secrets changed and its
// runtime sets them only when it makes the silo (OpenShell): the new values wait for
// `kvo reset silo`.
const ReasonEnvResetPending = "EnvResetPending"
