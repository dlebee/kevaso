package v1

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
)

// secretNameRE is a Secret's name, as StorageClass and Provider references check it.
var secretNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

// ClassParameters is a StorageClass's parameters for its driver: a JSON object whose shape the
// driver defines. A value that is an object with the one field secretRef, {secretRef: {name, key}},
// is a ParamSecretRef: core resolves it to the key's value (a string) before the driver sees the
// parameters, so a secret is never written in a class, and the driver never sees a reference.
type ClassParameters map[string]any

// ParamSecretRef is one secret a StorageClass's parameters use: the key of a Secret in
// kevaso-system (SystemNamespace; namespace, when given, must say so), at Path in the parameters
// (e.g. data.accessKey).
type ParamSecretRef struct {
	Path      string `json:"-"`
	Name      string `json:"name"`
	Key       string `json:"key"`
	Namespace string `json:"namespace,omitempty"`
}

// SecretRefs lists the secrets the parameters use, in path order; a malformed reference (a
// secretRef beside other fields, without a name or key, a name or key Kevaso doesn't take, another
// namespace) is an error that says where.
func (p ClassParameters) SecretRefs() ([]ParamSecretRef, error) {
	var refs []ParamSecretRef
	err := walkParams(map[string]any(p), "", func(path string, ref map[string]any) error {
		r, err := paramRef(path, ref)
		if err != nil {
			return err
		}
		refs = append(refs, r)
		return nil
	})
	return refs, err
}

// Resolve is the parameters as the driver gets them: JSON, every secretRef replaced by the key's
// value (a string), read with secret (a Secret's keys, by its name in kevaso-system; each Secret
// read once). No parameters: nil.
func (p ClassParameters) Resolve(secret func(name string) (map[string][]byte, error)) (json.RawMessage, error) {
	if len(p) == 0 {
		return nil, nil
	}
	read := map[string]map[string][]byte{}
	out, err := resolveParams(map[string]any(p), "", func(path string, ref map[string]any) (any, error) {
		r, err := paramRef(path, ref)
		if err != nil {
			return nil, err
		}
		keys, ok := read[r.Name]
		if !ok {
			if keys, err = secret(r.Name); err != nil {
				return nil, fmt.Errorf("parameters.%s: secret %s: %w", r.Path, r.Name, err)
			}
			read[r.Name] = keys
		}
		v, ok := keys[r.Key]
		if !ok {
			return nil, fmt.Errorf("parameters.%s: secret %s has no key %s", r.Path, r.Name, r.Key)
		}
		return string(v), nil
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

// paramRef reads the reference at path (an object with a secretRef field).
func paramRef(path string, obj map[string]any) (ParamSecretRef, error) {
	if len(obj) != 1 {
		return ParamSecretRef{}, fmt.Errorf("parameters.%s: a secretRef stands alone: {secretRef: {name: NAME, key: KEY}}", path)
	}
	ref, ok := obj["secretRef"].(map[string]any)
	if !ok {
		return ParamSecretRef{}, fmt.Errorf("parameters.%s.secretRef: want {name: NAME, key: KEY}", path)
	}
	r := ParamSecretRef{Path: path}
	for k, v := range ref {
		s, ok := v.(string)
		if !ok {
			return ParamSecretRef{}, fmt.Errorf("parameters.%s.secretRef.%s: want a string", path, k)
		}
		switch k {
		case "name":
			r.Name = s
		case "key":
			r.Key = s
		case "namespace":
			r.Namespace = s
		default:
			return ParamSecretRef{}, fmt.Errorf("parameters.%s.secretRef.%s: unknown (name, key)", path, k)
		}
	}
	switch {
	case !secretNameRE.MatchString(r.Name):
		return ParamSecretRef{}, fmt.Errorf("parameters.%s.secretRef.name %q: a Secret's name in %s", path, r.Name, SystemNamespace)
	case !keyRE.MatchString(r.Key):
		return ParamSecretRef{}, fmt.Errorf("parameters.%s.secretRef.key %q: one of the Secret's keys", path, r.Key)
	case r.Namespace != "" && r.Namespace != SystemNamespace:
		return ParamSecretRef{}, fmt.Errorf("parameters.%s.secretRef.namespace %q: a StorageClass's secrets are in %s", path, r.Namespace, SystemNamespace)
	}
	return r, nil
}

// isRef: an object with a secretRef field is a reference (well formed or not).
func isRef(m map[string]any) bool {
	_, ok := m["secretRef"]
	return ok
}

func dotted(path string) string {
	if path == "" {
		return ""
	}
	return "." + path
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

// walkParams calls ref for each reference in v, in key order.
func walkParams(v any, path string, ref func(path string, obj map[string]any) error) error {
	switch x := v.(type) {
	case map[string]any:
		if path != "" && isRef(x) {
			return ref(path, x)
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k == "secretRef" {
				return fmt.Errorf("parameters%s: secretRef can't be a parameter of its own: it stands for a value, {secretRef: {name, key}}", dotted(path))
			}
			if err := walkParams(x[k], join(path, k), ref); err != nil {
				return err
			}
		}
	case []any:
		for i, e := range x {
			if err := walkParams(e, fmt.Sprintf("%s[%d]", path, i), ref); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolveParams copies v, each reference replaced by what ref answers.
func resolveParams(v any, path string, ref func(path string, obj map[string]any) (any, error)) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		if path != "" && isRef(x) {
			return ref(path, x)
		}
		out := make(map[string]any, len(x))
		for k, e := range x {
			if k == "secretRef" {
				return nil, fmt.Errorf("parameters%s: secretRef can't be a parameter of its own: it stands for a value, {secretRef: {name, key}}", dotted(path))
			}
			r, err := resolveParams(e, join(path, k), ref)
			if err != nil {
				return nil, err
			}
			out[k] = r
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			r, err := resolveParams(e, fmt.Sprintf("%s[%d]", path, i), ref)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	}
	return v, nil
}
