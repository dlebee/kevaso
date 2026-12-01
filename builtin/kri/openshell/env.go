package openshell

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

// Env secrets on OpenShell (deliver: env, envFrom). A sandbox's environment is set when it is
// created and never changes after, so they go with `openshell sandbox create --env-from
// NAME=KEVASO_ENV_N`: the values reach the openshell command in its own environment, never on its
// command line, and Kevaso keeps them in memory only until the sandbox is made. A rotated value
// waits: the running sandbox keeps the one it was made with, StageEnv says so (the agent puts it
// in SecretsDelivered), and `kvo reset silo` makes the sandbox again with the new one. Kevaso never
// makes it again by itself: a reset wipes the sandbox.

// maxEnvValue is OpenShell's limit on one variable's value.
const maxEnvValue = 8 << 10

var _ kri.CreateEnv = (*Runtime)(nil)

// StageEnv implements kri.CreateEnv.
func (r *Runtime) StageEnv(_ context.Context, id kri.ID, env []kri.SecretEnv) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, _, err := envFrom(env); err != nil {
		return "", err
	}
	s, ok := r.load(id)
	if !ok {
		return "", fmt.Errorf("%s: %w", id, kri.ErrNotFound)
	}
	r.dropEnv(id.UID)
	if s.Created { // made already: its environment can't change; the next create is staged anew
		return envPending(s.Env, envMade(env)), nil
	}
	if len(env) > 0 {
		if r.env == nil {
			r.env = map[string][]kri.SecretEnv{}
		}
		kept := make([]kri.SecretEnv, len(env))
		for i, e := range env {
			kept[i] = e
			kept[i].Value = slices.Clone(e.Value)
		}
		r.env[id.UID] = kept
	}
	return "", nil
}

// dropEnv forgets (and clears) the values staged for a silo.
func (r *Runtime) dropEnv(uid string) {
	for _, e := range r.env[uid] {
		clear(e.Value)
	}
	delete(r.env, uid)
}

// envFrom is the create's --env-from arguments and the environment that carries their values.
// A value OpenShell can't take (a newline, a NUL, over 8 KiB) is refused, naming the variable.
func envFrom(env []kri.SecretEnv) (args, vars []string, err error) {
	for i, e := range env {
		switch {
		case !v1.ValidEnvName(e.Name): // it goes on openshell's command line (K-066)
			return nil, nil, fmt.Errorf("env %q (secret %s): not a variable name", e.Name, e.Secret)
		case strings.ContainsAny(string(e.Value), "\n\r\x00"):
			return nil, nil, fmt.Errorf("env %s (secret %s): OpenShell can't set a value with a newline or NUL in a sandbox's environment: deliver it as a file", e.Name, e.Secret)
		case len(e.Value) > maxEnvValue:
			return nil, nil, fmt.Errorf("env %s (secret %s): OpenShell takes at most 8 KiB per variable: deliver it as a file", e.Name, e.Secret)
		}
		from := "KEVASO_ENV_" + strconv.Itoa(i)
		args = append(args, "--env-from", e.Name+"="+from)
		vars = append(vars, from+"="+string(e.Value))
	}
	return args, vars, nil
}

// envMade is what a sandbox made with env has: variable → secret@version.
func envMade(env []kri.SecretEnv) map[string]string {
	if len(env) == 0 {
		return nil
	}
	out := make(map[string]string, len(env))
	for _, e := range env {
		out[e.Name] = e.Secret + "@" + strconv.FormatInt(e.Version, 10)
	}
	return out
}

// envPending says which variables differ between what the sandbox was made with and what it should
// have ("" when none).
func envPending(made, want map[string]string) string {
	var names []string
	for n := range maps.Keys(made) {
		if want[n] != made[n] {
			names = append(names, n)
		}
	}
	for n := range maps.Keys(want) {
		if _, ok := made[n]; !ok {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return ""
	}
	slices.Sort(names)
	return "environment variables " + strings.Join(names, ", ") + " changed; the sandbox keeps the values it was made with until a reset (kvo reset silo) makes it again"
}
