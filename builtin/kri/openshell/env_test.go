package openshell

import (
	"context"
	"strings"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// lastCreate is the last `sandbox create` the fake saw, with its environment.
func lastCreate(t *testing.T, f *fake) (cmd, env string) {
	t.Helper()
	for i := len(f.cmds) - 1; i >= 0; i-- {
		if strings.Contains(f.cmds[i], "sandbox create") {
			return f.cmds[i], f.envs[i]
		}
	}
	t.Fatal("no sandbox create")
	return "", ""
}

// Env secrets go with the sandbox's create, by name on the command line and by value in the
// openshell command's environment only; never in Kevaso's state file. Once the sandbox is made
// they are forgotten, and a rotation waits for a reset, which makes the sandbox with the new value.
func TestEnvSecretsAtCreate(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := newRuntime(f, "")
	if err := r.Create(ctx, kri.Spec{ID: silo, Image: "ubuntu-24.04"}); err != nil {
		t.Fatal(err)
	}
	v1 := []kri.SecretEnv{{Secret: "db", Name: "DB_PASSWORD", Value: []byte("s3cret-one"), Version: 1}, {Secret: "ai", Name: "API_KEY", Value: []byte("sk-two"), Version: 4}}
	if pending, err := r.StageEnv(ctx, silo, v1); err != nil || pending != "" {
		t.Fatalf("staged before the create: %q %v", pending, err)
	}
	if err := r.Start(ctx, silo); err != nil {
		t.Fatal(err)
	}
	cmd, env := lastCreate(t, f)
	for _, want := range []string{"--env-from DB_PASSWORD=KEVASO_ENV_0", "--env-from API_KEY=KEVASO_ENV_1"} {
		if !strings.Contains(cmd, want) {
			t.Errorf("create %q missing %q", cmd, want)
		}
	}
	if strings.Contains(cmd, "s3cret-one") || strings.Contains(cmd, "sk-two") {
		t.Fatalf("a value on the command line: %q", cmd)
	}
	if !strings.Contains(env, "KEVASO_ENV_0=s3cret-one") || !strings.Contains(env, "KEVASO_ENV_1=sk-two") {
		t.Fatalf("the values aren't in openshell's environment: %q", env)
	}
	for p, b := range f.files {
		if strings.Contains(string(b), "s3cret-one") {
			t.Fatalf("a value written to %s", p)
		}
	}
	if _, kept := r.env[silo.UID]; kept {
		t.Fatal("the values are kept after the sandbox was made")
	}
	s, _ := r.load(silo)
	if s.Env["DB_PASSWORD"] != "db@1" || s.Env["API_KEY"] != "ai@4" {
		t.Fatalf("state.Env = %v", s.Env)
	}

	// The same values: nothing waits. A rotation: it waits, saying how to apply it.
	if pending, err := r.StageEnv(ctx, silo, v1); err != nil || pending != "" {
		t.Fatalf("unchanged: %q %v", pending, err)
	}
	v2 := []kri.SecretEnv{{Secret: "db", Name: "DB_PASSWORD", Value: []byte("s3cret-rotated"), Version: 2}, v1[1]}
	pending, err := r.StageEnv(ctx, silo, v2)
	if err != nil || !strings.Contains(pending, "DB_PASSWORD") || strings.Contains(pending, "API_KEY") || !strings.Contains(pending, "kvo reset silo") {
		t.Fatalf("rotated: %q %v", pending, err)
	}
	if _, kept := r.env[silo.UID]; kept {
		t.Fatal("values kept for a sandbox that is made already")
	}
	// A variable added or taken away waits too.
	if pending, _ := r.StageEnv(ctx, silo, v1[:1]); !strings.Contains(pending, "API_KEY") {
		t.Fatalf("a variable taken away: %q", pending)
	}
	creates := f.ran("sandbox create")
	if err := r.Stop(ctx, silo); err != nil {
		t.Fatal(err)
	}
	if err := r.Start(ctx, silo); err != nil || f.ran("sandbox create") != creates {
		t.Fatalf("a start after a stop made the sandbox again: %v", err)
	}

	// A reset makes it again with what is staged then.
	if err := r.Stop(ctx, silo); err != nil {
		t.Fatal(err)
	}
	if err := r.Reset(ctx, kri.Spec{ID: silo, Image: "ubuntu-24.04"}); err != nil {
		t.Fatal(err)
	}
	if s, _ := r.load(silo); s.Env != nil {
		t.Fatalf("after a reset, state.Env = %v", s.Env)
	}
	if _, err := r.StageEnv(ctx, silo, v2); err != nil {
		t.Fatal(err)
	}
	if err := r.Start(ctx, silo); err != nil {
		t.Fatal(err)
	}
	if _, env := lastCreate(t, f); !strings.Contains(env, "KEVASO_ENV_0=s3cret-rotated") {
		t.Fatalf("the reset's create: %q", env)
	}
	if pending, _ := r.StageEnv(ctx, silo, v2); pending != "" {
		t.Fatalf("after the reset: %q", pending)
	}
}

// What OpenShell can't take is refused, naming the variable; Stop and Delete drop what is staged.
func TestEnvSecretsRefusedAndDropped(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := newRuntime(f, "")
	if err := r.Create(ctx, kri.Spec{ID: silo, Image: "ubuntu-24.04"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StageEnv(ctx, silo, []kri.SecretEnv{{Secret: "s", Name: "A --policy /x", Value: []byte("v")}}); err == nil {
		t.Error("a name that isn't a variable name")
	}
	for name, v := range map[string][]byte{"MULTI": []byte("a\nb"), "NUL": []byte("a\x00b"), "BIG": []byte(strings.Repeat("x", maxEnvValue+1))} {
		if _, err := r.StageEnv(ctx, silo, []kri.SecretEnv{{Secret: "s", Name: name, Value: v}}); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := r.StageEnv(ctx, silo, []kri.SecretEnv{{Secret: "s", Name: "OK", Value: []byte(strings.Repeat("x", maxEnvValue))}}); err != nil {
		t.Fatalf("8 KiB exactly: %v", err)
	}
	if err := r.Stop(ctx, silo); err != nil {
		t.Fatal(err)
	}
	if _, kept := r.env[silo.UID]; kept {
		t.Fatal("kept after Stop")
	}
	if _, err := r.StageEnv(ctx, silo, []kri.SecretEnv{{Secret: "s", Name: "OK", Value: []byte("v")}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(ctx, silo); err != nil {
		t.Fatal(err)
	}
	if _, kept := r.env[silo.UID]; kept {
		t.Fatal("kept after Delete")
	}
	if _, err := r.StageEnv(ctx, silo, nil); err == nil {
		t.Fatal("staging for a silo that isn't here")
	}
}
