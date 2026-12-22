package kvo

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// kvo describe silo says, for each secret entry, the key it names (or every key) and where it
// lands: one file or a folder, the variable (or PREFIX + KEY for each key), the endpoint path.
func TestDescribeSiloSecrets(t *testing.T) {
	ref := func(key string) v1.EnvVarSource {
		return v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "db", Key: key}}
	}
	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: "app", Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "docker", ServiceAccount: "app",
			Env:     []v1.EnvVar{{Name: "PGPASSWORD", ValueFrom: ref("password")}},
			EnvFrom: []v1.EnvFromSource{{SecretRef: &v1.SecretReference{Name: "db-main"}, Prefix: "DB_"}},
			Secrets: []v1.SiloSecret{
				{Name: "db", Key: "password", Deliver: v1.DeliverFile},
				{Name: "db", Deliver: v1.DeliverFile},
				{Name: "db", Deliver: v1.DeliverFile, Path: "/run/db"},
				{Name: "seed", Key: "value", Deliver: v1.DeliverOnce},
				{Name: "db", Key: "password"},
				{Name: "db", Deliver: v1.DeliverBroker, Approval: &v1.ApprovalRule{Required: true}},
				{Name: "signer", Deliver: v1.DeliverSign},
			}}}
	var b bytes.Buffer
	if err := describeObject(&b, s); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"db (key password): env PGPASSWORD ",
		"db-main (every key): env DB_KEY for each key ",
		"db (key password): file: /run/secrets/db/password (tmpfs",
		"db (every key): file: /run/secrets/db/ (a folder, a file per key)",
		"db (every key): file: /run/db/ (a folder, a file per key)",
		"seed (key value): once: /run/secrets/seed/value (tmpfs, written by the host at each start, removed after its first read)",
		"db (key password): broker: the silo fetches it when needed (curl -fsS -H 'Kevaso-Local: 1' http://169.254.42.1/v1/secrets/db/password)",
		"db (every key): broker: the silo fetches it when needed (curl -fsS -H 'Kevaso-Local: 1' http://169.254.42.1/v1/secrets/db/KEY or /v1/secrets/db/* for every key); each use waits for a person's yes",
		"signer: sign: the silo asks for signatures; the key never leaves Kevaso",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// A silo's egress, as describe says it: anything (no policy), only the union, or nothing.
func TestEgressLine(t *testing.T) {
	for _, c := range []struct {
		eg   v1.SiloEgress
		want string
	}{
		{v1.SiloEgress{}, "anything outside the cluster (no egress policy selects it)"},
		{v1.SiloEgress{Restricted: true, Policies: []string{"closed"}}, "nothing outside the cluster (egress policy closed)"},
		{v1.SiloEgress{Restricted: true, Policies: []string{"a", "b"}, Rules: []v1.EgressRule{{To: "api.github.com"}, {To: "10.0.0.0/8"}}}, "only api.github.com, 10.0.0.0/8 (egress policy a, b)"},
	} {
		if got := egressLine(c.eg); got != c.want {
			t.Errorf("%+v: %q, want %q", c.eg, got, c.want)
		}
	}
}

// A secret's keys are listed by name, whatever they are: no "one value".
func TestDescribeSecretKeys(t *testing.T) {
	now := time.Now()
	for keys, want := range map[string]string{"token": "token", "password,username": "password, username"} {
		s := &v1.Secret{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Secret"}, ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "dev"},
			Status: v1.SecretStatus{Version: 1, UpdatedAt: &now, Keys: strings.Split(keys, ",")}}
		var b bytes.Buffer
		if err := describeObject(&b, s); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "Keys:") || !strings.Contains(b.String(), want) || strings.Contains(b.String(), "one value") {
			t.Errorf("keys %s: %s", keys, b.String())
		}
	}
}

// On OpenShell, describe names the sandbox endpoint for broker and proxy, and a rotated env secret
// waiting for a reset is shown on a line of its own.
func TestDescribeOpenShellSiloSecrets(t *testing.T) {
	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: "agent", Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "openshell",
			Env: []v1.EnvVar{{Name: "DB", ValueFrom: v1.EnvVarSource{SecretKeyRef: &v1.SecretKeySelector{Name: "db", Key: "pw"}}}},
			Secrets: []v1.SiloSecret{
				{Name: "db", Key: "pw"},
				{Name: "ai", Key: "t", Deliver: v1.DeliverProxy, To: &v1.InjectTarget{Host: "api.example.com"}},
			}},
		Status: v1.SiloStatus{Conditions: []meta.Condition{{Type: "SecretsDelivered", Status: meta.ConditionTrue, Reason: v1.ReasonEnvResetPending,
			Message: "environment variables DB changed; the sandbox keeps the values it was made with until a reset (kvo reset silo) makes it again"}}}}
	var b bytes.Buffer
	if err := describeObject(&b, s); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		`db (key pw): broker: the silo fetches it when needed (curl -fsS -H 'Kevaso-Local: 1' -H "Kevaso-Token: $KEVASO_TOKEN" https://10.66.0.1:15443/v1/secrets/db/pw)`,
		"ai (key t): proxy: requests to https://10.66.0.1:15443/proxy/api.example.com/PATH (header Kevaso-Token: $KEVASO_TOKEN)",
		"Pending:",
		"kvo reset silo agent -n dev",
		v1.ReasonEnvResetPending,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// On OpenShell, describe names the sandbox endpoint for panes; on other runtimes, the local endpoint.
func TestDescribeSiloPanes(t *testing.T) {
	s := &v1.Silo{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Silo"}, ObjectMeta: meta.ObjectMeta{Name: "agent", Namespace: "dev"},
		Spec: v1.SiloSpec{Runtime: "openshell", Panes: &v1.PaneConfig{Allow: []string{"status"}}}}
	var b bytes.Buffer
	if err := describeObject(&b, s); err != nil {
		t.Fatal(err)
	}
	want := `the silo pushes them (curl -fsS -H 'Kevaso-Local: 1' -H "Kevaso-Token: $KEVASO_TOKEN" -H 'Content-Type: application/json' --data-binary @FILE https://10.66.0.1:15443/v1/panes)`
	if !strings.Contains(b.String(), want) {
		t.Errorf("missing %q in:\n%s", want, b.String())
	}
	s.Spec.Runtime = "cloud-hypervisor"
	b.Reset()
	if err := describeObject(&b, s); err != nil {
		t.Fatal(err)
	}
	want = `the silo pushes them (curl -fsS -H 'Kevaso-Local: 1' -H 'Content-Type: application/json' --data-binary @FILE http://169.254.42.1/v1/panes)`
	if !strings.Contains(b.String(), want) {
		t.Errorf("missing %q in:\n%s", want, b.String())
	}
}

// A host's firewall: off as its spec says; on, with what its agent said.
func TestDescribeHostFirewall(t *testing.T) {
	h := &v1.Host{}
	if got := hostFirewall(h); got != "on (not reported yet)" {
		t.Fatal(got)
	}
	meta.SetCondition(&h.Status.Conditions, meta.Condition{Type: v1.ConditionHostFirewall, Status: meta.ConditionFalse, Reason: "Conflict", Message: "ufw is active"}, time.Now())
	if got := hostFirewall(h); got != "on, not applied: Conflict: ufw is active" {
		t.Fatal(got)
	}
	h.Spec.Firewall = &v1.HostFirewall{Allow: []v1.FirewallAllow{{Port: "9100", Protocol: "tcp", From: []string{"10.0.0.0/8"}}}, Trust: []string{"eth1"}}
	if got := hostFirewall(h); !strings.HasSuffix(got, "; allows 9100/tcp from 10.0.0.0/8; trusts eth1") {
		t.Fatal(got)
	}
	h.Spec.Firewall = &v1.HostFirewall{Mode: v1.FirewallOff}
	if got := hostFirewall(h); !strings.HasPrefix(got, "off (spec.firewall.mode: off)") || !strings.Contains(got, "never recommended") {
		t.Fatal(got)
	}
}
