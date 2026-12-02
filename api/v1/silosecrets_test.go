package v1

import (
	"strings"
	"testing"
)

func TestSiloSecretShapes(t *testing.T) {
	all := SiloSecret{Name: "tls", Deliver: DeliverFile, Path: "/run/secrets/tls"}
	one := SiloSecret{Name: "seed", Key: "value", Deliver: DeliverOnce}
	if all.FilePath("crt") != "/run/secrets/tls/crt" || one.FilePath("value") != "/run/secrets/seed/value" {
		t.Fatalf("paths %s %s", all.FilePath("crt"), one.FilePath("value"))
	}
	if got := all.Keys([]string{"crt", "key"}); len(got) != 2 {
		t.Fatalf("no key is every key: %v", got)
	}
	if got := one.Keys([]string{"other"}); got != nil {
		t.Fatalf("a key the secret lacks: %v", got)
	}
	if (SiloSecret{Name: "x"}).Delivery() != DeliverBroker || !all.Gives("anything") || one.Gives("other") {
		t.Fatal("defaults")
	}
	if EnvFromName("DB_", "pass-word.v2") != "DB_PASS_WORD_V2" || EnvFromName("", "token") != "TOKEN" {
		t.Fatal("envFrom names")
	}
	sp := SiloSpec{
		Env:     []EnvVar{{Name: "DB_PASS", ValueFrom: EnvVarSource{SecretKeyRef: &SecretKeySelector{Name: "db", Key: "password"}}}},
		EnvFrom: []EnvFromSource{{SecretRef: &SecretReference{Name: "db"}, Prefix: "DB_"}},
		Secrets: []SiloSecret{all, one, {Name: "signer", Deliver: DeliverSign}},
	}
	uses := sp.SecretUses()
	if len(uses["db"]) != 2 || uses["db"][0] != (SecretUse{DeliverEnv, "password"}) || uses["db"][1] != (SecretUse{DeliverEnv, ""}) ||
		uses["signer"][0].Mode != DeliverSign || strings.Join(sp.SecretNames(), ",") != "db,seed,signer,tls" {
		t.Fatalf("uses %v names %v", uses, sp.SecretNames())
	}
	if p := sp.SecretProblems(); len(p) != 0 {
		t.Fatalf("a good spec: %v", p)
	}
	if !sp.UsesSecrets() || (&SiloSpec{}).UsesSecrets() {
		t.Fatal("UsesSecrets")
	}
}
