package v1

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func params(t *testing.T, js string) ClassParameters {
	t.Helper()
	var p ClassParameters
	if err := json.Unmarshal([]byte(js), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// A StorageClass's parameters are nested; a secret is never in them, only a reference to a key
// of a Secret in kevaso-system, resolved for the driver (the class's readers see the reference).
func TestClassParameters(t *testing.T) {
	p := params(t, `{"data": {"bucket": "https://objects.example.com/v", "accessKey": {"secretRef": {"name": "s3", "key": "access-key"}},
		"secretKey": {"secretRef": {"name": "s3", "key": "secret-key"}}, "cacheSizeMiB": 10240},
		"metadata": {"postgres": {"password": {"secretRef": {"name": "pg", "key": "password", "namespace": "kevaso-system"}}}},
		"list": [1, {"secretRef": {"name": "pg", "key": "password"}}]}`)
	refs, err := p.SecretRefs()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range refs {
		got = append(got, r.Path+"="+r.Name+"/"+r.Key)
	}
	if strings.Join(got, " ") != "data.accessKey=s3/access-key data.secretKey=s3/secret-key list[1]=pg/password metadata.postgres.password=pg/password" {
		t.Fatalf("refs %v", got)
	}
	reads := map[string]int{}
	out, err := p.Resolve(func(name string) (map[string][]byte, error) {
		reads[name]++
		switch name {
		case "s3":
			return map[string][]byte{"access-key": []byte("AK"), "secret-key": []byte("SK")}, nil
		case "pg":
			return map[string][]byte{"password": []byte("pw")}, nil
		}
		return nil, errors.New("not found")
	})
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Data struct {
			Bucket, AccessKey, SecretKey string
			CacheSizeMiB                 int
		}
		Metadata struct{ Postgres struct{ Password string } }
		List     []any
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatal(err)
	}
	if r.Data.AccessKey != "AK" || r.Data.SecretKey != "SK" || r.Data.CacheSizeMiB != 10240 || r.Data.Bucket == "" || r.Metadata.Postgres.Password != "pw" || r.List[1] != "pw" {
		t.Fatalf("resolved %s", out)
	}
	if reads["s3"] != 1 || reads["pg"] != 1 {
		t.Fatalf("each Secret read once: %v", reads)
	}
	// The class itself still holds only references.
	if b, _ := json.Marshal(p); strings.Contains(string(b), `"AK"`) || !strings.Contains(string(b), "secretRef") {
		t.Fatalf("the class changed: %s", b)
	}
	if out, err := ClassParameters(nil).Resolve(nil); out != nil || err != nil {
		t.Fatalf("none: %s %v", out, err)
	}

	for _, tc := range []struct{ js, want string }{
		{`{"a": {"secretRef": {"name": "s3", "key": "k"}, "b": 1}}`, "stands alone"},
		{`{"a": {"secretRef": "s3"}}`, "want {name: NAME, key: KEY}"},
		{`{"a": {"secretRef": {"name": "s3"}}}`, "secretRef.key"},
		{`{"a": {"secretRef": {"key": "k"}}}`, "secretRef.name"},
		{`{"a": {"secretRef": {"name": "S3!", "key": "k"}}}`, "secretRef.name"},
		{`{"a": {"secretRef": {"name": "s3", "key": "k", "namespace": "payments"}}}`, "kevaso-system"},
		{`{"a": {"secretRef": {"name": "s3", "key": "k", "value": "x"}}}`, "unknown"},
		{`{"secretRef": {"name": "s3", "key": "k"}}`, "can't be a parameter of its own"},
	} {
		if _, err := params(t, tc.js).SecretRefs(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", tc.js, err, tc.want)
		}
	}
	missing := params(t, `{"a": {"secretRef": {"name": "s3", "key": "nope"}}}`)
	if _, err := missing.Resolve(func(string) (map[string][]byte, error) { return map[string][]byte{"k": nil}, nil }); err == nil || !strings.Contains(err.Error(), "no key nope") {
		t.Fatalf("missing key: %v", err)
	}
}
