package ksi

import (
	"encoding/json"
	"strings"
	"testing"
)

// A driver decodes its StorageClass's parameters into its own type; a field it doesn't know is
// refused (a typo would otherwise be a default silently taken).
func TestParams(t *testing.T) {
	type data struct {
		Bucket    string `json:"bucket"`
		AccessKey string `json:"accessKey"`
	}
	var p struct {
		Data     data `json:"data"`
		Metadata struct {
			Postgres *struct{ URL string } `json:"postgres"`
		} `json:"metadata"`
	}
	raw := json.RawMessage(`{"data": {"bucket": "https://o.example.com/b", "accessKey": "AK"}, "metadata": {"postgres": {"URL": "postgres://db"}}}`)
	if err := Params(raw, &p); err != nil || p.Data.AccessKey != "AK" || p.Metadata.Postgres == nil {
		t.Fatalf("%+v %v", p, err)
	}
	if err := Params(json.RawMessage(`{"data": {"bukket": "x"}}`), &p); err == nil || !strings.Contains(err.Error(), "bukket") {
		t.Fatalf("a typo: %v", err)
	}
	var q struct{ A int }
	q.A = 7
	if err := Params(nil, &q); err != nil || q.A != 7 {
		t.Fatalf("none: %+v %v", q, err)
	}
}
