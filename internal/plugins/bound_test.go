package plugins

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/ksi"
)

// seen is a Conn that records the parameters each storage call got.
type seen struct {
	Conn
	params []json.RawMessage
}

func (s *seen) EnsureVolume(_ context.Context, v ksi.Volume) (ksi.VolumeStatus, error) {
	s.params = append(s.params, v.Parameters)
	return ksi.VolumeStatus{Handle: "h"}, nil
}

func (s *seen) MountVolume(_ context.Context, m ksi.NodeMount) error {
	s.params = append(s.params, m.Parameters)
	return nil
}

// A driver gets its class's parameters with each secretRef replaced by the key's value, read at
// each call (a rotated secret reaches the next one); the class keeps only the references.
func TestBoundResolvesSecretRefs(t *testing.T) {
	class := v1.ClassParameters{"data": map[string]any{"bucket": "https://o.example.com/b",
		"accessKey": map[string]any{"secretRef": map[string]any{"name": "s3", "key": "access-key"}}}}
	value := "AK1"
	r := &Registry{StorageClasses: func() []*v1.StorageClass { return nil },
		Secret: func(_ context.Context, name string) (map[string][]byte, error) {
			if name != "s3" {
				return nil, errors.New("no such secret")
			}
			return map[string][]byte{"access-key": []byte(value)}, nil
		}}
	c := &seen{}
	b := r.bind(c, Driver{Provider: "juicefs", Driver: "juicefs", Parameters: class})
	if _, err := b.EnsureVolume(context.Background(), ksi.Volume{ID: "u/v"}); err != nil {
		t.Fatal(err)
	}
	value = "AK2"
	if err := b.MountVolume(context.Background(), ksi.NodeMount{}); err != nil {
		t.Fatal(err)
	}
	if string(c.params[0]) != `{"data":{"accessKey":"AK1","bucket":"https://o.example.com/b"}}` || !strings.Contains(string(c.params[1]), `"AK2"`) {
		t.Fatalf("parameters %s", c.params)
	}
	if b, _ := json.Marshal(class); !strings.Contains(string(b), "secretRef") {
		t.Fatalf("the class changed: %s", b)
	}
	gone := r.bind(c, Driver{Driver: "juicefs", Parameters: v1.ClassParameters{"k": map[string]any{"secretRef": map[string]any{"name": "nope", "key": "k"}}}})
	if _, err := gone.EnsureVolume(context.Background(), ksi.Volume{}); err == nil || !strings.Contains(err.Error(), "parameters.k: secret nope") {
		t.Fatalf("a missing secret: %v", err)
	}
}
