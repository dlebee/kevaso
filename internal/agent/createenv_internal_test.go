package agent

import (
	"context"
	"errors"
	"testing"

	"kevaso.com/core/api/client"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

// createEnv is a kri.CreateEnv that records what it is given.
type createEnv struct {
	got     []kri.SecretEnv
	pending string
}

func (c *createEnv) StageEnv(_ context.Context, _ kri.ID, env []kri.SecretEnv) (string, error) {
	c.got = nil
	for _, e := range env {
		e.Value = append([]byte(nil), e.Value...)
		c.got = append(c.got, e)
	}
	return c.pending, nil
}

// A CreateEnv runtime is given only the env deliveries, with their values; with none, it is told
// so without the values being asked for; its pending note comes back as is.
func TestStageEnvGivesOnlyEnv(t *testing.T) {
	ctx := context.Background()
	s := &v1.Silo{}
	s.Namespace, s.Name, s.UID = "web3", "node", "u1"
	file := client.Delivery{Name: "tls", Key: "crt", Mode: v1.DeliverFile, Path: "/dev/shm/secrets/tls/crt", Version: 1, Value: []byte("CRT")}
	env := client.Delivery{Name: "db", Key: "pw", Mode: v1.DeliverEnv, Env: "DB_PASSWORD", Version: 3, Value: []byte("pw")}
	rest, envs := splitEnv([]client.Delivery{file, env})
	if len(rest) != 1 || rest[0].Name != "tls" || len(envs) != 1 || envs[0].Name != "db" {
		t.Fatalf("split: %v %v", rest, envs)
	}
	ce := &createEnv{pending: "environment variables DB_PASSWORD changed"}
	a := &Agent{}
	pending, err := a.stageEnvFrom(ctx, ce, s, envs, values(file, env))
	if err != nil || pending != ce.pending {
		t.Fatalf("%q %v", pending, err)
	}
	if g := ce.got; len(g) != 1 || g[0].Secret != "db" || g[0].Name != "DB_PASSWORD" || g[0].Version != 3 || string(g[0].Value) != "pw" {
		t.Fatalf("staged %+v", ce.got)
	}
	asked := func(string) (client.BrokerResponse, error) {
		return client.BrokerResponse{}, errors.New("values asked for with no env")
	}
	if _, err := a.stageEnvFrom(ctx, ce, s, nil, asked); err != nil || len(ce.got) != 0 {
		t.Fatalf("no env: %v %+v", err, ce.got)
	}
}
