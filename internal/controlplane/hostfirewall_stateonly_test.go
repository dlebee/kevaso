package controlplane

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
)

// A db-only node's firewall writes its HostFirewall condition straight into the store (it has no
// API), only when it changed, keeping what else the Host says.
func TestStoreHostCondition(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory(0)
	h := &v1.Host{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "Host"}, ObjectMeta: meta.ObjectMeta{Name: "db-4"}}
	h.Status.Conditions = []meta.Condition{{Type: "Ready", Status: meta.ConditionTrue, Reason: "StoreMemberUp"}}
	data, _ := json.Marshal(h)
	key := store.Key{Kind: "Host", Name: "db-4"}
	if _, err := st.Create(ctx, key, data); err != nil {
		t.Fatal(err)
	}
	cfg := Config{HostName: "db-4", Clock: clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))}
	c := meta.Condition{Type: v1.ConditionHostFirewall, Status: meta.ConditionTrue, Reason: "Applied", Message: "on"}
	if err := storeHostCondition(ctx, st, cfg, c); err != nil {
		t.Fatal(err)
	}
	o, _ := st.Get(ctx, key)
	rev := o.Revision
	obj, _, err := v1.Decode(o.Data)
	if err != nil {
		t.Fatal(err)
	}
	got := obj.(*v1.Host)
	if fc := meta.FindCondition(got.Status.Conditions, v1.ConditionHostFirewall); fc == nil || fc.Reason != "Applied" {
		t.Errorf("no HostFirewall Applied: %+v", got.Status.Conditions)
	}
	if fc := meta.FindCondition(got.Status.Conditions, "Ready"); fc == nil || fc.Reason != "StoreMemberUp" {
		t.Errorf("Ready lost: %+v", got.Status.Conditions)
	}
	if err := storeHostCondition(ctx, st, cfg, c); err != nil {
		t.Fatal(err)
	}
	if o, _ := st.Get(ctx, key); o.Revision != rev {
		t.Error("the same condition was written again")
	}
	hs, err := storeHosts(ctx, st)
	if err != nil || len(hs) != 1 || hs[0].Name != "db-4" {
		t.Errorf("storeHosts: %v %v", hs, err)
	}
}
