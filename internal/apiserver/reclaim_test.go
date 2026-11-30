package apiserver_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/store"
)

// The built-in local class may have an object, to set its reclaim policy and nothing else; a
// class's policy is Retain unless it says Delete (the owner: Retain keeps a volume's data where it
// lives).
func TestALocalStorageClassSetsOnlyItsReclaimPolicy(t *testing.T) {
	ctx := context.Background()
	srv, err := apiserver.New(store.NewMemory(0), clock.Real{})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c := client.New(ts.URL)
	local := &v1.StorageClass{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "StorageClass"}, ObjectMeta: meta.ObjectMeta{Name: v1.VolumeLocal},
		Spec: v1.StorageClassSpec{ReclaimPolicy: v1.ReclaimDelete}}
	if err := c.Create(ctx, local); err != nil {
		t.Fatalf("local with only a reclaim policy: %v", err)
	}
	var got v1.StorageClass
	if err := c.Get(ctx, "StorageClass", "", v1.VolumeLocal, &got); err != nil {
		t.Fatal(err)
	}
	if got.Reclaim() != v1.ReclaimDelete {
		t.Fatalf("local's policy: %q", got.Reclaim())
	}
	var none *v1.StorageClass
	if none.Reclaim() != v1.ReclaimRetain || (&v1.StorageClass{}).Reclaim() != v1.ReclaimRetain {
		t.Fatal("a class with no policy (or no object) isn't Retain")
	}
}
