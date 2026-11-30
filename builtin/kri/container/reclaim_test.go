package container

import (
	"context"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// The local class's reclaimPolicy: Retain keeps a deleted silo's engine volumes
// (DeleteKeepingVolumes); its containers, and so its own files, go either way. Delete removes the
// volumes too.
func TestDeleteKeepingVolumesLeavesTheEngineVolumes(t *testing.T) {
	for _, keep := range []bool{true, false} {
		ctx := context.Background()
		f := newFake()
		r := runtime(t, f)
		spec := kri.Spec{ID: silo, Image: "ubuntu-24.04", CPUMilli: 1000, Memory: 256 << 20, Volumes: []kri.Volume{{Name: "data", MountPath: "/data"}}}
		if err := r.Create(ctx, spec); err != nil {
			t.Fatal(err)
		}
		del := r.Delete
		if keep {
			del = r.DeleteKeepingVolumes
		}
		if err := del(ctx, silo); err != nil {
			t.Fatal(err)
		}
		if len(f.containers) != 0 {
			t.Fatalf("keep=%v: containers left: %v", keep, f.containers)
		}
		if rm := f.last("docker volume rm") != ""; rm == keep {
			t.Fatalf("keep=%v: volume rm sent: %v", keep, rm)
		}
		if st, _ := r.Status(ctx, silo); st.State != kri.Absent {
			t.Fatalf("keep=%v: state kept", keep)
		}
	}
}
