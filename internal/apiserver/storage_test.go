package apiserver_test

import (
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

func jfsClass(name, secret string) *v1.StorageClass {
	return &v1.StorageClass{TypeMeta: tmeta("StorageClass"), ObjectMeta: meta.ObjectMeta{Name: name}, Spec: v1.StorageClassSpec{Driver: v1.StorageDriverJuiceFS,
		JuiceFS: &v1.JuiceFSClass{MetadataURL: "postgres://jfs@10.0.0.9:5432/jfs", Bucket: "https://s3.example.test/b", SecretRef: v1.ClassSecretRef{Name: secret}}}}
}

func blockClass(name string) *v1.StorageClass {
	return &v1.StorageClass{TypeMeta: tmeta("StorageClass"), ObjectMeta: meta.ObjectMeta{Name: name}, Spec: v1.StorageClassSpec{Driver: v1.StorageDriverBlock,
		Block: &v1.BlockClass{Provisioner: "linode", DevicePrefix: "/dev/disk/by-id/scsi-0Linode_Volume_"}}}
}

func TestStorageClassValidation(t *testing.T) {
	e := setupAuth(t)
	if err := e.admin.Create(e.ctx, jfsClass("shared", "jfs-keys")); err != nil {
		t.Fatal(err)
	}
	if err := e.admin.Create(e.ctx, blockClass("linode-block")); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		c    *v1.StorageClass
		want string
	}{
		"local": {jfsClass("local", "k"), "local is the built-in class"},
		"password in URL": {func() *v1.StorageClass {
			c := jfsClass("p", "k")
			c.Spec.JuiceFS.MetadataURL = "redis://:hunter2@10.0.0.9:6379/1"
			return c
		}(), "has a password in it"},
		"no secret":        {jfsClass("s", ""), "secretRef.name"},
		"both drivers":     {func() *v1.StorageClass { c := jfsClass("b", "k"); c.Spec.Block = blockClass("x").Spec.Block; return c }(), "settings of its driver alone"},
		"device elsewhere": {func() *v1.StorageClass { c := blockClass("d"); c.Spec.Block.DevicePrefix = "/dev/sd"; return c }(), "under /dev/disk/by-id/"},
		"bad topology":     {func() *v1.StorageClass { c := blockClass("t"); c.Spec.Block.Topology = "planet"; return c }(), "block.topology"},
	} {
		if err := e.admin.Create(e.ctx, tc.c); code(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want 422 saying %q", name, err, tc.want)
		}
	}
	var c v1.StorageClass
	if err := e.admin.Get(e.ctx, "StorageClass", "", "shared", &c); err != nil {
		t.Fatal(err)
	}
	c.Spec.JuiceFS.Bucket = "https://s3.example.test/other"
	if err := e.admin.Update(e.ctx, &c); code(err) != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), "can't change") {
		t.Errorf("moving a class to another bucket: %v", err)
	}
}

// A worker reads the secret a JuiceFS class names, and no other secret of kevaso-system; it writes
// the status of a JuiceFS class's volumes, never a block class's; nobody but the control plane
// writes a Volume itself.
func TestStorageAccess(t *testing.T) {
	e := setupAuthWithVault(t)
	for _, n := range []string{v1.SystemNamespace, "dev"} {
		if err := e.admin.Create(e.ctx, ns(n)); err != nil {
			t.Fatal(err)
		}
	}
	no := false
	for _, name := range []string{"jfs-keys", "linode"} {
		sec := &v1.Secret{TypeMeta: tmeta("Secret"), ObjectMeta: meta.ObjectMeta{Name: name, Namespace: v1.SystemNamespace},
			Spec: v1.SecretSpec{Data: map[string][]byte{"access-key": []byte("ak-" + name)}}}
		if name == "jfs-keys" {
			sec.Spec.ValueReadable = &no // write-only: nobody reads it back, the driver still uses it
		}
		if err := e.admin.Create(e.ctx, sec); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.admin.Create(e.ctx, jfsClass("shared", "jfs-keys")); err != nil {
		t.Fatal(err)
	}
	if err := e.admin.Create(e.ctx, blockClass("linode-block")); err != nil {
		t.Fatal(err)
	}
	w := enrollHost(t, e, "w1", "worker")
	value := func(name string) (client.SecretValue, error) {
		var v client.SecretValue
		err := w.Call(e.ctx, http.MethodGet, "/apis/kevaso/v1/namespaces/"+v1.SystemNamespace+"/secrets/"+name+"/value?key=*", nil, &v)
		return v, err
	}
	if v, err := value("jfs-keys"); err != nil || string(v.Data["access-key"]) != "ak-jfs-keys" {
		t.Fatalf("a JuiceFS class's secret (write-only, still the driver's): %v %+v", err, v)
	}
	if _, err := value("linode"); code(err) != http.StatusForbidden {
		t.Fatalf("another secret of kevaso-system: want 403, got %v", err)
	}
	if _, err := w.List(e.ctx, "StorageClass", ""); err != nil {
		t.Fatalf("a worker lists classes: %v", err)
	}

	for _, class := range []string{"shared", "linode-block"} {
		vo := &v1.VolumeObject{TypeMeta: tmeta("Volume"), ObjectMeta: meta.ObjectMeta{Name: class + "-v", Namespace: "dev"},
			Spec: v1.VolumeObjectSpec{Class: class, ID: "u1/" + class, Silo: "db", Name: "data", SizeBytes: 1 << 30}}
		if err := e.admin.Create(e.ctx, vo); err != nil { // the admin socket stands for the control plane here
			t.Fatal(err)
		}
		var got v1.VolumeObject
		if err := w.Get(e.ctx, "Volume", "dev", vo.Name, &got); err != nil {
			t.Fatalf("a worker reads Volumes: %v", err)
		}
		got.Status = v1.VolumeObjectStatus{Handle: "volumes/u1/x", Phase: v1.VolumeReady}
		err := w.UpdateStatus(e.ctx, &got)
		switch class {
		case "shared":
			if err != nil {
				t.Fatalf("the JuiceFS driver writes its volume's status: %v", err)
			}
		default:
			if code(err) != http.StatusForbidden {
				t.Fatalf("a worker writing a block volume's status: want 403, got %v", err)
			}
		}
		got.Spec.SizeBytes = 2 << 30
		if err := w.Update(e.ctx, &got); err == nil {
			t.Fatal("a worker changed a Volume's spec")
		}
	}

	// A cluster admin over TLS (a person) can't make or delete one: volumes follow silos.
	cred, err := e.admin.IssueUserCert(e.ctx, "ada")
	if err != nil {
		t.Fatal(err)
	}
	ada := e.tlsClient(t, &cred)
	vo := &v1.VolumeObject{TypeMeta: tmeta("Volume"), ObjectMeta: meta.ObjectMeta{Name: "mine", Namespace: "dev"},
		Spec: v1.VolumeObjectSpec{Class: "shared", ID: "u9/x", Silo: "s", Name: "x", SizeBytes: 1 << 30}}
	if err := ada.Create(e.ctx, vo); code(err) != http.StatusMethodNotAllowed || !strings.Contains(err.Error(), "control plane's") {
		t.Fatalf("a person making a Volume: %v", err)
	}
	if err := ada.Delete(e.ctx, "Volume", "dev", "shared-v"); code(err) != http.StatusMethodNotAllowed {
		t.Fatalf("a person deleting a Volume: %v", err)
	}
}
