package kvo

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/apiserver"
	"kevaso.com/core/internal/clock"
	"kevaso.com/core/internal/issuer"
	"kevaso.com/core/internal/kms"
	"kevaso.com/core/internal/pki"
	"kevaso.com/core/internal/secrets"
	"kevaso.com/core/internal/store"
)

func tmOf(kind string) meta.TypeMeta { return meta.TypeMeta{APIVersion: v1.APIVersion, Kind: kind} }

// roleRig is an API server with an issuer and three callers: the admin certificate (what kvoadm
// uses), bob (signed in with kvo, bound to the cluster-admin role) and alice (signed in, no role).
type roleRig struct {
	ctx               context.Context
	admin, bob, alice *client.Client
}

func newRoleRig(t *testing.T) *roleRig {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	st := store.NewMemory(0)
	iss, err := issuer.New(ctx, st, clock.Real{}, "https://cluster.example")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA("test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := apiserver.NewWithAuth(st, clock.Real{}, &apiserver.Auth{CA: ca, Issuer: iss})
	if err != nil {
		t.Fatal(err)
	}
	key, err := kms.OpenLocal(t.TempDir() + "/k.json")
	if err != nil {
		t.Fatal(err)
	}
	srv.SetVault(&secrets.Vault{Store: st, KMS: key, Now: time.Now})
	as := func(id pki.Identity) *client.Client {
		c, stop := srv.InProcessAs(id)
		t.Cleanup(stop)
		return c
	}
	r := &roleRig{ctx: ctx,
		admin: as(pki.Identity{Type: "user", Name: "root", Role: "cluster-admin"}),
		bob:   as(pki.Identity{Type: "user", Name: "bob", Role: "user"}),
		alice: as(pki.Identity{Type: "user", Name: "alice", Role: "user"})}
	r.create(t, &v1.ClusterRoleBinding{TypeMeta: tmOf("ClusterRoleBinding"), ObjectMeta: meta.ObjectMeta{Name: "bob-admin"},
		RoleRef: v1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"}, Subjects: []v1.Subject{{Kind: "User", Name: "bob"}}})
	return r
}

func (r *roleRig) create(t *testing.T, obj meta.Object) {
	t.Helper()
	if err := r.admin.Create(r.ctx, obj); err != nil {
		t.Fatalf("%s %s: %v", obj.GetTypeMeta().Kind, obj.GetObjectMeta().Name, err)
	}
}

func (r *roleRig) host(t *testing.T, name, region, zone string) {
	t.Helper()
	r.create(t, &v1.Host{TypeMeta: tmOf("Host"), ObjectMeta: meta.ObjectMeta{Name: name},
		Spec: v1.HostSpec{InternalIP: "10.0.0.6", Region: region, Zone: zone, Components: v1.HostComponents{Worker: &v1.WorkerSpec{}}}})
}

// run is one kvo command against c, the way Run dispatches it after the client is made.
func run(ctx context.Context, c *client.Client, args ...string) (string, error) {
	o, err := parse(args[1:], func(string) string { return "" })
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	switch args[0] {
	case "label":
		err = label(ctx, c, o, &out)
	case "host":
		err = hostCommand(ctx, c, o, &out)
	case "users":
		err = usersCommand(ctx, c, o, &out)
	case "apply":
		err = apply(ctx, c, o, strings.NewReader(o.command[0]), &out)
	default:
		panic(args[0])
	}
	return out.String(), err
}

func TestParseLabels(t *testing.T) {
	set, remove, err := ParseLabels([]string{"gpu=true", "site=lan-1", "old-"})
	if err != nil || !reflect.DeepEqual(set, map[string]string{"gpu": "true", "site": "lan-1"}) || !reflect.DeepEqual(remove, []string{"old"}) {
		t.Fatalf("%v %v %v", set, remove, err)
	}
	for args, want := range map[string]string{
		"":                     "label needs KEY=VALUE to set a label, or KEY- to remove one",
		"gpu":                  "want KEY=VALUE to set a label, or KEY- to remove one",
		"-":                    "want KEY=VALUE",
		"gpu=":                 `gpu has the value ""`,
		"=true":                `key ""`,
		"a=b=c":                `a has the value "b=c"`,
		"gpu=true gpu-":        "label gpu is both set and removed",
		"kevaso.com/zone=b":    "kevaso.com/zone is Kevaso's own label: only kvoadm and Kevaso's controllers set kevaso.com/ labels, and it follows the host's zone, which kvoadm sets (kvoadm worker install --zone). Use a key of your own instead (e.g. zone=…)",
		"kevaso.com/hostname-": "kevaso.com/hostname is Kevaso's own label",
		"kevaso.com/builtin=x": "only kvoadm and Kevaso's controllers set kevaso.com/ labels, and Kevaso's controllers set it",
	} {
		if _, _, err := ParseLabels(strings.Fields(args)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", args, err, want)
		}
	}
}

// kvo label on hosts, silos, namespaces, secrets, ingress classes: set, change, remove; the
// labels it prints; what is stored. A host's kevaso.com/ labels are kept by the API.
func TestLabelEveryKind(t *testing.T) {
	r := newRoleRig(t)
	r.host(t, "hv1", "us-ord", "b")
	r.create(t, &v1.Namespace{TypeMeta: tmOf("Namespace"), ObjectMeta: meta.ObjectMeta{Name: "shop"}})
	r.create(t, &v1.Silo{TypeMeta: tmOf("Silo"), ObjectMeta: meta.ObjectMeta{Name: "web", Namespace: "shop", Labels: map[string]string{"app": "web"}},
		Spec: v1.SiloSpec{Runtime: "docker", Container: &v1.ContainerSource{Image: "nginx"}}})
	r.create(t, &v1.IngressClass{TypeMeta: tmOf("IngressClass"), ObjectMeta: meta.ObjectMeta{Name: "public"},
		Spec: v1.IngressClassSpec{Controller: v1.IngressController{Driver: "nginx", Namespace: "kevaso-system", Silo: "ingress-public"}}})

	const stay = "silos already on hv1 stay there; a waiting silo whose hostSelector matches now is placed\n"
	for _, step := range []struct{ args, want string }{
		{"label host hv1 disk=ssd gpu=true", "host/hv1 labelled disk=ssd, gpu=true\n" + stay},
		{"label host hv1 disk=nvme gpu- never-", "host/hv1 labelled disk=nvme\n" + stay},
		{"label host hv1 disk-", "host/hv1 has no labels of its own\n" + stay},
		{"label host hv1 never-", "host/hv1 has no labels of its own\n"}, // nothing to write
		{"label silo web tier=front -n shop", "silo/web labelled app=web, tier=front\n"},
		{"label silo web app- -n shop", "silo/web labelled tier=front\n"},
		{"label ns shop team=payments", "namespace/shop labelled team=payments\n"},
		{"label ingressclass public owner=platform", "ingressclass/public labelled owner=platform\n"},
	} {
		got, err := run(r.ctx, r.bob, strings.Fields(step.args)...)
		if err != nil || got != step.want {
			t.Fatalf("kvo %s: %v\n got %q\nwant %q", step.args, err, got, step.want)
		}
	}
	var h v1.Host
	if err := r.admin.Get(r.ctx, "Host", "", "hv1", &h); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{v1.LabelHostname: "hv1", v1.LabelRegion: "us-ord", v1.LabelZone: "b"}; !reflect.DeepEqual(h.Labels, want) {
		t.Fatalf("hv1's labels: %v, want %v", h.Labels, want)
	}
	if _, err := run(r.ctx, r.bob, "label", "host", "nope", "a=b"); !client.IsNotFound(err) {
		t.Fatalf("no such host: %v", err)
	}
	if _, err := run(r.ctx, r.bob, "label", "pods", "x", "a=b"); err == nil || !strings.Contains(err.Error(), "unknown kind") {
		t.Fatalf("an unknown kind: %v", err)
	}
}

// A secret's label changes and its keys stay as they were: the write carries no value.
func TestLabelSecretKeepsItsValue(t *testing.T) {
	r := newRoleRig(t)
	r.create(t, &v1.Namespace{TypeMeta: tmOf("Namespace"), ObjectMeta: meta.ObjectMeta{Name: "shop"}})
	r.create(t, &v1.Secret{TypeMeta: tmOf("Secret"), ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "shop"},
		Spec: v1.SecretSpec{Data: map[string][]byte{"password": []byte("hunter2")}}})
	var before v1.Secret
	if err := r.admin.Get(r.ctx, "Secret", "shop", "db", &before); err != nil {
		t.Fatal(err)
	}
	if got, err := run(r.ctx, r.bob, "label", "secret", "db", "team=payments", "-n", "shop"); err != nil || got != "secret/db labelled team=payments\n" {
		t.Fatalf("%q %v", got, err)
	}
	var after v1.Secret
	if err := r.admin.Get(r.ctx, "Secret", "shop", "db", &after); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(after.Status, before.Status) || after.Labels["team"] != "payments" {
		t.Fatalf("status %+v → %+v, labels %v", before.Status, after.Status, after.Labels)
	}
	var value bytes.Buffer
	if err := revealValue(r.ctx, r.admin, "Secret", "shop", "db", "password", &value); err != nil || !strings.Contains(value.String(), "hunter2") {
		t.Fatalf("the value after kvo label: %q %v", value.String(), err)
	}
}

// raceTransport makes an edit of its own right after the first GET, the way a person's
// concurrent kvo apply would land between kvo label's read and its write.
type raceTransport struct {
	base http.RoundTripper
	once sync.Once
	edit func()
}

func (rt *raceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(req)
	if err == nil && req.Method == http.MethodGet {
		rt.once.Do(rt.edit)
	}
	return resp, err
}

// An edit between kvo label's read and its write is refused, never overwritten; a status write
// in between (a host's heartbeat) is not an edit, and the label is written on the new copy.
func TestLabelRefusesAConcurrentEdit(t *testing.T) {
	r := newRoleRig(t)
	r.host(t, "hv1", "", "")
	racing := func(edit func(h *v1.Host) error) *client.Client {
		c := client.New(r.bob.BaseURL)
		hc := *r.bob.HTTP
		hc.Transport = &raceTransport{base: r.bob.HTTP.Transport, edit: func() {
			var h v1.Host
			if err := r.admin.Get(r.ctx, "Host", "", "hv1", &h); err != nil {
				t.Error(err)
				return
			}
			if err := edit(&h); err != nil {
				t.Error(err)
			}
		}}
		c.HTTP = &hc
		return c
	}
	heartbeat := racing(func(h *v1.Host) error {
		now := time.Now().UTC().Truncate(time.Second)
		h.Status.LastHeartbeat = &now
		return r.admin.UpdateStatus(r.ctx, h)
	})
	if got, err := run(r.ctx, heartbeat, "label", "host", "hv1", "disk=ssd"); err != nil || !strings.HasPrefix(got, "host/hv1 labelled disk=ssd\n") {
		t.Fatalf("a heartbeat in between: %v %q", err, got)
	}
	edit := racing(func(h *v1.Host) error {
		h.Labels["site"] = "lan"
		return r.admin.Update(r.ctx, h)
	})
	_, err := run(r.ctx, edit, "label", "host", "hv1", "gpu=true")
	if err == nil || err.Error() != "host/hv1 changed after it was read: nothing was written; run kvo label again" {
		t.Fatalf("a concurrent edit: %v", err)
	}
	var h v1.Host
	if err := r.admin.Get(r.ctx, "Host", "", "hv1", &h); err != nil || h.Labels["site"] != "lan" || h.Labels["disk"] != "ssd" || h.Labels["gpu"] != "" {
		t.Fatalf("stored: %v %v", h.Labels, err)
	}
}

// The API keeps kevaso.com/ labels on a Host whatever the write path: kvo apply of a Host, a
// plain update, a status write. A kvo user, cluster admin or not, can't add, change or remove
// one; the admin certificate can set one it doesn't derive; nobody sets a derived one to
// another value.
func TestHostSystemLabelsOnEveryWritePath(t *testing.T) {
	r := newRoleRig(t)
	r.host(t, "hv1", "us-ord", "b")
	get := func() v1.Host {
		t.Helper()
		var h v1.Host
		if err := r.admin.Get(r.ctx, "Host", "", "hv1", &h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	apply := func(c *client.Client, labels string) error {
		doc := "apiVersion: kevaso/v1\nkind: Host\nmetadata:\n  name: hv1\n" + labels +
			"spec:\n  internalIP: 10.0.0.6\n  region: us-ord\n  zone: b\n  components:\n    worker: {}\n"
		_, err := run(r.ctx, c, "apply", "-f", "-", "--", doc)
		return err
	}
	// A plain apply without labels: they stay.
	if err := apply(r.bob, ""); err != nil {
		t.Fatalf("apply without labels: %v", err)
	}
	if l := get().Labels; l[v1.LabelZone] != "b" || l[v1.LabelHostname] != "hv1" {
		t.Fatalf("after a plain apply: %v", l)
	}
	// kvo apply changing one: refused, with where it comes from.
	err := apply(r.bob, "  labels: {kevaso.com/zone: c}\n")
	if !client.IsInvalid(err) || !strings.Contains(err.Error(), "metadata.labels: kevaso.com/zone=c, but the host says b: kevaso.com/zone is Kevaso's own label: only kvoadm and Kevaso's controllers set kevaso.com/ labels, and it follows the host's zone, which kvoadm sets (kvoadm worker install --zone)") {
		t.Fatalf("apply kevaso.com/zone: c: %v", err)
	}
	// One the API doesn't derive: a kvo cluster admin is refused, the admin certificate isn't.
	err = apply(r.bob, "  labels: {kevaso.com/rack: r1}\n")
	if code := statusCode(err); code != http.StatusForbidden || !strings.Contains(err.Error(), "kevaso.com/rack is Kevaso's own label") {
		t.Fatalf("apply kevaso.com/rack by a kvo cluster admin: %v", err)
	}
	if err := apply(r.admin, "  labels: {kevaso.com/rack: r1}\n"); err != nil {
		t.Fatalf("the admin certificate: %v", err)
	}
	// A plain update that drops it keeps it; one that changes it is refused.
	h := get()
	delete(h.Labels, "kevaso.com/rack")
	h.Labels["disk"] = "ssd"
	if err := r.bob.Update(r.ctx, &h); err != nil {
		t.Fatal(err)
	}
	if l := get().Labels; l["kevaso.com/rack"] != "r1" || l["disk"] != "ssd" {
		t.Fatalf("an update that left kevaso.com/rack out: %v", l)
	}
	h = get()
	h.Labels["kevaso.com/rack"] = "r2"
	if err := r.bob.Update(r.ctx, &h); statusCode(err) != http.StatusForbidden {
		t.Fatalf("an update changing kevaso.com/rack: %v", err)
	}
	// The zone changes: its label follows, even from a copy read before.
	h = get()
	h.Spec.Zone = "c"
	if err := r.admin.Update(r.ctx, &h); err != nil {
		t.Fatal(err)
	}
	if l := get().Labels; l[v1.LabelZone] != "c" {
		t.Fatalf("zone c: %v", l)
	}
	// A status write that names a provider: kevaso.com/provider follows.
	h = get()
	h.Status.Provider = &v1.HostProvider{Name: "linode", ID: "1", Region: "us-ord"}
	if err := r.admin.UpdateStatus(r.ctx, &h); err != nil {
		t.Fatal(err)
	}
	if l := get().Labels; l[v1.LabelProvider] != "linode" {
		t.Fatalf("after the provider's status: %v", l)
	}
	// A create can't bring one either.
	err = r.bob.Create(r.ctx, &v1.Host{TypeMeta: tmOf("Host"), ObjectMeta: meta.ObjectMeta{Name: "hv2", Labels: map[string]string{"kevaso.com/gpu": "x"}},
		Spec: v1.HostSpec{InternalIP: "10.0.0.7"}})
	if statusCode(err) != http.StatusForbidden {
		t.Fatalf("a create with kevaso.com/gpu: %v", err)
	}
}

func statusCode(err error) int {
	var e *client.Error
	if !errors.As(err, &e) {
		return 0
	}
	return e.Code
}

// kvo host, users and label are gated by role: a person signed in without one is refused by
// the API, and one bound to cluster-admin may.
func TestHostAndUsersCommandsByRole(t *testing.T) {
	r := newRoleRig(t)
	r.host(t, "hv1", "", "")
	for _, args := range [][]string{
		{"host", "list"},
		{"host", "drain", "hv1"},
		{"host", "uncordon", "hv1"},
		{"label", "host", "hv1", "disk=ssd"},
		{"users", "list"},
		{"users", "invite", "carol"},
		{"users", "disable", "bob"},
	} {
		if _, err := run(r.ctx, r.alice, args...); statusCode(err) != http.StatusForbidden {
			t.Errorf("alice: kvo %s: %v, want 403", strings.Join(args, " "), err)
		}
	}
	if _, err := ingressInstallAs(r, r.alice); statusCode(err) != http.StatusForbidden {
		t.Errorf("alice: kvo ingress install: %v, want 403", err)
	}

	out, err := run(r.ctx, r.bob, "host", "drain", "hv1")
	if err != nil || !strings.Contains(out, "→ hv1 is cordoned: no new silos land on it") {
		t.Fatalf("bob drains hv1: %v\n%s", err, out)
	}
	if out, err = run(r.ctx, r.bob, "host", "list"); err != nil || !strings.Contains(out, "hv1") || !strings.Contains(out, "cordoned") {
		t.Fatalf("host list: %v\n%s", err, out)
	}
	if out, err = run(r.ctx, r.bob, "host", "uncordon", "hv1"); err != nil || out != "→ hv1 is schedulable again\n" {
		t.Fatalf("uncordon: %v %q", err, out)
	}
	if out, err = run(r.ctx, r.bob, "users", "invite", "carol"); err != nil || !strings.Contains(out, "kvo login") {
		t.Fatalf("users invite: %v\n%s", err, out)
	}
	if out, err = run(r.ctx, r.bob, "users", "list"); err != nil || !strings.HasPrefix(out, "NAME") {
		t.Fatalf("users list: %v\n%s", err, out)
	}
	if out, err = ingressInstallAs(r, r.bob); err != nil || !strings.Contains(out, "→ IngressClass public") {
		t.Fatalf("bob: kvo ingress install: %v\n%s", err, out)
	}
	for args, want := range map[string]string{
		"host":           "host list | host drain NAME | host uncordon NAME",
		"host label hv1": "kvo label host NAME KEY=VALUE",
		"host remove x":  "the rest of host acts on the machine and is kvoadm host",
		"users resign":   "kvoadm users resign",
		"users invite":   "users invite needs NAME",
	} {
		if _, err := run(r.ctx, r.bob, strings.Fields(args)...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("kvo %s: %v, want %q", args, err, want)
		}
	}
}

func ingressInstallAs(r *roleRig, c *client.Client) (string, error) {
	var out bytes.Buffer
	err := ingressInstall(r.ctx, c, []string{"install"}, &out)
	return out.String(), err
}

// What stays kvoadm's is gone from kvo: restore status and settle; invite is kvo users invite.
func TestKvoadmOnlyCommandsAreGone(t *testing.T) {
	t.Setenv("KVO_SERVER", "http://127.0.0.1:1")
	for _, args := range [][]string{{"restore", "status"}, {"restore", "settle", "db", "--to", "hv1"}, {"invite", "bob"}} {
		var errb bytes.Buffer
		if code := Run(t.Context(), args, nil, &bytes.Buffer{}, &errb); code != 1 || errb.String() != `kvo: unknown command "`+args[0]+"\"\n" {
			t.Errorf("kvo %s: exit %d %q", strings.Join(args, " "), code, errb.String())
		}
	}
}

// kevaso.com/ is the system's on every kind: kvo label refuses it before any write, and the API
// refuses it from a kvo user (even one bound to cluster-admin) through kvo apply, on a silo, a
// secret, a namespace and a host; the admin certificate may.
func TestReservedPrefixOnEveryKind(t *testing.T) {
	r := newRoleRig(t)
	r.host(t, "hv1", "", "")
	r.create(t, &v1.Namespace{TypeMeta: tmOf("Namespace"), ObjectMeta: meta.ObjectMeta{Name: "shop"}})
	docs := map[string]string{
		"silo":      "apiVersion: kevaso/v1\nkind: Silo\nmetadata: { name: web, namespace: shop, labels: { kevaso.com/x: y } }\nspec: { runtime: docker, container: { image: nginx } }\n",
		"secret":    "apiVersion: kevaso/v1\nkind: Secret\nmetadata: { name: s, namespace: shop, labels: { kevaso.com/x: y } }\nspec: {}\n",
		"namespace": "apiVersion: kevaso/v1\nkind: Namespace\nmetadata: { name: other, labels: { kevaso.com/x: y } }\n",
		"host":      "apiVersion: kevaso/v1\nkind: Host\nmetadata: { name: hv9, labels: { kevaso.com/x: y } }\nspec: { internalIP: 10.0.0.9 }\n",
	}
	for kind, doc := range docs {
		_, err := run(r.ctx, r.bob, "apply", "-f", "-", "--", doc)
		if statusCode(err) != http.StatusForbidden || !strings.Contains(err.Error(), "metadata.labels: kevaso.com/x is Kevaso's own label: only kvoadm and Kevaso's controllers set kevaso.com/ labels") {
			t.Errorf("kvo apply of a %s with kevaso.com/x: %v", kind, err)
		}
		if _, err := run(r.ctx, r.alice, "apply", "-f", "-", "--", doc); statusCode(err) != http.StatusForbidden {
			t.Errorf("alice: kvo apply of a %s: %v", kind, err)
		}
	}
	// The same objects without it, then kvo label: refused before it writes, for every kind.
	for _, args := range [][]string{
		{"label", "ns", "shop", "kevaso.com/x=y"},
		{"label", "host", "hv1", "kevaso.com/zone-"},
		{"label", "silo", "web", "kevaso.com/protected=true", "-n", "shop"},
		{"label", "secret", "s", "kevaso.com/default-pull=true", "-n", "shop"},
	} {
		if _, err := run(r.ctx, r.admin, args...); err == nil || !strings.Contains(err.Error(), "is Kevaso's own label") {
			t.Errorf("kvo %s: %v", strings.Join(args, " "), err)
		}
	}
	// The admin certificate (kvoadm, and kvoadm kvo apply) may.
	if _, err := run(r.ctx, r.admin, "apply", "-f", "-", "--", docs["namespace"]); err != nil {
		t.Fatalf("the admin certificate: %v", err)
	}
	// A plain apply that leaves it out keeps it; a kvo user changing it is refused.
	if _, err := run(r.ctx, r.bob, "apply", "-f", "-", "--", "apiVersion: kevaso/v1\nkind: Namespace\nmetadata: { name: other, labels: { team: a } }\n"); err != nil {
		t.Fatalf("an apply leaving kevaso.com/x out: %v", err)
	}
	var ns v1.Namespace
	if err := r.admin.Get(r.ctx, "Namespace", "", "other", &ns); err != nil || ns.Labels["kevaso.com/x"] != "y" || ns.Labels["team"] != "a" {
		t.Fatalf("other's labels: %v %v", ns.Labels, err)
	}
	if _, err := run(r.ctx, r.bob, "apply", "-f", "-", "--", "apiVersion: kevaso/v1\nkind: Namespace\nmetadata: { name: other, labels: { kevaso.com/x: z } }\n"); statusCode(err) != http.StatusForbidden {
		t.Fatalf("changing kevaso.com/x: %v", err)
	}
}

// What used to be labels people set are fields: kvo protect writes spec.protected, and an
// ingress class finds its controller silo by spec.controller, not by a label on the silo.
func TestUserSetLabelsAreFields(t *testing.T) {
	r := newRoleRig(t)
	r.create(t, &v1.Namespace{TypeMeta: tmOf("Namespace"), ObjectMeta: meta.ObjectMeta{Name: "shop"}})
	o, _ := parse([]string{"silo", "web", "-n", "shop"}, func(string) string { return "" })
	if _, err := run(r.ctx, r.bob, "apply", "-f", "-", "--", "apiVersion: kevaso/v1\nkind: Silo\nmetadata: { name: web, namespace: shop }\nspec: { runtime: docker, container: { image: nginx } }\n"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := protect(r.ctx, r.bob, o, &out); err != nil || out.String() != "silo/web: protected (scale-in never removes it)\n" {
		t.Fatalf("kvo protect: %v %q", err, out.String())
	}
	var s v1.Silo
	if err := r.admin.Get(r.ctx, "Silo", "shop", "web", &s); err != nil || !s.Spec.Protected || len(s.Labels) != 0 {
		t.Fatalf("web: protected %v labels %v %v", s.Spec.Protected, s.Labels, err)
	}
	var d bytes.Buffer
	if err := describeObject(&d, &s); err != nil || !strings.Contains(d.String(), "Protected:") {
		t.Fatalf("describe:\n%s", d.String())
	}
	o.sets.off = true
	if err := protect(r.ctx, r.bob, o, &out); err != nil {
		t.Fatal(err)
	}
	s = v1.Silo{}
	if err := r.admin.Get(r.ctx, "Silo", "shop", "web", &s); err != nil || s.Spec.Protected {
		t.Fatalf("after --off: %v %v", s.Spec.Protected, err)
	}
	// kvo ingress install: the class names its silo; the silo carries no label.
	if _, err := ingressInstallAs(r, r.bob); err != nil {
		t.Fatal(err)
	}
	var class v1.IngressClass
	var silo v1.Silo
	if err := r.admin.Get(r.ctx, "IngressClass", "", "public", &class); err != nil {
		t.Fatal(err)
	}
	if err := r.admin.Get(r.ctx, "Silo", class.Spec.Controller.Namespace, class.Spec.Controller.Silo, &silo); err != nil || !class.Spec.Controller.Runs(&silo) || len(silo.Labels) != 0 {
		t.Fatalf("the class's controller silo: %v labels %v", err, silo.Labels)
	}
}

// kvo describe silo names the secret its pull uses, and where it comes from.
func TestDescribeSaysWhichPullSecret(t *testing.T) {
	reg := func(name, server string) *v1.Secret {
		return &v1.Secret{ObjectMeta: meta.ObjectMeta{Name: name}, Spec: v1.SecretSpec{Type: v1.SecretRegistry, Server: server}}
	}
	env := &netEnv{secrets: []*v1.Secret{reg("ghcr-a", "ghcr.io"), reg("ghcr-b", "ghcr.io"), reg("hub", "docker.io")},
		accounts: []*v1.ServiceAccount{{ObjectMeta: meta.ObjectMeta{Name: "builder"}, ImagePullSecrets: []string{"ghcr-b", "hub"}}}}
	silo := func(image, account string, own ...string) *v1.Silo {
		s := &v1.Silo{Spec: v1.SiloSpec{Runtime: "docker", ServiceAccount: account, Container: &v1.ContainerSource{Image: image}}}
		if len(own) > 0 {
			s.Spec.Container.Pull = &v1.ImagePull{Secrets: own}
		}
		return s
	}
	for _, c := range []struct {
		s    *v1.Silo
		env  *netEnv
		want string
	}{
		{silo("ghcr.io/x:1", "builder", "ghcr-a"), env, "ghcr-a for ghcr.io (from its own container.pull.secrets)"},
		{silo("ghcr.io/x:1", "builder"), env, "ghcr-b for ghcr.io (from service account builder's imagePullSecrets)"},
		{silo("nginx:1.27", "builder"), env, "hub for docker.io (from service account builder's imagePullSecrets)"},
		{silo("quay.io/x:1", "builder", "ghcr-a"), env, "none for quay.io: pulled without credentials"},
		{silo("ghcr.io/x:1", ""), env, "none for ghcr.io: pulled without credentials"},
		{silo("ghcr.io/x:1", "builder", "ghcr-a"), nil, "the first for ghcr.io of: ghcr-a (couldn't read them)"},
	} {
		if got := PullSecretLine(c.s, c.env); got != c.want {
			t.Errorf("%s %s %v: %q, want %q", c.s.Spec.From(), c.s.Spec.ServiceAccount, c.s.Spec.Pull(), got, c.want)
		}
	}
}
