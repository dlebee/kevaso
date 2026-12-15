//go:build metal

package e2e

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "kevaso.com/core/api/v1"
)

// Names TestLabJuiceFSProvider creates.
const (
	labJFSProvider = "juicefs"
	labJFSClass    = "kjfs"
	labJFSSecret   = "kjfs-keys"
	labJFSNS       = "kjfs"
	labJFSSilo     = "notes"
	labJFSWeed     = "4.53"  // SeaweedFS, the bucket: checked against the digest GitHub publishes
	labJFSVersion  = "1.4.2" // the juicefs command the provider runs (what it is written for), checked the same way
	labJFSSrcPort  = "8099"  // where the system node serves the provider's binary
)

// TestLabJuiceFSProvider is the JuiceFS provider on a worktree lab (testbed/lab: sys, w1, w2),
// installed the way any provider is: a cluster admin applies a Provider naming its binary's URL
// and sha256, and kevasod on each worker fetches it, checks it and runs its sides as systemd
// units. Core holds no JuiceFS code. The system node hosts the class's backends (Postgres for
// metadata, SeaweedFS for the bucket) and serves the provider's binary over HTTP (test
// infrastructure, outside Kevaso). A StorageClass picks the provider's juicefs driver with its
// parameters and its secret; a container silo's volume on it moves from one worker to the other
// with what it wrote, and goes with the silo. Needs KEVASO_LAB_JUICEFS_PROVIDER: the provider built
// for linux/amd64 (provider-juicefs: make build). Source testbed/lab/.labs/NAME/env.sh.
func TestLabJuiceFSProvider(t *testing.T) {
	admin := labAdmin(t)
	key := os.Getenv("KEVASO_METAL_KEY")
	if key == "" {
		t.Fatal("KEVASO_METAL_KEY comes from the lab env file")
	}
	binPath := os.Getenv("KEVASO_LAB_JUICEFS_PROVIDER")
	bin, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("KEVASO_LAB_JUICEFS_PROVIDER (the provider built for linux/amd64): %v", err)
	}
	sum := sha256.Sum256(bin)
	sha := hex.EncodeToString(sum[:])
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	t.Cleanup(cancel)
	sysHost := labGetHost(t, ctx, admin, "sys")
	sys := labDial(t, ctx, sysHost, key)
	priv := sysHost.internal

	// Per-run credentials, generated here, kept in files only (never printed or in a command line).
	ak, sk, mp := labRandom(t, 10), labRandom(t, 20), labRandom(t, 18)
	out, err := sys.d.Run(ctx, labJFSBackends(priv), []byte(ak+"\n"+sk+"\n"+mp+"\n"))
	if err != nil {
		t.Fatalf("backends on sys: %v\n%s", err, labRedact(out, ak, sk, mp))
	}
	t.Log(labRedact(labLastLine(out), ak, sk, mp))
	if out, err := sys.d.Run(ctx, labServeSource(priv), bin); err != nil {
		t.Fatalf("serving the provider's binary on sys: %v\n%s", err, out)
	}
	src := "http://" + priv + ":" + labJFSSrcPort + "/kevaso-provider-juicefs-linux-amd64"
	t.Logf("sys serves the provider's binary at %s (sha256 %s)", src, sha)
	for _, w := range []string{"w1", "w2"} {
		n := labDial(t, ctx, labGetHost(t, ctx, admin, w), key)
		n.must(labJuiceFSCommand())
	}
	t.Logf("w1 and w2 have juicefs %s (the command the provider runs)", labJFSVersion)
	t.Cleanup(func() {
		if os.Getenv("KEVASO_E2E_KEEP") != "" {
			return
		}
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer ccancel()
		labForget(t, cctx, "delete", "--context", admin, "silo", labJFSSilo, "-n", labJFSNS)
		labForget(t, cctx, "delete", "--context", admin, "namespace", labJFSNS)
		labForget(t, cctx, "delete", "--context", admin, "storageclass", labJFSClass)
		labForget(t, cctx, "delete", "--context", admin, "provider", labJFSProvider)
		labForget(t, cctx, "delete", "--context", admin, "secret", labJFSSecret, "-n", v1.SystemNamespace)
		_, _ = sys.d.Run(cctx, "systemctl disable --now kvt-weed kvt-src 2>/dev/null; rm -f /etc/systemd/system/kvt-weed.service /etc/systemd/system/kvt-src.service; "+
			"systemctl daemon-reload; runuser -u postgres -- dropdb --if-exists kjfs; rm -rf /var/lib/kvt-weed /etc/kvt-jfs /srv/kvt-src", nil)
	})

	// A wrong sha256 is refused, and the Provider says so.
	labNamespace(t, ctx, admin, v1.SystemNamespace)
	provider := func(sha string) string {
		return `apiVersion: kevaso/v1
kind: Provider
metadata: { name: ` + labJFSProvider + ` }
spec:
  version: lab
  drivers: [ksi]
  config: { juicefsBinary: /usr/local/bin/kvt-juicefs-` + labJFSVersion + ` }
  nodeSide:
    runtime: process
    needs: { root: true, capabilities: [CAP_SYS_ADMIN], devices: [/dev/fuse], hostMounts: true }
    sources: [ { os: linux, arch: amd64, url: "` + src + `", sha256: "` + sha + `" } ]
  controllerSide:
    runtime: process
    placement: { on: workers }
    needs: { root: true, capabilities: [CAP_SYS_ADMIN], devices: [/dev/fuse], writePaths: [/var/lib/kevaso-provider-juicefs] }
    sources: [ { os: linux, arch: amd64, url: "` + src + `", sha256: "` + sha + `" } ]
`
	}
	labKvo(t, ctx, provider(strings.Repeat("0", 64)), "apply", "--context", admin, "-f", "-")
	labEventually(t, "the wrong sha256 refused", 5*time.Minute, func() (bool, string) {
		ds, raw := labGetDaemons(ctx, admin)
		for _, d := range ds {
			if d.Status.State == v1.HostDaemonRefused && d.Status.Reason == "ShaMismatch" && strings.Contains(d.Status.Message, "but the Provider says") {
				return true, raw
			}
		}
		return false, raw
	})
	t.Log("a Provider whose sha256 isn't its binary's: its HostDaemons are Refused (ShaMismatch), saying why")

	// The right one: both workers run the node side, one of them the controller side.
	// The control plane writes the Provider's summary as the sides come up: an apply between
	// kvo's read and its write is a conflict, applied again.
	labEventually(t, "the right sha256 applied", 2*time.Minute, func() (bool, string) {
		out, code := labKvoCode(ctx, provider(sha), "apply", "--context", admin, "-f", "-")
		return code == 0, out
	})
	labEventually(t, "the provider's sides registered", 10*time.Minute, func() (bool, string) {
		ds, raw := labGetDaemons(ctx, admin)
		node, ctl, active := map[string]bool{}, 0, 0
		for _, d := range ds {
			if d.Status.State != v1.HostDaemonRunning || d.Spec.SHA256 != sha || d.Spec.Runtime != v1.RuntimeProcess {
				continue
			}
			switch d.Spec.Side {
			case v1.SideNode:
				node[d.Spec.Host] = d.Status.Drivers["ksi.node"] == "v1"
			case v1.SideController:
				if d.Status.Drivers["ksi"] == "v1" {
					ctl++
				}
				if d.Status.Active {
					active++
				}
			}
		}
		p, _ := labGetProvider(ctx, admin)
		sum := p.Status.Nodes == v1.ProviderSideCount{Running: 2, Total: 2} && p.Status.Controllers == v1.ProviderSideCount{Running: 1, Total: 1} && p.Status.ActiveHost != ""
		return node["w1"] && node["w2"] && ctl == 1 && active == 1 && sum, raw
	})
	for _, w := range []string{"w1", "w2"} {
		labEventually(t, w+" mounts the driver", 5*time.Minute, func() (bool, string) {
			out, code := labKvoCode(ctx, "", "get", "--context", admin, "host", w, "-o", "json")
			var h v1.Host
			if code != 0 || json.Unmarshal([]byte(jsonObject(out)), &h) != nil {
				return false, out
			}
			return slices.Contains(h.Status.MountDrivers, labJFSProvider+"/juicefs"), strings.Join(h.Status.MountDrivers, ",")
		})
	}
	t.Logf("Provider %s registered; kvo get hostdaemons:\n%s", labJFSProvider, labKvo(t, ctx, "", "get", "--context", admin, "hostdaemons"))
	t.Logf("kvo get providers:\n%s", labKvo(t, ctx, "", "get", "--context", admin, "providers"))

	// The class and its secret, with kvo, as a cluster admin.
	dir := t.TempDir()
	write := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	labKvo(t, ctx, "", "create", "secret", labJFSSecret, "-n", v1.SystemNamespace, "--context", admin,
		"--from-file", "access-key="+write("ak", ak), "--from-file", "secret-key="+write("sk", sk),
		"--from-file", "meta-password="+write("mp", mp))
	labKvo(t, ctx, `apiVersion: kevaso/v1
kind: StorageClass
metadata: { name: `+labJFSClass+` }
spec:
  provider: `+labJFSProvider+`
  driver: juicefs
  reclaimPolicy: Delete   # the test deletes the silo and checks its volume goes (the default, Retain, keeps it)
  parameters:
    data:
      bucket: http://`+priv+`:8333/kjfs
      accessKey: { secretRef: { name: `+labJFSSecret+`, key: access-key } }
      secretKey: { secretRef: { name: `+labJFSSecret+`, key: secret-key } }
    metadata:
      postgres:
        url: postgres://kjfs@`+priv+`:5432/kjfs
        password: { secretRef: { name: `+labJFSSecret+`, key: meta-password } }
`, "apply", "--context", admin, "-f", "-")
	t.Logf("applied StorageClass %s (provider %s, driver juicefs, metadata on sys) and its secret in %s", labJFSClass, labJFSProvider, v1.SystemNamespace)

	// A silo writing to its volume.
	labNamespace(t, ctx, admin, labJFSNS)
	labKvo(t, ctx, `apiVersion: kevaso/v1
kind: VolumeClaim
metadata: { name: data, namespace: `+labJFSNS+` }
spec: { class: `+labJFSClass+`, size: 2Gi }
---
apiVersion: kevaso/v1
kind: Silo
metadata: { name: `+labJFSSilo+`, namespace: `+labJFSNS+` }
spec:
  runtime: docker
  container:
    image: docker.io/library/busybox:1.36
    command: ["sh", "-c", "hostname >> /data/boots; exec sleep 1000000"]
  resources: { requests: { cpu: 1, memory: 256Mi } }
  availability: { onHostLoss: Recreate }
  volumes:
    - { name: data, claim: data, mountPath: /data }
`, "apply", "--context", admin, "-f", "-")
	s := labWaitRunning(t, ctx, admin, labJFSNS, labJFSSilo, 10*time.Minute)
	first := s.Status.Host
	// The claim's Volume's handle: volumes/CLAIM-UID/CLAIM (the provider makes it from the ID).
	if len(s.Status.Volumes) != 1 || !strings.HasPrefix(s.Status.Volumes[0].Handle, "volumes/") || !strings.HasSuffix(s.Status.Volumes[0].Handle, "/data") ||
		s.Status.Volumes[0].Claim != "data" || s.Status.Volumes[0].AttachedTo != first || !s.Status.Volumes[0].Mounted {
		t.Fatalf("the silo's volume: %+v", s.Status.Volumes)
	}
	vs, _ := json.Marshal(s.Status.Volumes)
	t.Logf("Running on %s; status.volumes: %s", first, vs)
	marker := "moved-" + labRandom(t, 6)
	if out, code := labExec(ctx, admin, labJFSNS, labJFSSilo, "sh", "-c", "echo "+marker+" > /data/marker && sync"); code != 0 {
		t.Fatalf("write the marker: %s", out)
	}
	node := labDial(t, ctx, labGetHost(t, ctx, admin, first), key)
	mnt := node.must("findmnt -n -o FSTYPE,TARGET -t fuse.juicefs | grep /var/lib/kevaso/volumes/" + s.UID + "/data || true")
	if !strings.Contains(mnt, "fuse.juicefs") {
		t.Fatalf("no JuiceFS mount for the volume on %s: %q", first, mnt)
	}
	t.Logf("%s mounts it (the provider's node side): %s", first, strings.TrimSpace(mnt))

	// Moved to the other worker: same volume, what it wrote is there.
	second := map[string]string{"w1": "w2", "w2": "w1"}[first]
	labKvo(t, ctx, "", "move", "--context", admin, "silo", labJFSSilo, "-n", labJFSNS, "--to", second, "--recreate")
	labEventually(t, "running on "+second, 10*time.Minute, func() (bool, string) {
		x := labGetSilo(t, ctx, admin, labJFSNS, labJFSSilo)
		return x.Status.Host == second && x.Status.Phase == "Running" && len(x.Status.Volumes) == 1 && x.Status.Volumes[0].Mounted, x.Status.Host + " " + x.Status.Phase
	})
	got, code := labExec(ctx, admin, labJFSNS, labJFSSilo, "cat", "/data/marker", "/data/boots")
	if code != 0 || !strings.Contains(got, marker) {
		t.Fatalf("after the move, /data on %s: %q", second, got)
	}
	t.Logf("moved %s → %s; the volume kept what it had:\n%s", first, second, strings.TrimSpace(got))
	if mnt := node.must("findmnt -n -t fuse.juicefs | grep /var/lib/kevaso/volumes/" + s.UID + "/ || true"); strings.TrimSpace(mnt) != "" {
		t.Fatalf("%s still mounts it after the move: %q", first, mnt)
	}

	// The silo deleted, then its claim: the claim's Volume goes, and its folder in the file system
	// (the class's reclaimPolicy: Delete).
	labKvo(t, ctx, "", "delete", "--context", admin, "silo", labJFSSilo, "-n", labJFSNS)
	labWaitDeleted(t, ctx, admin, "silo", labJFSNS, labJFSSilo)
	labKvo(t, ctx, "", "delete", "--context", admin, "volumeclaim", "data", "-n", labJFSNS)
	labWaitDeleted(t, ctx, admin, "volumeclaim", labJFSNS, "data")
	t.Log("deleting the silo, then its claim, deleted its volume")

	// The Provider deleted: its units go from the workers.
	labKvo(t, ctx, "", "delete", "--context", admin, "storageclass", labJFSClass)
	labKvo(t, ctx, "", "delete", "--context", admin, "provider", labJFSProvider)
	labEventually(t, "the provider's units gone from "+second, 5*time.Minute, func() (bool, string) {
		out := labDial(t, ctx, labGetHost(t, ctx, admin, second), key).must("ls /etc/systemd/system/ | grep kevaso-provider- || true")
		return strings.TrimSpace(out) == "", out
	})
	labEventually(t, "the provider's HostDaemons gone", 5*time.Minute, func() (bool, string) {
		ds, raw := labGetDaemons(ctx, admin)
		return len(ds) == 0, raw
	})
	t.Log("deleting the Provider removed its units and its HostDaemons")
}

// labGetProvider is the lab's juicefs Provider, and its JSON.
func labGetProvider(ctx context.Context, admin string) (v1.Provider, string) {
	out, code := labKvoCode(ctx, "", "get", "--context", admin, "provider", labJFSProvider, "-o", "json")
	var p v1.Provider
	if code != 0 || json.Unmarshal([]byte(jsonObject(out)), &p) != nil {
		return p, out
	}
	b, _ := json.Marshal(p.Status)
	return p, string(b)
}

// labGetDaemons are the lab's juicefs HostDaemons, and their JSON.
func labGetDaemons(ctx context.Context, admin string) ([]v1.HostDaemon, string) {
	out, code := labKvoCode(ctx, "", "get", "--context", admin, "hostdaemons", "-o", "json")
	var all, ds []v1.HostDaemon
	if code != 0 || json.Unmarshal([]byte(out), &all) != nil {
		return nil, out
	}
	for _, d := range all {
		if d.Spec.Provider == labJFSProvider {
			ds = append(ds, d)
		}
	}
	return ds, out
}

// labServeSource serves stdin (the provider's binary) over HTTP on the system node's private
// address, as a provider's release server would.
func labServeSource(priv string) string {
	return `set -eu
install -d -m 755 /srv/kvt-src
cat > /srv/kvt-src/kevaso-provider-juicefs-linux-amd64
cat > /etc/systemd/system/kvt-src.service <<EOF
[Unit]
Description=the provider's binary for TestLabJuiceFSProvider
[Service]
ExecStart=/usr/bin/python3 -m http.server ` + labJFSSrcPort + ` --bind ` + priv + ` --directory /srv/kvt-src
Restart=always
EOF
systemctl daemon-reload; systemctl restart kvt-src
for i in $(seq 30); do curl -sf -o /dev/null http://` + priv + `:` + labJFSSrcPort + `/kevaso-provider-juicefs-linux-amd64 && exit 0; sleep 1; done
echo "kvt-src never answered" >&2; exit 1
`
}

// labJuiceFSCommand installs the juicefs command, pinned and checked, as /usr/local/bin/kvt-juicefs-VERSION.
func labJuiceFSCommand() string {
	return `set -eu
[ -x /usr/local/bin/kvt-juicefs-` + labJFSVersion + ` ] && exit 0
cd /tmp
python3 - > jfs.sha <<'PY'
import json, urllib.request
r = json.load(urllib.request.urlopen("https://api.github.com/repos/juicedata/juicefs/releases/tags/v` + labJFSVersion + `"))
a = [a for a in r["assets"] if a["name"] == "juicefs-` + labJFSVersion + `-linux-amd64.tar.gz"][0]
print(a["digest"].split(":", 1)[1] + "  jfs.tgz")
PY
curl -fsSL -o jfs.tgz https://github.com/juicedata/juicefs/releases/download/v` + labJFSVersion + `/juicefs-` + labJFSVersion + `-linux-amd64.tar.gz
sha256sum -c jfs.sha >/dev/null
tar -xzf jfs.tgz juicefs && install -m 0755 juicefs /usr/local/bin/kvt-juicefs-` + labJFSVersion + ` && rm -f juicefs jfs.tgz jfs.sha
command -v fusermount3 >/dev/null || command -v fusermount >/dev/null || { apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y -q fuse3 >/dev/null; }
`
}

// labJFSBackends sets up Postgres and SeaweedFS on the lab's system node, on its private address
// only. Reads the S3 access key, secret key and Postgres password from stdin.
func labJFSBackends(priv string) string {
	return `set -eu
read -r AK; read -r SK; read -r MP
S=/etc/kvt-jfs; install -d -m 700 $S; umask 077
export DEBIAN_FRONTEND=noninteractive
command -v psql >/dev/null || { apt-get update -q >/dev/null; apt-get install -y -q postgresql >/dev/null; }
PGV=$(ls /etc/postgresql); C=/etc/postgresql/$PGV/main
grep -q "kvt-jfs" $C/postgresql.conf || echo "listen_addresses = 'localhost,` + priv + `' # kvt-jfs" >> $C/postgresql.conf
grep -q "kvt-jfs" $C/pg_hba.conf || echo "host kjfs kjfs 10.77.0.0/16 scram-sha-256 # kvt-jfs" >> $C/pg_hba.conf
systemctl restart postgresql
runuser -u postgres -- psql -q -tc "SELECT 1 FROM pg_roles WHERE rolname='kjfs'" | grep -q 1 || runuser -u postgres -- psql -q -c "CREATE ROLE kjfs LOGIN"
printf "ALTER ROLE kjfs PASSWORD '%s';\n" "$MP" | runuser -u postgres -- psql -q
runuser -u postgres -- dropdb --if-exists kjfs; runuser -u postgres -- createdb -O kjfs kjfs
cd /tmp
python3 - > weed.sha <<'PY'
import json, urllib.request
r = json.load(urllib.request.urlopen("https://api.github.com/repos/seaweedfs/seaweedfs/releases/tags/` + labJFSWeed + `"))
a = [a for a in r["assets"] if a["name"] == "linux_amd64.tar.gz"][0]
print(a["digest"].split(":", 1)[1] + "  weed.tgz")
PY
curl -fsSL -o weed.tgz https://github.com/seaweedfs/seaweedfs/releases/download/` + labJFSWeed + `/linux_amd64.tar.gz
sha256sum -c weed.sha >/dev/null
tar -xzf weed.tgz weed && install -m 0755 weed /usr/local/bin/kvt-weed
AK=$AK SK=$SK python3 - > $S/s3.json <<'PY'
import json, os
print(json.dumps({"identities": [{"name": "kjfs", "credentials": [{"accessKey": os.environ["AK"], "secretKey": os.environ["SK"]}],
  "actions": ["Admin", "Read", "Write", "List", "Tagging"]}]}))
PY
printf 'user = "%s:%s"\naws-sigv4 = "aws:amz:us-east-1:s3"\n' "$AK" "$SK" > $S/curl.conf
rm -rf /var/lib/kvt-weed; mkdir -p /var/lib/kvt-weed
cat > /etc/systemd/system/kvt-weed.service <<EOF
[Unit]
Description=SeaweedFS for TestLabJuiceFSProvider
[Service]
ExecStart=/usr/local/bin/kvt-weed server -dir=/var/lib/kvt-weed -ip=` + priv + ` -ip.bind=` + priv + ` -master.volumeSizeLimitMB=256 -volume.max=40 -s3 -s3.port=8333 -s3.config=$S/s3.json
Restart=always
EOF
systemctl daemon-reload; systemctl restart kvt-weed
for i in $(seq 90); do curl -s -o /dev/null http://` + priv + `:8333/ && break; sleep 2; done
curl -sf -o /dev/null -K $S/curl.conf -X PUT http://` + priv + `:8333/kjfs
echo "postgres $PGV and seaweedfs ` + labJFSWeed + ` on ` + priv + `: ready"
`
}

func labRandom(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func labEventually(t *testing.T, what string, within time.Duration, ok func() (bool, string)) {
	t.Helper()
	deadline := time.Now().Add(within)
	last := ""
	for time.Now().Before(deadline) {
		var done bool
		if done, last = ok(); done {
			return
		}
		time.Sleep(3 * time.Second)
	}
	t.Fatalf("%s: never within %s; last: %s", what, within, last)
}

func labLastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return l[len(l)-1]
}
