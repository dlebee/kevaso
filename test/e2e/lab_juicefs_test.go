//go:build metal

package e2e

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// Names TestLabJuiceFSClass creates.
const (
	labJFSClass  = "kjfs"
	labJFSSecret = "kjfs-keys"
	labJFSNS     = "kjfs"
	labJFSSilo   = "notes"
	labJFSWeed   = "4.53" // SeaweedFS, the bucket: checked against the digest GitHub publishes
)

// TestLabJuiceFSClass is a JuiceFS StorageClass on a worktree lab (testbed/lab: sys, w1, w2), with
// nothing of JuiceFS installed by kvoadm (ADR 0013). The system node hosts the class's backends
// (Postgres for metadata, SeaweedFS for the bucket: test infrastructure, outside Kevaso). A cluster
// admin applies the class and its secret in kevaso-system with kvo; both workers fetch the pinned
// juicefs and report the class (StorageReady, status.mountClasses); a container silo's volume on
// it is a Volume object the workers' driver provisions; the silo moves from one worker to the
// other with what it wrote; deleting it deletes its Volume. Source testbed/lab/.labs/NAME/env.sh.
func TestLabJuiceFSClass(t *testing.T) {
	admin := labAdmin(t)
	key := os.Getenv("KEVASO_METAL_KEY")
	if key == "" {
		t.Fatal("KEVASO_METAL_KEY comes from the lab env file")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	t.Cleanup(cancel)
	sys := labDial(t, ctx, labGetHost(t, ctx, admin, "sys"), key)
	priv := labGetHost(t, ctx, admin, "sys").internal

	// Per-run credentials, generated here, kept in files only (never printed or in a command line).
	ak, sk, mp := labRandom(t, 10), labRandom(t, 20), labRandom(t, 18)
	out, err := sys.d.Run(ctx, labJFSBackends(priv), []byte(ak+"\n"+sk+"\n"+mp+"\n"))
	if err != nil {
		t.Fatalf("backends on sys: %v\n%s", err, labRedact(out, ak, sk, mp))
	}
	t.Log(labRedact(labLastLine(out), ak, sk, mp))
	t.Cleanup(func() {
		if os.Getenv("KEVASO_E2E_KEEP") != "" {
			return
		}
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer ccancel()
		labForget(t, cctx, "delete", "--context", admin, "silo", labJFSSilo, "-n", labJFSNS)
		labForget(t, cctx, "delete", "--context", admin, "namespace", labJFSNS)
		labForget(t, cctx, "delete", "--context", admin, "storageclass", labJFSClass)
		labForget(t, cctx, "delete", "--context", admin, "secret", labJFSSecret, "-n", v1.SystemNamespace)
		_, _ = sys.d.Run(cctx, "systemctl disable --now kvt-weed 2>/dev/null; rm -f /etc/systemd/system/kvt-weed.service; systemctl daemon-reload; "+
			"runuser -u postgres -- dropdb --if-exists kjfs; rm -rf /var/lib/kvt-weed /etc/kvt-jfs", nil)
	})

	// The class and its secret, with kvo, as a cluster admin.
	labNamespace(t, ctx, admin, v1.SystemNamespace)
	dir := t.TempDir()
	write := func(name, v string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	labKvo(t, ctx, "", "create", "secret", labJFSSecret, "-n", v1.SystemNamespace, "--context", admin,
		"--from-file", v1.JuiceFSAccessKey+"="+write("ak", ak), "--from-file", v1.JuiceFSSecretKey+"="+write("sk", sk),
		"--from-file", v1.JuiceFSMetaPassword+"="+write("mp", mp))
	labKvo(t, ctx, `apiVersion: kevaso/v1
kind: StorageClass
metadata: { name: `+labJFSClass+` }
spec:
  driver: juicefs
  juicefs:
    metadataURL: postgres://kjfs@`+priv+`:5432/kjfs
    storage: s3
    bucket: http://`+priv+`:8333/kjfs
    secretRef: { name: `+labJFSSecret+` }
`, "apply", "--context", admin, "-f", "-")
	t.Logf("applied StorageClass %s (juicefs, metadata on sys) and its secret in %s", labJFSClass, v1.SystemNamespace)

	// Both workers switch the driver on by themselves.
	for _, w := range []string{"w1", "w2"} {
		labEventually(t, w+" reports the class", 10*time.Minute, func() (bool, string) {
			out, code := labKvoCode(ctx, "", "get", "--context", admin, "host", w, "-o", "json")
			var h v1.Host
			if code != 0 || json.Unmarshal([]byte(jsonObject(out)), &h) != nil {
				return false, out
			}
			c := meta.FindCondition(h.Status.Conditions, "StorageReady")
			msg := ""
			if c != nil {
				msg = string(c.Status) + " " + c.Message
			}
			return slices.Contains(h.Status.MountClasses, labJFSClass) && c != nil && c.Status == "True", strings.Join(h.Status.MountClasses, ",") + " " + msg
		})
	}
	t.Log("w1 and w2: StorageReady True, mountClasses has " + labJFSClass)

	// A silo writing to its volume.
	labNamespace(t, ctx, admin, labJFSNS)
	labKvo(t, ctx, `apiVersion: kevaso/v1
kind: Silo
metadata: { name: `+labJFSSilo+`, namespace: `+labJFSNS+` }
spec:
  runtime: docker
  container:
    image: docker.io/library/busybox:1.36
    command: ["sh", "-c", "hostname >> /data/boots; exec sleep 1000000"]
  resources: { cpu: 1, memory: 256Mi }
  availability: { onHostLoss: Recreate }
  volumes:
    - { name: data, class: `+labJFSClass+`, size: 2Gi, mountPath: /data }
`, "apply", "--context", admin, "-f", "-")
	s := labWaitRunning(t, ctx, admin, labJFSNS, labJFSSilo, 10*time.Minute)
	first := s.Status.Host
	if len(s.Status.Volumes) != 1 || s.Status.Volumes[0].Handle != "volumes/"+s.UID+"/data" || s.Status.Volumes[0].AttachedTo != first || !s.Status.Volumes[0].Mounted {
		t.Fatalf("the silo's volume: %+v", s.Status.Volumes)
	}
	vols := labKvo(t, ctx, "", "get", "--context", admin, "volumes", "-n", labJFSNS)
	t.Logf("Running on %s; kvo get volumes:\n%s", first, vols)
	if !strings.Contains(vols, "Ready") || !strings.Contains(vols, labJFSClass) {
		t.Fatalf("kvo get volumes:\n%s", vols)
	}
	marker := "moved-" + labRandom(t, 6)
	if out, code := labExec(ctx, admin, labJFSNS, labJFSSilo, "sh", "-c", "echo "+marker+" > /data/marker && sync"); code != 0 {
		t.Fatalf("write the marker: %s", out)
	}
	node := labDial(t, ctx, labGetHost(t, ctx, admin, first), key)
	mnt := node.must("findmnt -n -o FSTYPE,TARGET -t fuse.juicefs | grep /var/lib/kevaso/volumes/" + s.UID + "/data || true")
	if !strings.Contains(mnt, "fuse.juicefs") {
		t.Fatalf("no JuiceFS mount for the volume on %s: %q", first, mnt)
	}
	t.Logf("%s mounts it: %s", first, strings.TrimSpace(mnt))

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

	// Deleted with the silo.
	labKvo(t, ctx, "", "delete", "--context", admin, "silo", labJFSSilo, "-n", labJFSNS)
	labWaitDeleted(t, ctx, admin, "silo", labJFSNS, labJFSSilo)
	if out := labKvo(t, ctx, "", "get", "--context", admin, "volumes", "-n", labJFSNS); strings.Contains(out, labJFSSilo) {
		t.Fatalf("its Volume is left:\n%s", out)
	}
	t.Log("deleting the silo deleted its Volume")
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
Description=SeaweedFS for TestLabJuiceFSClass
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
