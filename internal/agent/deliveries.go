package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"path"
	"sort"
	"strings"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/kri"
)

// File and env deliveries, written by the host (design §8.2, §8.5, ADR 0009): the agent writes a
// silo's file and env secrets into it through its runtime's exec, before its init steps and again
// whenever what it receives changes, and removes what's no longer delivered. Nothing is installed
// in the silo: the scripts are POSIX sh, and the values travel on exec's stdin (never argv, never a
// file on the host). A secret is only ever written onto tmpfs (or ramfs): a microVM's /run is a
// tmpfs.
//
// A runtime that delivers them from the host itself (kri.HostSecrets: docker and podman, whose
// files come from a tmpfs of the host's mounted read-only and whose variables are the container's
// environment) gets them through SetSecrets instead, before the silo starts and whenever they
// change: nothing is exec'd into the silo, and its image needs no shell.

// SecretFileMode is a delivered secret file's mode, its folder's 0755 (as Kubernetes does): an
// image that runs as a user other than root reads its service account's token and its file
// secrets, and a VM's login shell of any user sources its env secrets (EnvFile). A container's
// are in its own tmpfs (0700 on the host, root's), reached only through its mounts; a VM's are
// in its own /run.
const SecretFileMode = 0o444

// Where env deliveries go and what was written, inside the silo.
const (
	EnvFile       = "/run/kevaso/secrets.env"
	DeliveredFile = "/run/kevaso/delivered"
	EnvProfile    = "/etc/profile.d/kevaso-secrets.sh"
)

// The scripts run as root in the silo. R and M only exist for tests (a folder standing in for the
// silo's root, and its mount table); in a silo they're empty and /proc/mounts. A macOS guest has
// no /proc/mounts: its table is made from hdiutil's, a RAM disk's type "ramfs" (the only kind of
// volume there whose contents never reach a disk), anything else's "disk".
const scriptEnv = `R=${KEVASO_TEST_ROOT:-}; M=${KEVASO_TEST_MOUNTS:-/proc/mounts}
if [ ! -r "$M" ] && command -v hdiutil >/dev/null 2>&1; then
  M=$(mktemp -t kevaso-mounts); trap 'rm -f "$M"' EXIT
  hdiutil info | awk '/^image-path/ {ram = ($3 ~ /^ram:/)} /^\/dev\/disk/ && NF >= 2 && $NF ~ /^\// {print $1, $NF, (ram ? "ramfs" : "disk")}' > "$M"
fi
`

// ramdiskScript makes a macOS silo's secrets root (v1.TartRoot): a RAM disk ($2 sectors of 512
// bytes) mounted at $1, unless one is there already. Anything else mounted there is refused.
// It runs as the guest's own user (tart exec's), who can attach a RAM disk and owns the volume.
const ramdiskScript = `set -e
r=$1
if hdiutil info | awk -v r="$r" '/^image-path/ {ram = ($3 ~ /^ram:/)} ram && $NF == r {f = 1} END {exit !f}'; then exit 0; fi
if mount | grep -q " on $r ("; then echo "kevaso: $r is mounted and isn't a RAM disk: no secret is written there" >&2; exit 4; fi
dev=$(hdiutil attach -nomount "ram://$2" | awk 'NR == 1 {print $1}')
[ -n "$dev" ] || { echo "kevaso: no RAM disk" >&2; exit 4; }
if ! diskutil erasevolume HFS+ "${r##*/}" "$dev" >/dev/null; then hdiutil detach "$dev" >/dev/null 2>&1 || true; exit 4; fi
[ -d "$r" ] || { echo "kevaso: the RAM disk isn't at $r" >&2; hdiutil detach "$dev" >/dev/null 2>&1 || true; exit 4; }
chmod 0755 "$r"
`

// ramdiskSectors is a macOS silo's RAM disk size: 32 MiB in 512-byte sectors (memory only as it's
// used).
const ramdiskSectors = "65536"

// fsTypeFn prints the filesystem type of the folder $1 (from the mount table: the longest mount
// point above it).
const fsTypeFn = `fstype() {
  best=; t=
  while read -r _ mp ty _; do
    case "$1/" in
      "$mp"/*) [ ${#mp} -gt ${#best} ] && { best=$mp; t=$ty; } ;;
    esac
    [ "$mp" = / ] && [ -z "$best" ] && t=$ty
  done < "$M"
  printf '%s' "$t"
}
`

// writeScript writes stdin to $1 with mode $2, atomically; $3 = secret refuses anything but
// tmpfs (and anything outside /run).
const writeScript = scriptEnv + fsTypeFn + `set -e
p=$1; d=${p%/*}
if [ "$3" = secret ]; then
  case "$p" in /run/*) ;; *) echo "kevaso: $p isn't under /run" >&2; exit 3 ;; esac
  # a secret that was one file and is now a folder of keys, or the other way round
  if [ -f "$R$d" ] && [ ! -L "$R$d" ]; then rm -f -- "$R$d"; fi
  if [ -d "$R$p" ] && [ ! -L "$R$p" ]; then rm -rf -- "$R$p"; fi
  (umask 022; mkdir -p "$R$d"); chmod 0755 "$R$d"
  t=$(fstype "$d")
  case "$t" in tmpfs|ramfs) ;; *) echo "kevaso: $d is on ${t:-an unknown filesystem}, not tmpfs: no secret is written there" >&2; exit 4 ;; esac
else
  (umask 022; mkdir -p "$R$d")
fi
umask 077
cat > "$R$p.kvo-tmp"
chmod "$2" "$R$p.kvo-tmp"
mv -f "$R$p.kvo-tmp" "$R$p"
`

// OnceDir holds, in the silo, a marker for each read-once file given since the silo started, read
// or not. /run is a tmpfs, so a restart clears them and the next delivery gives each file again.
const OnceDir = "/run/kevaso/once"

// onceScript gives the silo a read-once file at $1 (deliver: once), with no helper of Kevaso's in
// the image: a FIFO at the path, and a detached shell of the host's that holds the value (read
// from stdin into a tmpfs file it opens and unlinks at once, so no path leads to it) and writes it
// to the first reader, then removes the path. A reader sees the value, then end of file; a second
// reader finds nothing. Given since the silo started (its marker in OnceDir): nothing is done, so
// a rotation or another secret changing gives it no second time. $2 is the marker's name.
// A FIFO is not a regular file: a reader that only reads (cat, open and read to the end) gets
// the value; one that checks for a regular file or its size first does not.
const onceScript = scriptEnv + fsTypeFn + `set -e
p=$1; d=${p%/*}; m=$R` + OnceDir + `/$2
[ -e "$m" ] && exit 0
case "$p" in /run/*) ;; *) echo "kevaso: $p isn't under /run" >&2; exit 3 ;; esac
(umask 022; mkdir -p "$R$d" "${m%/*}"); chmod 0755 "$R$d"
t=$(fstype "$d")
case "$t" in tmpfs|ramfs) ;; *) echo "kevaso: $d is on ${t:-an unknown filesystem}, not tmpfs: no secret is written there" >&2; exit 4 ;; esac
umask 077
v="$R$p.kvo-once"
cat > "$v"
exec 3<"$v"
rm -f -- "$v" "$R$p"
mkfifo -m 0644 "$R$p" # its writer (the host) writes, any user of the silo reads
serve='cat <&3 > "$1"; rm -f -- "$1"'
if command -v setsid >/dev/null 2>&1; then
  setsid sh -c "$serve" sh "$R$p" </dev/null >/dev/null 2>&1 &
else
  nohup sh -c "$serve" sh "$R$p" </dev/null >/dev/null 2>&1 &
fi
: > "$m"
`

// cleanScript removes what an earlier pass wrote and this one didn't ($@: what it wrote), then
// records the new list. Only paths under /run are ever removed; without env deliveries, the
// profile script goes too.
const cleanScript = scriptEnv + `set -e
list=$R` + DeliveredFile + `
if [ -f "$list" ]; then
  while IFS= read -r p; do
    keep=0
    for n in "$@"; do [ "$p" = "$n" ] && keep=1; done
    case "$p" in /run/*)
      if [ $keep = 0 ] && [ ! -d "$R$p" ]; then
        # a read-once file no longer delivered and still unread: its server is given an end
        # (a read of its own, to nothing), so no process keeps the value
        o="$R` + OnceDir + `/$(printf '%s' "$p" | tr '/' '_')"
        if [ -p "$R$p" ] && [ -f "$o" ]; then
          cat "$R$p" > /dev/null 2>&1 & dr=$!
          sleep 1; kill "$dr" 2>/dev/null || true
        fi
        rm -f -- "$o"
        rm -f -- "$R$p"
      fi ;;
    esac
  done < "$list"
fi
env=0
for n in "$@"; do [ "$n" = ` + EnvFile + ` ] && env=1; done
[ $env = 1 ] || rm -f "$R` + EnvProfile + `"
mkdir -p "${list%/*}"
: > "$list.kvo-tmp"
for n in "$@"; do printf '%s\n' "$n" >> "$list.kvo-tmp"; done
chmod 0600 "$list.kvo-tmp"
mv -f "$list.kvo-tmp" "$list"
`

// caScript puts the silo's intercept CAs (on stdin, PEM, one or two while one rotates; nothing: none
// now; never an argument, which tart exec would take for an option)
// in a VM's trust store, and its hash ($2) in a marker, once per bundle: each CA a file of its own
// (those of the bundle before are removed first). It prints "env-only" when the image has no
// trust-store tooling: only the environment variables point at a bundle with them.
const caScript = scriptEnv + `set -e
m=$R/etc/kevaso/intercept-ca.sha256
[ "$(cat "$m" 2>/dev/null)" = "$1" ] && exit 0
mkdir -p "$R/etc/kevaso"
cat > "$R/etc/kevaso/intercept-ca.crt"
split() { # $1: the folder to put kevaso-intercept-N.crt in
  rm -f "$R$1"/kevaso-intercept-*.crt
  [ -s "$R/etc/kevaso/intercept-ca.crt" ] || return 0
  awk -v d="$R$1" '/BEGIN CERTIFICATE/{n++} n{print > (d "/kevaso-intercept-" n ".crt")}' "$R/etc/kevaso/intercept-ca.crt"
}
how=store
if [ "$(uname -s)" = Darwin ] && command -v security >/dev/null 2>&1; then
  # a macOS guest: the System keychain, which SecureTransport (curl, URLSession) trusts; the CAs
  # of the bundle before are deleted first (by SHA-1). Tools that read a file get a bundle.
  kc=/Library/Keychains/System.keychain
  added=$R/etc/kevaso/intercept-ca.added
  if [ -f "$added" ]; then
    while IFS= read -r h; do [ -n "$h" ] && security delete-certificate -Z "$h" "$kc" >/dev/null 2>&1 || true; done < "$added"
  fi
  : > "$added"
  mkdir -p "$R/etc/kevaso/ca.d"
  split /etc/kevaso/ca.d
  for f in "$R"/etc/kevaso/ca.d/kevaso-intercept-*.crt; do
    [ -f "$f" ] || continue
    security add-trusted-cert -d -r trustRoot -k "$kc" "$f"
    openssl x509 -noout -fingerprint -sha1 -in "$f" | sed 's/.*=//; s/://g' >> "$added"
  done
  bundle=/etc/kevaso/ca-bundle.crt
  { cat "$R/etc/ssl/cert.pem"; echo; cat "$R/etc/kevaso/intercept-ca.crt"; } > "$R$bundle.kvo-tmp"
  mv -f "$R$bundle.kvo-tmp" "$R$bundle"
elif command -v update-ca-certificates >/dev/null 2>&1; then
  mkdir -p "$R/usr/local/share/ca-certificates"
  split /usr/local/share/ca-certificates
  update-ca-certificates --fresh >/dev/null 2>&1
  bundle=/etc/ssl/certs/ca-certificates.crt
elif command -v update-ca-trust >/dev/null 2>&1; then
  mkdir -p "$R/etc/pki/ca-trust/source/anchors"
  split /etc/pki/ca-trust/source/anchors
  update-ca-trust extract
  bundle=/etc/pki/tls/certs/ca-bundle.crt
else
  how=env-only
  bundle=/etc/kevaso/ca-bundle.crt
  : > "$R$bundle.kvo-tmp"
  for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
    [ -f "$R$f" ] && { cat "$R$f" >> "$R$bundle.kvo-tmp"; echo >> "$R$bundle.kvo-tmp"; break; }
  done
  cat "$R/etc/kevaso/intercept-ca.crt" >> "$R$bundle.kvo-tmp"
  mv -f "$R$bundle.kvo-tmp" "$R$bundle"
fi
e=$R/etc/environment
touch "$e"
grep -v -e '^NODE_EXTRA_CA_CERTS=' -e '^REQUESTS_CA_BUNDLE=' -e '^SSL_CERT_FILE=' -e '^CURL_CA_BUNDLE=' "$e" > "$e.kvo-tmp" || true
if [ -s "$R/etc/kevaso/intercept-ca.crt" ]; then
  printf 'NODE_EXTRA_CA_CERTS=/etc/kevaso/intercept-ca.crt\nREQUESTS_CA_BUNDLE=%s\nSSL_CERT_FILE=%s\nCURL_CA_BUNDLE=%s\n' "$bundle" "$bundle" "$bundle" >> "$e.kvo-tmp"
fi
mv -f "$e.kvo-tmp" "$e"
printf '%s' "$1" > "$m"
[ "$how" = store ] || echo env-only
`

// delivered is what the agent last wrote into a silo (this run): its deliveries' key.
type delivered struct {
	key  string
	note string // what the condition said
}

// deliveriesKey names a set of deliveries (names, modes, places, versions).
func deliveriesKey(ds []client.Delivery) string {
	h := sha256.New()
	for _, d := range ds {
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00", d.Name, d.Key, d.Mode, d.Path, d.Env, d.Version)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// forRoot is a script, or one of the paths above, for silos whose tmpfs is root (v1.TmpfsRoot):
// /run as written, or /dev/shm on an OpenShell sandbox, which the agent writes as its own user.
func forRoot(script, root string) string {
	if root == "" || root == "/run" {
		return script
	}
	return strings.ReplaceAll(script, "/run", root)
}

// onceMarker is the name of a read-once file's marker in OnceDir: its path, / as _.
func onceMarker(p string) string { return strings.ReplaceAll(p, "/", "_") }

// envFileText is the env file: KEY='value' lines, sorted, shell-quoted.
func envFileText(env map[string][]byte) []byte {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	for _, k := range keys {
		b.WriteString(k + "='" + strings.ReplaceAll(string(env[k]), "'", `'\''`) + "'\n")
	}
	return b.Bytes()
}

// envHookScript makes the login shells of a macOS guest's user (zsh, bash) source the env file $1,
// with one line in each profile (the line only: the values stay on the RAM disk).
const envHookScript = `set -e
line="[ -r $1 ] && { set -a; . $1; set +a; } # Kevaso: secrets delivered as environment variables"
for f in "$HOME/.zprofile" "$HOME/.bash_profile"; do
  grep -qF "$line" "$f" 2>/dev/null || printf '%s\n' "$line" >> "$f"
done
`

const envProfileText = "# Kevaso: secrets delivered as environment variables (root only)\n[ -r " + EnvFile + " ] && { set -a; . " + EnvFile + "; set +a; }\n"

// execAsRoot is execIn, through sudo -n when the runtime's exec isn't root (a macOS guest: tart
// exec runs as its user, who may sudo without a password).
func execAsRoot(ctx context.Context, rt kri.Runtime, id kri.ID, sudo bool, stdin []byte, script string, args ...string) (string, error) {
	if !sudo {
		return execIn(ctx, rt, id, stdin, script, args...)
	}
	var out bytes.Buffer
	code, err := rt.Exec(ctx, id, kri.ExecRequest{Command: append([]string{"sudo", "-n", "sh", "-c", script, "sh"}, args...),
		Stdin: bytes.NewReader(stdin), Stdout: &out, Stderr: &out})
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("exit %d: %s", code, strings.TrimSpace(tail(out.String(), 300)))
	}
	return strings.TrimSpace(out.String()), nil
}

// execIn runs a script in the silo, with stdin, and says what went wrong.
func execIn(ctx context.Context, rt kri.Runtime, id kri.ID, stdin []byte, script string, args ...string) (string, error) {
	var out bytes.Buffer
	code, err := rt.Exec(ctx, id, kri.ExecRequest{Command: append([]string{"sh", "-c", script, "sh"}, args...),
		Stdin: bytes.NewReader(stdin), Stdout: &out, Stderr: &out})
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("exit %d: %s", code, strings.TrimSpace(tail(out.String(), 300)))
	}
	return strings.TrimSpace(out.String()), nil
}

// deliver writes the silo's file, once and env deliveries when they changed since this agent last wrote them, and says how it went in SecretsDelivered.
func (a *Agent) deliver(ctx context.Context, rt kri.Runtime, s *v1.Silo) error {
	last, had := a.delivered.Load(s.UID)
	id := idOf(s)
	hs, hostSecrets := rt.(kri.HostSecrets)
	if !v1.HostWrites(s) && !had && !hostSecrets {
		// Nothing for it, and nothing written by this run: but an earlier run may have written what
		// was taken away while kevasod was down. Looked at once per run.
		if _, checked := a.leftovers.LoadOrStore(s.UID, struct{}{}); checked || !a.hasDeliveries(ctx, rt, id, v1.TmpfsRoot(s.Spec.Runtime)) {
			return nil
		}
		a.log("silo %s/%s has secrets an earlier run delivered and it no longer receives: removing them", s.Namespace, s.Name)
		// Nothing is delivered: no need to ask the control plane, only to remove what's listed.
		note, err := a.writeDeliveries(ctx, rt, id, v1.TmpfsRoot(s.Spec.Runtime), nil, nil)
		if err != nil {
			a.leftovers.Delete(s.UID) // looked at again next time
			a.log("silo %s/%s: removing secrets no longer delivered: %v", s.Namespace, s.Name, err)
			return nil
		}
		if findCond(s.Status.Conditions, "SecretsDelivered") == nil {
			return nil
		}
		return a.setStatus(ctx, s, func(st *v1.SiloStatus) {
			setCond(st, "SecretsDelivered", meta.ConditionTrue, "Delivered", note, s.Generation, a.now())
		})
	}
	if hostSecrets {
		return a.deliverFromHost(ctx, hs, s, false)
	}
	ask := a.asker(ctx, s)
	list, err := ask(client.OpDeliveries)
	if err != nil {
		return fmt.Errorf("deliveries: %w", err)
	}
	ca, err := a.interceptCA(s)
	if err != nil {
		return fmt.Errorf("intercept CA: %w", err)
	}
	key := deliveriesKey(list.Deliveries) + caHash(ca)
	if had && last.(delivered).key == key {
		// Unchanged, unless the silo rebooted behind our back (/run is a tmpfs: it'd be empty).
		if code, err := rt.Exec(ctx, id, kri.ExecRequest{Command: []string{"test", "-f", forRoot(DeliveredFile, v1.TmpfsRoot(s.Spec.Runtime))}}); err != nil || code == 0 {
			return err
		}
		a.log("silo %s/%s lost its secrets (rebooted?): writing them again", s.Namespace, s.Name)
	}
	written, envs := list.Deliveries, []client.Delivery(nil)
	ce, createEnv := rt.(kri.CreateEnv)
	if createEnv { // its env secrets went with its create: the rest is written in
		written, envs = splitEnv(list.Deliveries)
	}
	note, werr := a.writeDeliveries(ctx, rt, id, v1.TmpfsRoot(s.Spec.Runtime), written, ask)
	reason := "Delivered"
	if werr == nil && createEnv {
		var pending string
		if pending, werr = a.stageEnvFrom(ctx, ce, s, envs, ask); werr == nil {
			note += fmt.Sprintf("; %d environment variables (set when the sandbox was made)", len(envs))
			if pending != "" {
				note, reason = note+"; "+pending, v1.ReasonEnvResetPending
			}
		}
	}
	if werr == nil && (len(ca) > 0 || had) {
		var how string
		if how, werr = execAsRoot(ctx, rt, id, s.Spec.Runtime == v1.RuntimeTart, ca, caScript, caHash(ca)); werr != nil {
			werr = fmt.Errorf("the intercept CA in the trust store: %w", werr)
		} else if len(ca) > 0 && how == "env-only" {
			note += "; intercept CA trusted through environment variables only (no update-ca-certificates or update-ca-trust in the image)"
		} else if len(ca) > 0 {
			note += "; intercept CA trusted"
		}
	}
	cond, msg := meta.ConditionTrue, note
	if werr != nil {
		cond, reason, msg = meta.ConditionFalse, "DeliveryFailed", werr.Error()
	}
	if err := a.setStatus(ctx, s, func(st *v1.SiloStatus) {
		setCond(st, "SecretsDelivered", cond, reason, msg, s.Generation, a.now())
	}); err != nil {
		return err
	}
	if werr != nil {
		return werr
	}
	a.remember(s.UID, key, note, len(list.Deliveries) > 0 || len(ca) > 0)
	return nil
}

// splitEnv separates env deliveries from the rest.
func splitEnv(ds []client.Delivery) (rest, env []client.Delivery) {
	for _, d := range ds {
		if d.Mode == v1.DeliverEnv {
			env = append(env, d)
		} else {
			rest = append(rest, d)
		}
	}
	return rest, env
}

// stageEnv gives a CreateEnv runtime the silo's env secrets, for its next create; pending says
// which wait for a reset of a sandbox made already.
func (a *Agent) stageEnv(ctx context.Context, ce kri.CreateEnv, s *v1.Silo) (string, error) {
	var envs []client.Delivery
	ask := a.asker(ctx, s)
	if v1.HostWrites(s) {
		list, err := ask(client.OpDeliveries)
		if err != nil {
			return "", fmt.Errorf("deliveries: %w", err)
		}
		_, envs = splitEnv(list.Deliveries)
	}
	return a.stageEnvFrom(ctx, ce, s, envs, ask)
}

// stageEnvFrom is stageEnv with the env deliveries known: their values are asked for only when
// there are some.
func (a *Agent) stageEnvFrom(ctx context.Context, ce kri.CreateEnv, s *v1.Silo, envs []client.Delivery, ask func(string) (client.BrokerResponse, error)) (string, error) {
	var env []kri.SecretEnv
	if len(envs) > 0 {
		vals, err := ask(client.OpDeliveryValues)
		if err != nil {
			return "", fmt.Errorf("deliveries: %w", err)
		}
		defer func() {
			for _, d := range vals.Deliveries {
				clear(d.Value)
			}
		}()
		for _, d := range vals.Deliveries {
			if d.Mode == v1.DeliverEnv {
				env = append(env, kri.SecretEnv{Secret: d.Name, Name: d.Env, Value: d.Value, Version: d.Version})
			}
		}
	}
	return ce.StageEnv(ctx, idOf(s), env)
}

// interceptCA is what the silo must trust for its intercept entries (deliver: intercept): its own
// CAs, made or rotated as needed; nil when it intercepts nothing (its CAs are forgotten then).
func (a *Agent) interceptCA(s *v1.Silo) ([]byte, error) {
	if a.InterceptCA == nil {
		return nil, nil
	}
	return a.InterceptCA(s.UID, s.Spec.InterceptHosts())
}

// caHash names a CA bundle ("" for none).
func caHash(ca []byte) string {
	if len(ca) == 0 {
		return ""
	}
	sum := sha256.Sum256(ca)
	return hex.EncodeToString(sum[:])
}

// remember records what was delivered to a silo; with nothing (all removed), nothing is kept, so
// a silo that receives nothing isn't asked about again.
func (a *Agent) remember(uid, key, note string, any bool) {
	if !any {
		a.delivered.Delete(uid)
		a.leftovers.Store(uid, struct{}{})
		return
	}
	a.delivered.Store(uid, delivered{key: key, note: note})
}

// hasDeliveries reports whether the silo holds a list of deliveries an earlier run wrote.
func (a *Agent) hasDeliveries(ctx context.Context, rt kri.Runtime, id kri.ID, root string) bool {
	code, err := rt.Exec(ctx, id, kri.ExecRequest{Command: []string{"sh", "-c", scriptEnv + `test -s "$R` + forRoot(DeliveredFile, root) + `"`}})
	return err == nil && code == 0
}

// asker asks the control plane for the silo's deliveries (op: OpDeliveries, OpDeliveryValues).
func (a *Agent) asker(ctx context.Context, s *v1.Silo) func(op string) (client.BrokerResponse, error) {
	return func(op string) (client.BrokerResponse, error) {
		var resp client.BrokerResponse
		if err := a.Client.Call(ctx, http.MethodPost, client.PathAgentBroker, client.AgentBrokerRequest{
			Namespace: s.Namespace, Name: s.Name, UID: s.UID, Host: a.HostName, Request: client.BrokerRequest{Op: op}}, &resp); err != nil {
			return resp, err
		}
		if resp.Error != "" {
			return resp, fmt.Errorf("%s", resp.Error)
		}
		return resp, nil
	}
}

// EnvInEngineNote is what SecretsDelivered adds for env secrets on a container runtime: the
// engine holds their values (ADR 0009 addendum).
const EnvInEngineNote = "environment variables are in the engine's container config: anyone with the host's docker or podman sees their values (inspect)"

// EnvOutsideEngineNote is what it adds when they go through Kevaso's OCI runtime instead.
const EnvOutsideEngineNote = "environment variables set by Kevaso's OCI runtime as the container starts: not in the engine's config, inspect or its disk"

// deliverFromHost gives a HostSecrets runtime the silo's file and env deliveries: always before it
// starts (its values went with its last stop), and while it runs when they changed since.
func (a *Agent) deliverFromHost(ctx context.Context, hs kri.HostSecrets, s *v1.Silo, starting bool) error {
	last, had := a.delivered.Load(s.UID)
	var ds []client.Delivery
	ask := a.asker(ctx, s)
	if v1.HostWrites(s) || had {
		list, err := ask(client.OpDeliveries)
		if err != nil {
			return fmt.Errorf("deliveries: %w", err)
		}
		ds = list.Deliveries
	}
	ca, err := a.interceptCA(s)
	if err != nil {
		return fmt.Errorf("intercept CA: %w", err)
	}
	key := deliveriesKey(ds) + caHash(ca)
	if !starting && !had && len(ds) == 0 && len(ca) == 0 {
		// What an earlier run set may have been taken away while kevasod was down: set nothing,
		// once per run.
		if _, checked := a.leftovers.LoadOrStore(s.UID, struct{}{}); checked {
			return nil
		}
	}
	if !starting && had && last.(delivered).key == key {
		return nil
	}
	note, werr := a.setHostSecrets(ctx, hs, s, ds, ca, ask)
	cond, reason, msg := meta.ConditionTrue, "Delivered", note
	if werr != nil {
		cond, reason, msg = meta.ConditionFalse, "DeliveryFailed", werr.Error()
	}
	if len(ds) > 0 || len(ca) > 0 || werr != nil || findCond(s.Status.Conditions, "SecretsDelivered") != nil {
		if err := a.setStatus(ctx, s, func(st *v1.SiloStatus) {
			setCond(st, "SecretsDelivered", cond, reason, msg, s.Generation, a.now())
		}); err != nil {
			return err
		}
	}
	if werr != nil {
		return werr
	}
	a.remember(s.UID, key, note, len(ds) > 0 || len(ca) > 0)
	return nil
}

// setHostSecrets fetches the values and hands them to the runtime; note is the condition's message.
func (a *Agent) setHostSecrets(ctx context.Context, hs kri.HostSecrets, s *v1.Silo, ds []client.Delivery, ca []byte, ask func(string) (client.BrokerResponse, error)) (string, error) {
	sec := kri.Secrets{TrustCAs: ca}
	if len(ds) > 0 {
		vals, err := ask(client.OpDeliveryValues)
		if err != nil {
			return "", fmt.Errorf("deliveries: %w", err)
		}
		defer func() {
			for _, d := range vals.Deliveries {
				clear(d.Value)
			}
		}()
		for _, d := range vals.Deliveries {
			switch d.Mode {
			case v1.DeliverFile, v1.DeliverOnce:
				sec.Files = append(sec.Files, kri.SecretFile{Secret: d.Name, Path: path.Clean(d.Path), Mode: SecretFileMode, Value: d.Value, Version: d.Version, Once: d.Mode == v1.DeliverOnce})
			case v1.DeliverEnv:
				sec.Env = append(sec.Env, kri.SecretEnv{Secret: d.Name, Name: d.Env, Value: d.Value, Version: d.Version})
			}
		}
	}
	pending, err := hs.SetSecrets(ctx, idOf(s), sec)
	if err != nil {
		return "", err
	}
	note := fmt.Sprintf("%d files (a tmpfs of the host's, mounted read-only), %d environment variables", len(sec.Files), len(sec.Env))
	if len(ca) > 0 {
		note += "; intercept CA trusted (the container's CA bundle)"
	}
	if len(sec.Env) > 0 {
		inEngine, why := true, ""
		if p, ok := hs.(kri.EnvPath); ok {
			inEngine, why = p.EnvInEngine(idOf(s))
		}
		switch {
		case !inEngine:
			note += "; " + EnvOutsideEngineNote
		case why != "":
			note += "; " + EnvInEngineNote + " (" + why + ")"
		default:
			note += "; " + EnvInEngineNote
		}
	}
	if pending != "" {
		note += "; " + pending
	}
	return note, nil
}

// writeDeliveries does the writing; note is the condition's message.
func (a *Agent) writeDeliveries(ctx context.Context, rt kri.Runtime, id kri.ID, root string, ds []client.Delivery, ask func(string) (client.BrokerResponse, error)) (string, error) {
	sc := func(script string) string { return forRoot(script, root) }
	if root == v1.TartRoot && len(ds) > 0 { // a macOS guest: its RAM disk first (gone with each boot)
		if _, err := execIn(ctx, rt, id, nil, ramdiskScript, root, ramdiskSectors); err != nil {
			return "", fmt.Errorf("the RAM disk for secrets at %s: %w", root, err)
		}
	}
	var written []string
	files, envs := 0, 0
	if len(ds) > 0 {
		vals, err := ask(client.OpDeliveryValues)
		if err != nil {
			return "", fmt.Errorf("deliveries: %w", err)
		}
		defer func() {
			for _, d := range vals.Deliveries {
				clear(d.Value)
			}
		}()
		env := map[string][]byte{}
		for _, d := range vals.Deliveries {
			switch d.Mode {
			case v1.DeliverFile:
				p := path.Clean(d.Path)
				if !strings.HasPrefix(p, root+"/") {
					return "", fmt.Errorf("secret %s: %s isn't under %s (tmpfs)", d.Name, d.Path, root)
				}
				if _, err := execIn(ctx, rt, id, d.Value, sc(writeScript), p, fmt.Sprintf("%04o", SecretFileMode), "secret"); err != nil {
					return "", fmt.Errorf("secret %s to %s: %w", d.Name, p, err)
				}
				written = append(written, p)
				files++
			case v1.DeliverOnce:
				p := path.Clean(d.Path)
				if !strings.HasPrefix(p, root+"/") {
					return "", fmt.Errorf("secret %s: %s isn't under %s (tmpfs)", d.Name, d.Path, root)
				}
				if _, err := execIn(ctx, rt, id, d.Value, sc(onceScript), p, onceMarker(p)); err != nil {
					return "", fmt.Errorf("secret %s to %s (read once): %w", d.Name, p, err)
				}
				written = append(written, p)
				files++
			case v1.DeliverEnv:
				env[d.Env] = d.Value
				envs++
			}
		}
		if len(env) > 0 {
			text := envFileText(env)
			_, err := execIn(ctx, rt, id, text, sc(writeScript), forRoot(EnvFile, root), fmt.Sprintf("%04o", SecretFileMode), "secret") // read by a login shell of any user, as the files are
			clear(text)
			if err != nil {
				return "", fmt.Errorf("env secrets: %w", err)
			}
			written = append(written, forRoot(EnvFile, root))
			switch root {
			case "/run": // a login shell sources it (an OpenShell sandbox's /etc is read-only)
				if _, err := execIn(ctx, rt, id, []byte(envProfileText), writeScript, EnvProfile, "0644", "plain"); err != nil {
					return "", fmt.Errorf("env secrets' profile script: %w", err)
				}
			case v1.TartRoot: // a macOS login shell of the guest's user sources it
				if _, err := execIn(ctx, rt, id, nil, envHookScript, forRoot(EnvFile, root)); err != nil {
					return "", fmt.Errorf("env secrets' hook in the login shells' profiles: %w", err)
				}
			}
		}
	}
	if _, err := execIn(ctx, rt, id, nil, sc(cleanScript), written...); err != nil {
		return "", fmt.Errorf("removing secrets no longer delivered: %w", err)
	}
	return fmt.Sprintf("%d files, %d environment variables (tmpfs)", files, envs), nil
}

func (a *Agent) egressList() []*v1.EgressPolicy {
	if a.egress == nil {
		return nil
	}
	var out []*v1.EgressPolicy
	for _, o := range a.egress.List() {
		out = append(out, o.(*v1.EgressPolicy))
	}
	return out
}

func (a *Agent) policyList() []*v1.OpenShellPolicy {
	if a.policies == nil {
		return nil
	}
	var out []*v1.OpenShellPolicy
	for _, o := range a.policies.List() {
		out = append(out, o.(*v1.OpenShellPolicy))
	}
	return out
}
