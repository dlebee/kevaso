# ADR 0009: Nothing inside a silo: the local endpoint, host-written secrets, panes

**Status:** accepted · **Date:** 2026-11-13 · **Design:** §8.2 ("there is no guest helper"), §8.5,
§8.7, §7.2d, §10.1

## Context

Until now a silo got its secrets, signatures, port leases and panes through a helper Kevaso put
inside it, talking JSON lines to its host over a per-silo channel (vsock for microVMs, a unix socket
mounted into containers). The decision in design §8.2 is that Kevaso installs nothing in a silo, on
any runtime: a silo's image needs nothing of Kevaso's. What the helper did is now done from the
outside:

| A silo gets | How |
|---|---|
| A `file`, `once` or `env` secret | Written into the silo by its host, through the runtime |
| A `broker` secret, a signature, a public key, a port lease | A plain HTTP endpoint only that silo can reach |
| Panes | Pushed to the same endpoint (ADR 0014) |

Who may get what is decided where it was: the control plane (`internal/apiserver/broker.go`,
`approvals.go`, `leases.go`). Only the transport changes.

## Decision

### 1. The local endpoint

**Address: `http://169.254.42.1` (port 80), the same in every silo on the bridge runtimes.** A
link-local address, added as a `/32` on the host's silo bridge (`kvbr0`) and answered by the host's
own `kevasod`. A silo reaches it through its default route (the bridge's gateway) or, if its image
treats `169.254.0.0/16` as on-link, by ARP on the bridge, which the host answers: either way it
arrives on the bridge. It is not `169.254.169.254`, the address clouds use for their own metadata
service, which the host itself may need. `cloud-hypervisor` microVMs and `docker` / `podman`
containers are on the same bridge with the same rules, so **one way serves both**; the containers'
unix socket is gone.

**Who is asking: where the request arrived, never what it says.** The host maps the request's
source address to the one silo of this host the runtime gave that address (registered by the agent
from the runtime's own status, never from the API or the silo). That's unforgeable because:
- the bridge drops any frame from a silo's tap or veth whose IPv4 source isn't the silo's own, and
  any ARP claiming another address. These rules are now in the bridge's **prerouting** hook, so they
  also cover frames addressed to the host itself (before, they were in forward only, which frames for
  the host never cross: a silo could have spoofed another's address towards the host);
- the host firewall drops anything for `169.254.42.1` that didn't come in on the bridge (the mesh,
  the host's uplink), and on the bridge accepts it only from the silos that have an endpoint.

Nothing in a request (no header, token, parameter or body field) names a silo.

**Off unless the silo needs it.** A silo has an endpoint only when it has a `broker` secret, a `sign`
operation, a leased port, or pane reports (`spec.panes`) (`v1.NeedsEndpoint`). For any other silo
there is no firewall rule (its packets to the address are dropped) and the server doesn't know its
address (it would answer 404).

**Not reachable by accident.** Every request must carry `Kevaso-Local: 1`. A browser can't add a
custom header without a CORS preflight (`OPTIONS`), which the endpoint refuses, and a server-side
URL fetcher tricked into fetching the address doesn't send it. The endpoint also refuses:
- a request with an `Origin` header or any `Sec-Fetch-*` header (a browser made it);
- a `Host` that isn't `169.254.42.1` or `169.254.42.1:80` (DNS rebinding: a name resolving to the
  address carries its own name);
- any path that isn't exactly one of the routes: no redirects ever (it's not `http.ServeMux`, which
  redirects unclean paths and trailing slashes), no CORS headers ever.

**Small limits.** Headers 8 KiB, the whole request read within 10 s (headers 5 s), answers written
within 30 s, idle connections closed after 30 s, a body for `sign` (at most 512 KiB) and for panes
(ADR 0014), at most 8 requests at once per silo (`429` past that).

**Approvals (§8.7).** A call that needs a person's yes answers `428` with the pending approval;
the client polls the same URL with `approval=NAME` (which doesn't replace the pending request;
asking without it does), every couple of seconds, until it's answered (`200`, or `403` denied /
expired). `curl -f` fails on `428`, so a script never mistakes "pending" for a value.

#### Routes

Every route is under `/v1`, needs `Kevaso-Local: 1`, and answers errors as
`application/json` `{"error": "…"}`. `for` and `wait` are Go durations (the access wanted once
approved, how long the request may wait for an answer; the cluster's defaults otherwise).

| Route | Answer |
|---|---|
| `GET /v1/secrets/NAME/KEY[?for=D&wait=D&approval=A]` | `200`, that key's value as `application/octet-stream`; its version in `Kevaso-Version` |
| `GET /v1/secrets/NAME/*[?for=D&wait=D&approval=A]` | `200`, every key the silo's entry gives: `{"data":{KEY: base64},"version":N}` (`application/json`). `/v1/secrets/NAME` alone is `400`: a key is always named (hack/design/secret-keys.md) |
| `POST /v1/sign/KEY[?for=D&wait=D&approval=A]`, body = the payload | `200`, the signature, hex, `text/plain` |
| `GET /v1/keys/KEY` | `200`, the public key, hex, `text/plain` |
| `POST /v1/ports/NAME/open[?for=D&wait=D&approval=A]` | `200` `{"port":"debug","until":"2026-11-13T15:04:05Z","clamped":false}` |
| `POST /v1/ports/NAME/close` | `200` `{"port":"debug","closed":true}` |
| `POST /v1/panes`, body `{"panes":[…]}` | `204`. See ADR 0014 |
| `PUT /v1/panes/bundles/sha256:HEX`, body = the bundle | `204`. See ADR 0014 |

**Several ports: one call each.** A lease belongs to its port (§7.2d): each has its own terms, its
own lease and, when its lease needs one, its own approval. A silo opening `debug` and `preview` makes
two calls and polls each one's approval on its own, the way `kvo open --port debug --port preview`
makes one ask per port. There is no multi-port route: one answer would have to carry several
pendings and partial successes, and a client would have to poll them apart anyway.

| Status | Meaning |
|---|---|
| `400` | a bad parameter (a duration, a name) |
| `403` | refused: missing header, `Origin`, wrong `Host`, an approval denied or expired, a lease refused |
| `404` | no such route, or a secret or key that doesn't exist **or isn't this silo's** (the same answer, word for word but the name) |
| `405` | wrong method (`OPTIONS` included) |
| `413` | payload over 512 KiB |
| `428` | pending: `{"pending":{"namespace":"…","name":"…","expiresAt":"…"},"error":"waiting for a person's yes: kvo approve NAME -n NS"}`, also in `Kevaso-Approval` |
| `429` | too many requests at once from this silo |
| `503` | the control plane can't be reached; try again |

The exact lines a silo uses:

```sh
curl -fsS -H 'Kevaso-Local: 1' http://169.254.42.1/v1/secrets/db/password
curl -fsS -H 'Kevaso-Local: 1' 'http://169.254.42.1/v1/secrets/github-admin/token?for=30m&wait=10m'
curl -fsS -H 'Kevaso-Local: 1' 'http://169.254.42.1/v1/secrets/github-admin/token?for=30m&approval=github-admin-x7k2p'
printf 'block 7' | curl -fsS -H 'Kevaso-Local: 1' --data-binary @- http://169.254.42.1/v1/sign/validator-1-key
curl -fsS -H 'Kevaso-Local: 1' http://169.254.42.1/v1/keys/validator-1-key
curl -fsS -H 'Kevaso-Local: 1' -X POST 'http://169.254.42.1/v1/ports/debug/open?for=1h'
curl -fsS -H 'Kevaso-Local: 1' -X POST http://169.254.42.1/v1/ports/debug/close
```

A wait for a yes, in plain `sh`:

```sh
u='http://169.254.42.1/v1/secrets/github-admin/token?for=30m'; a=
while :; do
  code=$(curl -sS -o /run/answer -w '%{http_code}' -H 'Kevaso-Local: 1' "$u${a:+&approval=$a}")
  [ "$code" = 428 ] || break
  a=$(sed -n 's/.*"name":"\([^"]*\)".*/\1/p' /run/answer); sleep 2
done
```

**Behind it** the host relays exactly what it relayed before (`POST /agent/broker`, ops
`get-secret` (now `broker` delivery only), `sign`, `public-key`, `port-open`, `port-close`), with
the silo's identity from the arrival point; the control plane decides, audits, and adds `code`
(`NotFound`, `Conflict`) to refusals so the host picks the status.

#### Per runtime

| Runtime | Endpoint |
|---|---|
| `cloud-hypervisor` | `169.254.42.1` over the silo's tap on the bridge |
| `docker`, `podman` | `169.254.42.1` over the silo's veth on the bridge (named like a tap: the same rules) |
| `openshell` (VM driver), `openshell-container` (docker driver) | **the sandbox endpoint**, `https://10.66.0.1:15443`. Their sandboxes have no ordinary network and OpenShell never lets them reach link-local: everything leaves through OpenShell's proxy under the sandbox's policy. The host puts `10.66.0.1` on a dummy interface of its own (`kvo-sandbox`; the firewall drops it from anywhere but this host) and serves the same endpoint there over TLS, with a per-host CA name-constrained to that address. A silo that needs it gets that address in its OpenShell policy and an OpenShell provider holding its identity token (`HMAC(host key, silo UID)`): programs send `Kevaso-Token: $KEVASO_TOKEN`, the sandbox holds only OpenShell's placeholder, and OpenShell's proxy swaps in the token on the way out. Same routes, plus the egress proxy at `/proxy/HOST/…`. `env` and `intercept` are refused at apply. A host that serves no sandbox endpoint marks the silo `LocalEndpoint=False NotSupported` |

### 2. `file` and `env` secrets: written by the host

The agent writes them into the silo through the runtime's **exec**, on every runtime, when the silo
is running: before its init steps, again whenever what it receives changes (a secret rotated, the
silo's secrets changed: the agent's informers enqueue every local silo a change reaches, one secret to many
silos), and it removes what's no longer delivered. The values reach the silo on exec's stdin, a
pipe: never in argv, never in a file on the host.

- Paths and modes: files at the entry's `path` (default `/run/secrets/NAME/KEY`; without a key, a
  file per key in `/run/secrets/NAME`), which must be under `/run/`, mode `0400`; env vars in `/run/kevaso/secrets.env` (`0400`, shell-quoted), read
  by login shells through `/etc/profile.d/kevaso-secrets.sh` (`0644`, no secret in it); what was
  written is listed in `/run/kevaso/delivered`, so the next pass removes what went.
- **Only on tmpfs.** The script refuses to write a secret into a folder whose filesystem (from
  `/proc/mounts`) isn't `tmpfs` or `ramfs`: the agent says so in the silo's `SecretsDelivered`
  condition. microVMs: `/run` is a tmpfs in any systemd guest. **Containers: every silo container
  now gets `--tmpfs /run`**, so the write lands in memory; with a plain exec into the container's
  `/run`, it would have landed in the engine's overlay, on the host's disk, in clear text. A
  host-written bind mount would have needed the files on the host (and the container recreated
  for each new path).
- An image needs a POSIX `sh`, `cat`, `mkdir`, `chmod`, `mv`, `rm` for this: no Kevaso tool. One
  without (distroless) gets `SecretsDelivered=False` with the exec error.
- Containers' init steps run in init containers before the main container starts, so they don't
  see `file` / `env` secrets (VMs' init steps, run by exec, do).

**Containers changed since: see the addendum below.** The exec path above is now the microVMs'
only; containers get their files from a tmpfs of the host's and their variables from the engine.

### 3. `once` secrets: read once, then gone

A `once` file is at the same paths as a `file` one, on tmpfs too, and gives its value to the first
reader only. It is given once per start of the silo: a rotation doesn't give it again.

- microVMs: the path is a FIFO. A detached `sh` of the host's, started by exec, holds the value in
  a tmpfs file it opened and unlinked (so no path leads to it), writes it to the first reader, then
  removes the path. A second reader finds nothing. A reader that checks for a regular file or its
  size first gets nothing.
- Containers: a regular file in the host's tmpfs (as `file`, below), which the host removes at its
  first read: it watches its own copy with inotify, and the container reads the same tmpfs through
  its read-only bind mount (`builtin/kri/container/once*.go`).

### 4. Panes: fetched by the host

**Superseded by ADR 0014 (2026-12-01): a silo pushes its panes to the local endpoint; `spec.panes.http`,
`every` and the host's fetcher are gone.** What follows is kept as history.

`spec.panes` gains `http: { port, path }` (where the silo answers, on its own address) and `every`
(how often the host asks: default 5s, at least 1s, at most 5m); `allow` and `maxPanes` stay.
`enabled` goes: without `http`, panes are off and nothing is ever fetched.

The protocol is two GETs a silo implements with any web server:
- `GET PATH` answers `application/json` `{"panes": [REPORT, …]}`, each report as in design §10.1
  (`pane`, `kind`, `title`, `state`, `progress`, `message`, `fields`, `bundle`, `data`, `ttl`;
  `silo` / `siloUID` are ignored: the control plane fills them in);
- `GET PATH/bundles/sha256:HEX` answers an HTML pane's bundle, asked once per digest. **The silo
  builds it**: ADR 0007's format and limits stand (a ustar archive with `index.html`, or one HTML
  file; at most 512 KiB, 256 files, 8 MiB unpacked), and packing a folder deterministically
  (sorted names, zeroed times and owners, modes 0644 / 0755) is how a silo keeps an unchanged pane
  at the same digest. Kevaso no longer ships a packer; the panes app still refuses a bundle outside
  the format when it opens it, and the host and control plane only weigh and hash it.

The host's agent asks from the host itself, at the silo's own private address, dialled exactly as
its probes dial it (`internal/agent/probes.go`; never a public address), with nothing from clients or the control plane in the request: no parameters, no
identity, no cookies. It follows no redirect, reads at most `maxPanes × 81 KiB` for the list and
512 KiB for a bundle, gives the list 2 s and a bundle 5 s, decodes strictly (unknown fields refused),
checks every report with `internal/panes` (kinds allowed, `maxPanes`, sizes, TTL), checks a
bundle's size and that its sha256 is its name, fills in a TTL of three periods when a report has
none (so a silo that stops answering goes stale), and relays only what changed (or what would go
stale otherwise) through the same token bucket the control plane applies. The control plane checks
everything again, as before.

**Cut off.** Too much (over a size), too slowly (past a time limit), too often (more changes than
the rate allows), or wrong (a redirect, a status other than 200, a content type other than JSON,
more than `maxPanes` panes, a kind not allowed, a report the limits refuse, a bundle whose digest
doesn't match): the host stops asking for a minute, doubling up to 15 minutes, and starts over after
an answer that's fine. Meanwhile its panes go stale. The silo's `Panes` condition says why
(`CutOff`, or `Unreachable` while nothing answers, which isn't held against it).

### 5. Removed

`internal/guest` and the `kvo-guest` command; `kevasod` answering to that name; installing it into
VMs and its systemd service; `kri.Broker` and the per-silo JSON-lines listeners (vsock, the
containers' `/run/kevaso/broker.sock` and `KVO_GUEST_BROKER`); the silo-side ops `deliveries`
(now the host's own, with `delivery-values`), `watch`, `pane`, `pane-bundle` (now ops the host uses
after a silo pushes). The host's own op stays as it was: `pull-credential` (a registry secret for
one image pull, handed to the engine; the endpoint has no route to it, and the integration tests
check a silo can't reach it).

## Consequences

- A silo's image needs nothing of Kevaso's: `curl` (or any HTTP client) for on-demand secrets,
  signatures, leases and panes (ADR 0014).
- A secret on demand is one HTTP call away for anything in the silo that has the header, which is
  the same trust as the old helper's socket (anything in the silo could call it).
- OpenShell silos take only `file` and `once` secrets (addendum below) and have no endpoint.
- No live "rotated" notice inside the silo any more: a program that keeps a `file` secret open
  re-reads it on its own schedule (or watches the file).

## Addendum (2026-11-13): `file` and `env` on containers, from the host

Admission refused `deliver: file` and `deliver: env` for `docker` and `podman` silos; they work on
both now, with nothing of Kevaso's inside the container and nothing exec'd into it (so a
distroless image works too). The runtime has `kri.HostSecrets`: the agent hands it a silo's
deliveries before the silo starts (before its init containers too) and whenever they change.
`builtin/kri/container/secrets.go` has the details.

**Files.** Each silo has a tmpfs of the host's own, `/run/kevaso-secrets/SHORT` (0700, 16 MiB,
`nosuid,nodev,noexec`), mounted by the runtime. A file at `/run/a/b` in the silo is
`…/files/run/a/b` there (0400, root), and its folder `/run/a` is bind-mounted **read-only** into the
main container and its init containers (`--mount type=bind,…,readonly`). So:
- in memory only, never in the container's writable layer, an image or `docker inspect` (which
  shows the folder, not a value); there before init steps and the command start;
- rotated in place: the host renames a new file over the old one in the mounted folder, so the
  silo sees it without a restart (as on microVMs, where the file is rewritten while it runs);
- the container can't write in that folder, so it can't plant a link the host would follow;
- **a file must be in a folder under `/run`, not in `/run` itself** (admission says so for
  containers): `/run` stays the container's own writable tmpfs;
- a file in a folder the running container doesn't have mounted yet (a secret entry added while it runs)
  waits for its next start (a running container can't get a new mount); microVMs get it at once;
- stop or kill takes every value out of the host's tmpfs (the agent sets them again before the next start);
  a deletion unmounts the tmpfs. A silo placed on another host gets them there; the old host's
  delete leaves nothing.

**Variables.** Each silo's variables are in an env file in the same tmpfs (0600: never on a
command line, so never in the host's process listing). How they reach the container depends on
what the host's engine allows; the runtime decides at install, and `SecretsDelivered` says which
way a silo got.

*Through Kevaso's OCI runtime* (Docker, rootful, runc its default runtime, API 1.43 / Docker 24
or later). The install links kevasod as `/usr/local/lib/kevaso/kevaso-oci`, writes the real
runtime's path (runc, where dockerd finds it) to `/etc/kevaso/oci-runtime.json`, and registers
it under `runtimes` in `/etc/docker/daemon.json` (merged: other keys and runtimes kept; dockerd
restarted only when the file changed). A silo with env deliveries is made with
`--runtime kevaso-oci --annotation kevaso.com/env-secrets=SHORT` and no variable; one without
keeps the engine's default runtime. containerd's runc shim calls kevaso-oci exactly as it would
runc; for `create` and `run` it reads the bundle's `config.json`, and, only when the annotation is
there, reads `/run/kevaso-secrets/SHORT/env` (folders and file root's, not links, the file 0600
with one link, opened without following links), sets those variables in `process.env` (a secret
wins over the same name from the image or Kevaso's CA variables; every other byte of the file is
kept), writes it back, and execs runc with the same arguments and environment. Every other
action, and every container without the annotation, goes straight to runc. It fails closed: an
annotated container whose env file can't be read, or whose bundle isn't on tmpfs/ramfs, isn't
started, and the error (no value, ever) is on stderr and in the runtime's log, which Docker
shows. Nothing of it runs inside the container. A rotated variable takes effect at the next
start, without the container being made afresh: each start reads the file again.

- Protected: `docker inspect` and anything else reading the engine's API (`Config.Env` doesn't
  have the values), the engine's records on disk (`/var/lib/docker/containers/ID/`,
  `config.v2.json` among them; containerd's metadata database, which holds Docker's spec).
- Not protected: root on the host (it can read the tmpfs, the bundle and any process's memory);
  the container's processes' `/proc/PID/environ`, readable by root on the host and by the same
  user inside the silo; the bundle's `config.json` under
  `/run/containerd/io.containerd.runtime.v2.task/moby/ID/` (tmpfs, root-only folder) while the
  container exists; any process inside the same silo that can read its PID 1's environment.
- `docker exec` (and `kvo exec`) processes don't get the variables: the engine makes an exec's
  environment from its own config, which doesn't have them. Read them from the process that
  has them (`/proc/1/environ` inside the silo) or deliver the secret as a file.
- Values must be UTF-8 text (the OCI config is JSON); others are refused, deliver as a file.

*Through `--env-file`* everywhere else, as before, with admission's warning: **podman** (it
writes the bundle's `config.json` to its storage on the host's disk, under the graph root, so a
runtime in front of crun would put the values on disk just the same), rootless Docker, a
default runtime that isn't runc (gVisor's runsc, Kata: not runc's bundles and processes), Docker
older than 24 (no annotations), and an install where the registration didn't take. The engine
then keeps the values in the container's config, so `docker inspect` / `podman inspect` shows
them (`Config.Env`) to anyone with access to the host's engine, and the engine stores that config
on the host's disk (docker: `/var/lib/docker/containers/ID/config.v2.json`; podman: its
containers database). A rotated variable takes effect at the next start, when the main container
is made afresh from its image (volumes kept, its writable layer not). Admission warns (an HTTP
`Warning` header that `kvo` prints) unless every Ready host of the silo's runtime (its own, once
placed) reports `envOutsideEngine` in its runtime status; `SecretsDelivered` says which way, and
why when it's this one. A silo whose way changes (the runtime set up on its host, or gone) is
made afresh at its next start.

On microVMs the env file is rewritten at once and read by the next login shell, and a running
process sees neither change. Values with a newline or NUL are refused (the env-file format
can't carry them; deliver as a file), and so, on podman, are values starting with a quote (its
env-file reader unquotes).

**What someone with the host's engine (or root on the host) can see:** the folders mounted and
the env file's path (`inspect`, the process listing); with `--env-file` only, the variables'
values (`inspect`, the engine's state on disk). They can't see a file's value through the
engine, nor, through Kevaso's runtime, a variable's; root on the host can read the tmpfs and the
processes' environments, as it can a microVM's memory.

**Differs from microVMs:** files only in a folder under `/run`; a new folder and a rotated
variable wait for the next start; variables are the command's own environment (on a VM only
login shells read them): through Kevaso's runtime not an exec's, with `--env-file` visible to
the engine's users; a stopped container silo has no value in the host's tmpfs (with
`--env-file` its variables stay in the engine's config). If the engine remaps users (docker `userns-remap`), root in the container isn't
the host's root, and a 0400 root file is unreadable inside: not supported yet.

**OpenShell** at first refused every secret: its exec runs as the sandbox's own user, not root, no
folder of the host's is mounted in, its environment is OpenShell's, and it has no endpoint.

## Addendum: `file` and `once` on OpenShell

OpenShell now takes `file` and `once`. The agent writes them through exec, as the sandbox's own
user, into `/dev/shm` (a tmpfs that user can write; `/run` it can't). The default paths are
`/dev/shm/secrets/NAME/KEY`, and a `path` must be under `/dev/shm/`. Kevaso's base policy adds
`/dev/shm` to the sandbox's `read_write`. A `once` file is a FIFO served once, as on microVMs.

## Addendum: the sandbox endpoint (`broker`, `sign`, `proxy` on OpenShell)

An OpenShell sandbox can't reach `169.254.42.1`: it has no network card, and OpenShell's proxy never
allows link-local. The host serves the same endpoint at `https://10.66.0.1:15443` instead, on a dummy
interface of its own (`kvo-sandbox`); its firewall drops that address from anywhere but this host,
so only local processes (OpenShell's proxy among them) reach it. The certificate comes from a
per-host CA (in the worker's data folder) name-constrained to that one address, and OpenShell's
proxy trusts it through its extra CA bundle.

Who is asking is a token, not an address: `HMAC(host key, silo UID)`, the same after a restart and
different per host and per silo. It lives in an OpenShell provider of the silo's own, bound to the
endpoint's address and port. The sandbox's `$KEVASO_TOKEN` holds only OpenShell's placeholder;
programs send `Kevaso-Token: $KEVASO_TOKEN` and OpenShell's proxy puts the real token in on the
way out. A request without it, or with an unswapped placeholder, is no silo. The routes are the
local endpoint's (`Kevaso-Local: 1` included), plus the egress proxy at `/proxy/HOST/PATH`, which
adds the `proxy` secret's header and calls `https://HOST` itself; the token never goes on. A
silo's policy lists the endpoint only when it needs it.

## Addendum: `env` on OpenShell, and no `intercept` there

A sandbox's environment is set when OpenShell makes it and never changes after. `env` and
`envFrom` go with the create (`openshell sandbox create --env-from NAME=KEVASO_ENV_N`): the values
reach the openshell command in its own environment, never its command line, and Kevaso holds them
in memory only until the sandbox is made (its state file records `secret@version`, no value). The
agent gives them before every start; a sandbox made already keeps what it was made with. A
rotation, or a variable added or taken away, then waits: `SecretsDelivered` says
`EnvResetPending` and which variables, and `kvo describe silo` adds a `Pending:` line with the
command. `kvo reset silo` makes the sandbox again with the new values; it wipes the sandbox
(`/sandbox` included), so Kevaso never does it by itself. Apply warns about this. A value with a
newline or NUL, or over 8 KiB, is refused (OpenShell's limits): deliver it as a file.

`intercept` is refused at apply on `openshell` and `openshell-container` ("not supported by this
runtime", suggesting `proxy`, `broker` or `env`): OpenShell's own proxy ends the sandbox's TLS,
so Kevaso's gate never sees it. It is the one mode a runtime doesn't take.

## History

This replaces the guest helper `kvo-guest` (`internal/guest`, design §8.2 before the decision), its
`sync` service writing deliveries, its `pane report` / `pane html` commands and its vsock channel.
