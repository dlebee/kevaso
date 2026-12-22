# Kevaso

Self-hosted, stateful **silos** (microVMs or containers) on the machines you bring, managed
Kubernetes-style. `kevasod` runs on every host, `kvo` is for users, `kvoadm` for operators.

**New here? Read [the guide](https://dlebee.github.io/kevaso-docs/)**: from an empty machine to a shared
cluster, one explained step at a time. (`docs/` in this repo is for people working on Kevaso itself.)

**Status:** `v0.1.0` release candidates. Each [release](https://github.com/dlebee/kevaso/releases)
has `kvo` and `kvoadm` for macOS, Linux and Windows, and `kevasod` for Linux (Ubuntu 24.04 and 26.04,
Debian 12) and for Macs (Apple Silicon, macOS 26), signed, with checksums. What's built and how far
each part is proven: [MILESTONES.md](MILESTONES.md). What exists today:

- setup in explicit steps ([guide](https://dlebee.github.io/kevaso-docs/setup/prepare/)): you make Kevaso's SSH key and
  check the machine's fingerprint, `kvoadm init` makes the cluster's folder and records the key in it
  (it touches no machine; no later command needs `--ssh-key`), `kvoadm system install --host ADDRESS` first looks without changing anything (`--dry-run` stops there), then
  installs the control plane (signed `kevasod` verified on the host) and gives you `kvo` access, and
  `kvoadm host enable-worker` lets the same machine run silos. With several `--host` it sets up the
  whole control plane (`--host a=ADDR --host b=ADDR --host c=ADDR,db-only`): one host or three and
  more, never two; every machine is looked at before any is changed, the others join the store as
  learners and are promoted one after the other, and `kvoadm system add --host …` grows a cluster
  later the same way. Running the same command again goes on from what's done and never installs
  a finished host twice (`--replace-unit` writes one host's unit again; without it a value that
  differs from the installed unit's is refused);
- `kevasod control-plane`: the API over TLS with client certificates from the cluster's private CA,
  a root-only admin socket, one-time join tokens for hosts, SQLite storage, a Ready heartbeat;
- `kvoadm system install … --worker`: the same host also runs silos. The worker installs pinned, digest-checked
  Cloud Hypervisor + firmware + an Ubuntu 24.04 image, thin-LVM disks, a bridge with NAT and
  silo↔silo isolation, and boots each silo as a locked-down VMM (own user, no capabilities, seccomp);
- a scheduler (runtime, labels, taints, CPU/memory) and the silo's **init steps**, run inside the VM.
  A host has one list of labels (`kvo label host hv2 disk=ssd`, `kvo label KIND NAME` for any
  object); `placement.hostSelector` matches them, and the `kevaso.com/` ones Kevaso keeps from the
  host itself (`kevaso.com/hostname`, `region`, `zone`, `provider`). Only kvoadm and Kevaso's
  controllers set `kevaso.com/` labels;
- `kvo apply / get / describe / delete / watch` for Namespaces, Hosts and Silos, using the context
  `kvoadm system install` writes (`~/.kevaso/config.yaml`), and `kvo exec silo NAME -- CMD` through the
  agent's dial-out tunnel (hosts need no inbound port);
- people: `kvoadm users invite bob --namespace payments` (or `kvo users invite` as a cluster-admin;
  `users list` and `users disable` the same in both) gives a one-time code; bob runs
  `kvo login SERVER --ca sha256:…` (browser sign-in; the control plane is its own OIDC issuer behind
  its private CA, pinned by fingerprint), and tokens go to the macOS Keychain. A refresh token
  presented again within a minute of being replaced is a race between two commands, and the session
  stays; after that minute the session ends, and a new invite comes from an admin. RBAC copied from
  Kubernetes (Roles, ClusterRoles, bindings; built-in cluster-admin / admin / editor / viewer /
  runner), `kvo ctx`, `kvo ns`, `kvo auth can-i`, ServiceAccount tokens for CI (`kvo create token`),
  and an audit log of every decision. `kvo move --confirm-fenced` (and `--insist` with it) asserts
  that the old copy is off: that needs `create` on `hosts/confirm-off`, which is cluster-scoped and
  only cluster-admin has by default. editor and admin keep a plain move (`create` on `silos/move`);
- many hosts: `kvoadm worker install --host [NAME=]ADDRESS … [--region R] [--behind-nat]` looks at the
  machine, proposes the runtimes it can run and where silo disks go (asking in a terminal, with a
  flag for every question), and sets up a worker-only
  machine that joins with a one-time token and only dials out. Hosts are on a WireGuard mesh run
  by the control plane (each its own silo subnet; boxes behind NAT reach each other through a relay,
  end-to-end encrypted inside it, so the relay sees only UDP). Placement by region/zone, host
  leases, `onHostLoss: Wait | Recreate` with agent-side fencing, `kvo host drain / uncordon / list` (as a cluster-admin, or the same through `kvoadm host`);
- a host firewall on every Linux host, on by default (ADR 0015): nftables, input dropped unless
  it's SSH (never locked out), the mesh's port from the cluster's hosts, the API and etcd's peers on
  system nodes, replies or Kevaso's own inside interfaces; a HostPort Service opens only its own
  port, to its `sources`, on the worker running the silo. A host with UFW or firewalld active is
  refused (turn it off first: what it let in goes in the Host's `spec.firewall.allow`). A host lets
  in more with `spec.firewall.allow` (a port over tcp or udp from listed sources: `0.0.0.0/0` and
  `::/0` written out for anyone) and `spec.firewall.trust` (interfaces trusted like the mesh: a
  tunnel or private network of the operator's). Off (`spec.firewall: { mode: off }`, `kvoadm …
  --firewall=off`) is possible but never recommended, not even behind a private network: nothing
  should need it. The Host's `HostFirewall` condition and `kvo describe host` say how it went;
- addresses, ports and names (ADR 0010): a host has an internal and/or an external IP; a silo
  declares its ports (`spec.ports`) and its service (`spec.service`) opens them, port by port: to
  other silos on its silo IP (`allowFrom`), on its host's internal or external IP (`hostPort`,
  `as`, `sources`), or on a load balancer (`ip-pool` from a host's extra addresses, or a plugin's
  class), raw TCP/UDP with the client's IP kept. A service has a name, unique in its namespace
  (`SERVICE.NAMESPACE[.mesh|.internal|.external].kevaso`), answered by who asks. An outside address is an `IP` object you keep (`kvo create ip`, `kvo get ips`,
  `kvo ip keep`), and there's no load-balancer object: a namespace's services of a class share one
  address and balancer on their own ports unless they name an `IP` or ask for a `dedicated` one.
  Its outbound address can be the host's, the service's (where the address is on the host; never a
  balancer's), or an IP of its own; `kvo describe silo` says whether in and out match, and why not. Silo-to-silo traffic is denied
  until the receiving silo's service port names the caller in `allowFrom`. Removing an `allowFrom`
  entry resets the connections that entry allowed; other callers stay. Egress is allowed by default:
  a silo no policy selects reaches anything (private ranges, the mesh, other hosts; the
  destination's own ingress rules decide) except link-local (`169.254.0.0/16`, `fe80::/10`), where
  it reaches only its local endpoint `169.254.42.1`; once one or more `EgressPolicy`s
  select a silo (`siloSelector`, by labels; empty, every silo of the namespace), it reaches only the
  union of their rules: a CIDR by the host firewall, a host name TLS-only through the host's egress
  gate on SNI. No rule opens the closed ranges (loopback, link-local and the like). A removed or narrowed rule does not cut traffic that is still allowed. A silo selected
  with no rules is not forwarded names outside the cluster (silos and services in the cluster's zone
  still resolve). A selected silo still reaches the hosts of its own `proxy` and `intercept` secrets.
  Every built-in role reads EgressPolicies; only cluster-admin, or a role that names
  `egresspolicies`, writes them (a namespace's admin and editor don't). Exposing publicly needs its
  own permission;
- secrets: `Secret` values sealed with envelope encryption under a local KMS (a recovery key printed
  once by `kvoadm system install`), never returned by reads. A silo names the secrets it uses in its
  own spec: `env` (one key), `envFrom` (every key, as `PREFIX`+`KEY`) and `secrets` (`file`, `once`,
  `broker` by default, `sign`, `proxy`, `intercept`). A silo may name any secret of its namespace:
  it needs no service account and no `use`. A Secret's `allowedDelivery` limits the ways it may be
  used (`proxy` and `intercept` are listed apart). The host writes files and env into the silo's
  tmpfs (a `once` file is gone after its first read); broker secrets are fetched on demand from a
  plain HTTP endpoint only that silo reaches (`curl -H 'Kevaso-Local: 1'
  http://169.254.42.1/v1/secrets/NAME/KEY`, ADR 0009); nothing of Kevaso's is installed in a silo;
  signing keys stay outside (`sign`, ed25519 or ecdsa-p256). `proxy` and `intercept` add one key to
  the silo's requests for one host, as a header (`Authorization: Bearer VALUE` by default), and the
  key never enters the silo. With `proxy`, the silo sends plain HTTP to its host's egress proxy, as a
  forward proxy (`HTTP_PROXY=http://169.254.42.1:3128` and `http://HOST/` URLs) or as a base URL
  (`http://169.254.42.1:3128/proxy/HOST`, what an SDK's base-URL setting takes, or
  `http://169.254.42.1:3128/…` with `Host: HOST`); the proxy calls `https://HOST` itself and checks
  its certificate. Kevaso sets no variable: point the app at the proxy yourself (for example
  `ANTHROPIC_BASE_URL=http://169.254.42.1:3128/proxy/api.anthropic.com`). With `intercept`,
  the silo's own HTTPS to the host goes through the egress gate, which ends TLS with the silo's own
  CA, put in its trust store. That CA can sign only for the silo's intercept hosts (X.509 name
  constraints), lives a week, gets a successor with 3 days left that signs from 1 day left, and is
  removed with the silo. A client that pins certificates or keeps its own CA list refuses it; the
  gate's log then says to use `proxy`, `broker` or `env`. Secret RBAC (`list`, `read-value`, `write`,
  by name or label) is for maintaining secrets: there is no `use` on secrets. Write-only secrets,
  and rotation that reaches every silo using a secret. docker, podman, cloud-hypervisor and tart
  take every mode; OpenShell every mode but `intercept`, below;
- Mac workers (ADR 0012): a Mac joins with `kvoadm worker install` (a signed, notarized `kevasod` under
  launchd) and runs macOS silos with the `tart` runtime, at most two at a time (Apple's licence),
  isolated from each other and from the Mac's network; it can sit behind NAT and dials out like any
  worker. Xcode and the iOS Simulator run inside such a silo. A `tart` silo takes every secret mode:
  file, once and env on a RAM disk in the guest (`/Volumes/kevaso`), broker, sign and proxy at
  `169.254.42.1` as on Linux, intercept and EgressPolicy through the Mac's pf (an anchor under
  Apple's) and egress gate. It declares no ports or service yet (no cluster address);
- OpenShell runtimes: `runtime: openshell` (NVIDIA OpenShell's microVM, no network card) and
  `openshell-container` (its Docker driver, no KVM needed). kevasod installs the pinned release and runs
  its gateways under their own users in locked-down units, one per host, namespace or silo
  (`--openshell-gateway-scope`). The EgressPolicies that select a silo (and its OpenShellPolicies)
  become OpenShell's policy. Egress is denied by default: with no policy, a sandbox reaches nothing
  outside (OpenShell v0.1.8 can't allow all): this is the one runtime whose egress isn't allowed
  by default. Secrets: `file` and `once`, written by the host as the sandbox's user into its
  `/dev/shm` (default `/dev/shm/secrets/NAME/KEY`); `env` and `envFrom` set when the sandbox is
  made (a rotated value waits, shown in `kvo describe silo`, until `kvo reset silo` makes the
  sandbox again, which wipes it: Kevaso never does that by itself); `broker`, `sign`, `proxy`
  and panes (`spec.panes`) through the host's sandbox endpoint (`https://10.66.0.1:15443`, header
  `Kevaso-Token: $KEVASO_TOKEN`: OpenShell's proxy swaps in the silo's identity token, which the
  sandbox never holds; a proxy base URL is `https://10.66.0.1:15443/proxy/HOST`). `intercept` is
  not supported on OpenShell (its own proxy ends the sandbox's TLS) and is refused at apply. What
  OpenShell can't do (services, address ranges, UDP, intercept) is refused
  when you apply, and so is an EgressPolicy with a rule it can't take;
- container runtimes: `runtime: docker` / `podman` on the same silo bridge as the VMs (firewall,
  egress policies, exposure and the egress gate apply unchanged), init steps as init containers,
  volumes that persist, the same local endpoint as VMs, and a tmpfs `/run` for the secrets the
  host writes. The silo's own process drops `MKNOD`, `NET_RAW` and `SYS_CHROOT` (no new devices,
  no raw sockets, no chroot), on top of `no-new-privileges` and the pid limit;
- HTTPS: an ingress controller is a silo running a stock proxy (nginx, Caddy, Kong) exactly as its
  vendor ships it, driven from outside: an **ingress driver** (`sdk/kii`) renders the routes,
  certificates and ACME challenges into that proxy's config, and the host's agent writes it in,
  runs the proxy's own check and only then reloads (`kvo ingress install` makes a class with a
  stock nginx behind a load balancer). A host name is published only when the class assigns it
  to that namespace (`--host NAME=NAMESPACE`, repeatable, or `kvo ingress assign`, or
  `IngressClass.spec.hosts`; `NAME` may be a one-label suffix `*.example.com`). `IngressClass` and `Ingress` route
  host names and paths to private silos, each Ingress opening exactly one path through the
  firewall. Certificates are automatic and renewed: Kevaso makes the key and keeps the lifecycle,
  and a **cert-controller** (`sdk/kci`) turns a CSR into a chain. Built in: `acme` (Let's Encrypt or
  your own CA, cert-manager-style solvers: http01 through the ingress controllers, dns01 through a
  DNS provider program, wildcards) and `internal-ca`; anything else (certbot…) is a program on the
  control-plane host that Issuers can only name;
- backups: `kvoadm backup` writes the control plane's state sealed to the recovery key, and
  `kvoadm system install --restore FILE` brings it back on a fresh machine, the master key rebuilt from the
  recovery key. The host name is checked against the backup before anything is written, so a name
  the backup does not have leaves the machine unchanged. A silo that two hosts report a copy of,
  or whose only copy is on a live host the backup does not already name, stays frozen (`Frozen`,
  reason `RestoreConflict`). `kvoadm system install --restore` and `kvoadm restore status` print one
  `kvoadm restore settle SILO -n NS --to HOST` per holder once hosts have reported. That command
  (cluster-admin only, from the cluster folder) places it
  there with no handoff, so every other copy stays stopped with its disk;
- providers: a provider's controller is a regular container silo in the protected `kevaso-system`
  namespace, applied with `kvo`, holding its cloud token as an ordinary Secret there; nothing of a
  provider is installed on a host (ADR 0013, being built). The first is [Linode](https://github.com/dlebee/kevaso-provider-linode):
  NodeBalancers, Block Storage volumes (formatted once, deleted with the silo), shared IPs announced
  over BGP that follow their silo to another Linode, and Linode DNS for Ingress host names;
- sets and images: a silo says what it starts from in a block named for what the image is:
  `container: { image, pull, command }` for docker, podman and OpenShell, where the image is just a
  registry reference, pulled from a private registry with a `registry` secret only its host's agent
  ever gets (no `use` needed, as in Kubernetes: the silo's `container.pull.secrets`, then the `imagePullSecrets` of the ServiceAccount
  it names in `spec.serviceAccount`: the first for the image's registry; none, no credentials); `vm: { image }` or `vm: { disk: { url, sha256 } }` for cloud-hypervisor, where a
  `VMImage` is a bootable disk with versions that never change (a URL and its SHA-256, checked by
  every host). A `vm.disk` fetch is capped at the silo's `disk.size`, or at the runtime's default
  disk (20 GiB) when none is stated: a larger body is refused and
  the partial file removed, and a redirect to a private, loopback, link-local or cluster address is
  refused. A `SiloSet` is a scale set of stateful
  silos with stable names (`rpc-0`, `rpc-1`, …), spread over hosts, with booted standby instances,
  protected ones scale-in never removes (`kvo protect`), and rollouts that reset instances onto a new
  image a few at a time (or start extra ones first), volumes kept. When the template has volumes,
  scale-in removes the newest instance past the desired count before a not-Ready one that holds
  data. `exclusive: true` guarantees one
  copy only. A standalone `Service` puts a virtual IP and a name in front of a set, on every worker,
  sending to the instances its `routeWhen` says (`ready`: while their readiness probe passes;
  `running`: as soon as they run; probes are startup, readiness and liveness), and can take an outside address from a
  plugin's load balancer. `kvo scale`, `kvo reset`;
- under the hood: a store with global revisions and resumable watches, CEL validation, a controller
  engine; the testbed and end-to-end loop (`make e2e`).

What's planned, in order: [MILESTONES.md](MILESTONES.md).

## Develop

```bash
make race        # unit tests, every module
make e2e         # the test loop on a real machine
make workspace   # write ../go.work when provider repos sit next to this one
```

Go 1.27 (`toolchain go1.27.4`). Apache 2.0; contributions with a DCO sign-off ([CONTRIBUTING.md](CONTRIBUTING.md)).
