# ADR 0013: Providers are controllers in silos; drivers are built in

**Status:** accepted (being built) · **Date:** 2026-11-29 · **Supersedes:** ADR 0003's host plugins, ADR 0006

## Context

A provider (Linode) and JuiceFS were programs `kvoadm plugin install` put on hosts: a controller side
on a control plane holding the cloud token (as a `ClusterSecret` delivered to a systemd unit), and a
node side on workers. Plugin operators (`--package`) ran custom controllers the same way. The owner
decided that everything above the agents is a `kvo` concern, Kubernetes style: `kvoadm` installs
agents, control planes and runtimes, and nothing else.

## Decision (the owner, Nov 29 2026)

1. `kvoadm` installs no provider code. `kvoadm plugin install|remove|uninstall|list`, the host plugin
   units, their manifests on hosts, `--package` operators and the `Plugin` kind are removed.
2. A provider controller is a regular container silo, applied with `kvo`, never a system daemon. It
   runs on the provider's own workers: the provider sets the reserved label `kevaso.com/provider` on
   the hosts it owns and the controller's silos select them with `placement.hostSelector`. Two copies,
   with leader election.
3. Its credential is an ordinary `Secret` in the protected namespace `kevaso-system`, granted to its
   silo. People, and service accounts of other namespaces, can neither read nor list anything in that
   namespace unless they are cluster admins; a list across namespaces leaves it out. `ClusterSecret`
   is removed.
4. A silo running as a service account (`spec.serviceAccount`) gets a self-renewing token for the
   cluster API and a path to the API from inside the silo.
5. Drivers are built into the worker daemon only: attach a block device, mount a JuiceFS volume,
   announce an address over BGP. No provider code runs on a host; a controller asks for these through
   the API.
6. A `StorageClass` kind, applied with `kvo`. JuiceFS is a generic storage driver, not a provider: a
   class holds the metadata URL, the bucket and a reference to a secret with the keys. The JuiceFS
   driver switches on by itself on workers when a JuiceFS class exists. Volumes name a class as today;
   `local` stays built in.
7. Only cluster admins install custom controllers (a `KindDefinition` plus a silo).
8. A provider controller never depends on what it provides.

## Status of the build

- Removed: host plugins, `--package` operators, `Plugin`, `ClusterSecret`; `kevaso-system` protected.
- `StorageClass` and `Volume` (hack/design/storage-classes.md): volumes go through Volume objects
  their provisioner answers; the JuiceFS driver is built into the worker.
- Next: a silo's identity and `LeaderLease`; balancers, provider IPs and DNS through objects
  (`LoadBalancerClass`, `DNSProvider`); the BGP driver and `BGPPeering`; the plugin registry and
  `sdk/kplugin` removed.
