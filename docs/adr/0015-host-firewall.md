# ADR 0015: The host firewall (the hostfirewall provider)

**Status:** accepted, built; proven on Lima (TestHostFirewall) · **Date:** 2026-12-01

## Decision

Every Linux host Kevaso installs gets a firewall of its own, on by default: the hostfirewall
provider (`builtin/hostfirewall`). kevasod runs it on system nodes and workers alike, next to the
mesh, and it needs nothing from the operator.

- **A driver interface, nftables first.** The agent (in-process, `builtin/hostfirewall`) works out
  what a host lets in as a driver-neutral `Spec` and hands it to a `Driver` (`Name`, `Render`,
  `Load`, `Remove`, `Conflicts`). `builtin/hostfirewall/nftables` is the first and only driver
  today; another kind of firewall plugs in as another `Driver`, with no change to the agent, the
  `Spec` or the Host condition.
- **nftables, always (the nftables driver).** A table of its own, `inet kevaso-hostfirewall`, next to kni's `inet kevaso`.
  nftables runs every base chain of a hook and a drop in either is final, so this table only ever
  narrows what kni's lets through. No UFW layer. A host where UFW or firewalld is **active** is
  refused, at `kvoadm` install (its check) and by the agent (the Host's `HostFirewall` condition
  says `Conflict` and nothing is applied): either would rewrite the host's rules under Kevaso's.
  Installed and inactive is fine (Ubuntu's ufw unit runs with UFW disabled: only `Status: active`
  counts).
- **Input: policy drop.** What gets in:
  - replies (established, related) and the loopback;
  - SSH (22, and the port the Host's SSH annotation says), from anywhere: never locked out;
  - the mesh's WireGuard port (UDP 51820, or the Host's own), from the cluster's hosts' addresses
    only, kept current as hosts join and leave. With a host behind NAT in the cluster, from
    anywhere: such a host's packets come from an address no Host says, and WireGuard answers
    nothing to a packet that isn't from a peer it knows;
  - on a system node, the API (6443) from anywhere and etcd's peer port (2380) from the other system
    nodes;
  - DNS (53, UDP and TCP) to the addresses `Host.spec.network.dns` turns a listener on at (its
    internal or external IP), from anywhere: the operator's opt-in (ADR 0010 §5), and nothing for
    a host that lists none;
  - what reaches the host from inside: its silo bridge, the mesh's interfaces, the sandbox
    endpoint's interface, the container engines' bridges (each has its own rules: kni's for
    Kevaso's);
  - the ICMP a network needs (unreachable, too big, time exceeded, echo; IPv6 neighbour and router
    discovery) and a DHCP client's replies.
  IPv6 gets the same rules.
- **Forward.** A new connection from outside that no DNAT made is dropped. A HostPort Service's
  port is DNAT'd to its silo by kni, on the worker the silo runs on, to the port's `sources` only,
  and the opening follows the silo when it moves. A LoadBalancer Service is DNAT'd on its own
  address only, never the host's. A silo's port with no Service is reached by nothing outside.
- **Kept current.** The agent applies it whenever a Host changes and every 30 seconds (repairing
  drift; a db-only system node, which has no API, reads the Hosts from its own store every 10
  seconds and writes its condition there), in one step (one `nft -f` transaction for nftables), and keeps the rules it last applied in the data folder
  (`hostfirewall.<driver>`, so `hostfirewall.nftables`, 0600). A start applies those before it hears from the control plane, so a
  host that reboots while cut off is not left open. With none kept (a fresh or reset host), a start
  loads an open table first (`hostfirewall.Track`, before the join and the store): it drops nothing,
  but its conntrack rule makes the kernel track every connection from its first packet. Without
  it, a connection made before the rules (a joining etcd member's to its peers) is met mid-stream
  when they load: its replies look like new connections and are dropped until it is made again,
  which showed as a store that didn't answer for a while right after a system node rejoined.
  `kvoadm reset` removes the table with Kevaso's others.
- **Said on the Host.** The `HostFirewall` condition: `True Applied`, or `False` with `Conflict`,
  `Failed` (nft refused it) or `Off`. `kvo describe host` shows it on a `Firewall:` line.
- **What a host must take besides, said on its Host.** `spec.firewall.allow` lets in a port (or a
  range) over one protocol from the sources it lists only:
  `allow: [{ port: 9100, protocol: tcp, from: [10.0.0.0/8] }]`. Both protocol and from are
  required: an entry with no source would open nothing, so it is refused, and anyone is written out.
  An IPv4 source opens it over IPv4 and an IPv6 one over IPv6, so `0.0.0.0/0` is anyone over IPv4
  only and IPv6 needs `::/0` too. `spec.firewall.trust` lists interfaces whose traffic is let in
  like the mesh's (`trust: [eth1, vxlan100, wg*]`): an operator's own tunnel or private network,
  each name filtered by the operator, not by Kevaso. Both are the operator's to keep narrow: an
  opening from the cluster's private network still lets in whatever on that network is compromised.
- **Off is possible, never recommended.** `spec.firewall: { mode: off }` (on when absent; `on` says
  so) turns it off: the agent removes its rules and the kept file, so a restart loads nothing, and
  the condition says `Off`. It is not recommended on any host, not even one behind a private
  network: a host can be attacked from its own LAN. Nothing in Kevaso needs it off, and nothing
  should: what a host must take goes in `allow` and `trust`. With it off, `allow` and `trust` are
  refused (they would do nothing). kvoadm sets it with `--firewall=off` (`--firewall=on` back) on
  `system install`, `system add` and `worker install`; rerunning `worker install` with the flag
  changes an existing host. With it off, UFW or firewalld active is no longer refused at install:
  kvoadm's check warns that it is then the host's firewall and must let in SSH, the mesh port and,
  on a system node, 6443. `hostfirewall.On(host)` is the one place the switch is read.

## Not in it

- No rules a user writes: what a silo may reach is an EgressPolicy's, what may reach a silo its
  Services' `sources` and `allowFrom`.
- macOS hosts: a Mac worker's own firewall is the Mac's (pf), not this.
