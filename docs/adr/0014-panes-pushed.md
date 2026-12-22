# ADR 0014: Panes are pushed to the local endpoint

**Status:** accepted · **Date:** 2026-12-01 · **Supersedes:** ADR 0009 §4 · **Design:** §10.1

## Context

Pull needed every silo to run a web server at a port in its spec, and the host to poll it.
Push is one HTTP call from any program. Design §10.1 was push. The in-silo helper stays gone
(ADR 0009): nothing of Kevaso's inside the silo. There are no users of the pull path, so it is
deleted.

## Decision

Panes go to the local endpoint, `http://169.254.42.1` (ADR 0009 §1), or to the sandbox
endpoint for an OpenShell silo, `https://10.66.0.1:15443`. The header rules are the
same as every other route: `Kevaso-Local: 1`, the endpoint's Host, no
`Origin` and no `Sec-Fetch-*`. An OpenShell silo also sends `Kevaso-Token: $KEVASO_TOKEN`.
Errors are `application/json` `{"error": "…"}`.

### Routes

| Route | Answer |
|---|---|
| `POST /v1/panes`, `Content-Type: application/json`, body `{"panes": [REPORT, …]}` | `204` |
| `PUT /v1/panes/bundles/sha256:HEX`, body = the bundle | `204` |

Report fields are design §10.1: `pane`, `kind`, `title`, `state`, `progress`, `message`,
`fields`, `bundle`, `data`, `ttl`. `silo` and `siloUID` are ignored. Upload a bundle before the
html report that names it. A bundle is ADR 0007: at most 512 KiB, a ustar with `index.html` or
one HTML file. The digest in the path is `sha256:` and 64 hex digits. Anything else is no such
route. The host weighs and hashes the body. It does not open the archive.

### Statuses

| Status | Meaning |
|---|---|
| `204` | accepted |
| `400` | malformed, a bad report, or the bundle's sha256 is not the path. A cut-off |
| `403` | panes are off, or the kind is not allowed. Kind is a cut-off. Panes off is not |
| `404` | not a silo of this host, or no such route |
| `405` | wrong method |
| `409` | the control plane refused it (an html report whose bundle was not uploaded). Not a cut-off |
| `413` | too big, or too many. A cut-off |
| `415` | not `application/json`. Not a cut-off |
| `429` | too fast, or while cut off (`Retry-After`). Too fast is a cut-off |
| `503` | the control plane can't be reached, or this host is held. Not a cut-off |

More than 8 requests at once is the endpoint's own `429` (ADR 0009). That is not a cut-off.

### Identity

Who is pushing is the arrival point: the source address on the bridge, exactly ADR 0009 §1,
or the identity token on the sandbox endpoint. Nothing in the request body names the silo.

### Opt-in

`spec.panes` is `allow` and `maxPanes`. `allow` is `status` and `html`. The default is `status`.
`maxPanes` defaults to 4 and is at most 16. When `spec.panes` is set, `NeedsEndpoint` is true and
the silo may push. When it is absent, `POST /v1/panes` is `403` if the silo reaches the endpoint
for something else. Otherwise its packets to the address are dropped, as before.

### Limits

The host checks these before it relays anything. A push is at most `maxPanes` × (16 KiB + 64 KiB
+ 1 KiB), and at most `maxPanes` reports. The kind must be in `allow`. `internal/panes` Check
covers names, sizes, states, a TTL of at most 1h, and `data` nested at most 32 deep. A report with no `ttl` gets 1m, so a silo
that stops pushing goes stale. Each report takes one token, at the control plane's limits (4/s,
burst 8). An empty push costs one. A bundle is 1 byte to 512 KiB, and its sha256 must be the path.

### Cut-off

A `400`, a `403` for kind, a `413`, or a rate `429` cuts the silo off. Further pushes are `429`
for a minute. The next refusal, after that ends, lasts twice as long, up to 15 minutes. A good
push after the wait ends resets it. Its panes go stale meanwhile. The silo's `Panes` condition
is `True` `Pushed`, or `False` `CutOff` with why.

### TTL

An unchanged report is relayed again only once it is halfway to its TTL.

### Runtimes

This works wherever the silo can reach its host's endpoint: `cloud-hypervisor`, `docker` and
`podman` at the local endpoint, and OpenShell (`openshell`, `openshell-container`) at the
sandbox endpoint (`https://10.66.0.1:15443`, header `Kevaso-Token: $KEVASO_TOKEN`). Tart
gives the silo no cluster address, so the condition says `NoAddress`. Reaching the endpoint
from Tart is separate work.

### Examples

```sh
curl -fsS -H 'Kevaso-Local: 1' -H 'Content-Type: application/json' --data-binary '{"panes":[{"pane":"build","kind":"status","state":"running","progress":0.4}]}' http://169.254.42.1/v1/panes
curl -fsS -X PUT -H 'Kevaso-Local: 1' --data-binary @bundle.tar "http://169.254.42.1/v1/panes/bundles/sha256:$(sha256sum bundle.tar | cut -d' ' -f1)"
```

## Consequences

- A program pushes panes with one HTTP call. The image needs no web server and nothing of Kevaso's.
- A silo that stops pushing goes stale after its TTL. That is one minute when it set none.
- A bad push cuts the silo off. The control plane being down, or refusing one report, does not.
- Tart cannot push until the endpoint is reachable there.

## Removed

`spec.panes.http`, `spec.panes.every`, the host's fetcher (`PaneFetcher`), and the `Panes` reason
`Unreachable`.
