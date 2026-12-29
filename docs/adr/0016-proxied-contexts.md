# ADR 0016: Proxied contexts: kvo through a program that holds the sign-in

**Status:** proposed, built · **Date:** 2026-12-29

## Context

Some people keep their sign-ins in a program that guards them (a vault, an agent on the same
machine) and want `kvo` to work through it. A kvo context always had a credential of its own, a
certificate or a login, so such a program had to look like a cluster: serve TLS on a local port,
give kvo a stand-in certificate, and edit the person's `config.yaml`. kvo could then not tell "it is
locked" from a broken connection.

## Decision

A context can be **proxied**: it names a Unix socket and the cluster behind it, and nothing else.

```yaml
contexts:
  work/home:
    proxy: /Users/bob/.some-program/kvo.sock   # full path
    cluster: home                              # what the proxy calls the cluster
    namespace: default                         # optional
```

- **No credential.** kvo sends none, stores none, and never signs in or renews for such a context.
  `kvo login`, `kvo logout`, `kvo plugin token` and `$KVO_TOKEN` are refused with it. A context with
  a proxy and a server, CA or credential is an error.
- **A socket, never a port.** The connection has no credential, so who may open it is the whole
  access check. The program keeps the socket in a folder only its user can enter (0700; the same by
  access list on Windows). A local port would be open to every account and to web pages.
- **config.d.** A program puts its contexts in a file of its own, `config.d/NAME.yaml` next to kvo's
  config, and removes them by removing the file. It never edits the person's config. Only proxied
  contexts are taken from there. The config's own context wins over one of the same name; what can't
  be used is reported and left out. `kvo ctx` and `kvo ns` choices stay in the config.
- **A current context that is gone is an error.** kvo doesn't fall back to another one, or to the
  dev server.

## Protocol

HTTP/1.1, no TLS, over the socket. A request is the API's own with `/clusters/NAME` in front:
`GET /clusters/home/apis/kevaso/v1/hosts`. Watches are long answers and exec, ssh and files are
`Upgrade: kevaso-exec`, as at a control plane. The proxy decides what it passes on, and adds its
sign-in.

What the proxy says for itself is an API error (`{"code", "reason", "message"}`) with one of these
reasons. kvo prints the message alone, so it is written for the person.

| reason | code | |
|---|---|---|
| `ProxyLocked` | 503 | its sign-ins are locked |
| `ProxyNotRunning` | 503 | it can't serve this now; kvo says it itself when nothing answers on the socket |
| `ProxyOff` | 403 | its owner switched this use off |
| `ProxySignedOut` | 401 | its sign-in to the cluster has ended |
| `ProxyRefused` | 403 | it doesn't pass this request on |
| `ProxyUnknownCluster` | 404 | it has no such cluster |
| `ProxyUnreachable` | 502 | it couldn't reach the cluster, or use its answer |

`api/client` has the reasons and `NewProxied(socket, cluster)`, for other programs too.

## Not in it

- No new kind of sign-in at the cluster: the proxy signs in as any user does.
- kvo plugins get a server and a CA from kvo, which a proxied context doesn't have: `kvo NAME` is
  refused with one.
