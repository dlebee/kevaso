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
    proxy:
      socket: /Users/bob/.some-program/kvo.sock  # full path
      cluster: home                              # what the proxy calls the cluster
    namespace: default                           # optional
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
- **Never picked by surprise.** A file in config.d can't set the current context (a
  `current-context` there is ignored), and kvo never takes a context from there on its own, not
  even when it is the only one. Only `kvo ctx NAME`, which writes the person's config, picks it.
- **Everyday contexts only.** An admin's sign-in is kvoadm's, below: kvo never uses one through a
  proxy of its own accord.
- **Only the person's own files and sockets.** On Unix, a file in config.d (or config.d itself)
  that another account owns, or that other accounts can write, is skipped with a warning, as is
  anything but a regular file of at most 1 MiB (a FIFO never blocks kvo), and kvo won't use a socket
  another account owns. Names, paths and the proxy's messages are printed with control characters
  taken out, and as one line each. A context with no name is refused.
- **Plugins** get the proxy instead of a server: `KVO_PLUGIN_PROXY_SOCKET` and
  `KVO_PLUGIN_PROXY_CLUSTER`, with `KVO_PLUGIN_SERVER` and `KVO_PLUGIN_CA_FILE` empty, and connect
  with `api/client.NewProxied`. `kvo plugin token` is refused: there is no token to hand out.

### kvoadm

A program that holds a cluster's admin sign-in says so in a file of its own in
`~/.kevaso/clusters.d/` (`$KVOADM_HOME/clusters.d/`), never in the cluster's folder, which may be a
team's repository. An entry names the folder it is for:

```yaml
clusters:
  home:
    dir: /Users/bob/infra/clusters/home   # the cluster folder, a full path
    ca: sha256:…                          # the cluster CA's fingerprint
    proxy:
      socket: /Users/bob/.some-program/kvoadm.sock
      cluster: home
```

- **The folder, its name and its CA.** cluster.yaml is the team's file, so what it says alone never
  picks whose admin sign-in is used. An entry counts only for the folder its `dir` names (the same
  folder however its path is spelled: links, case, Unicode form), and only while that folder's cluster.yaml has the entry's name and CA. Another folder
  that calls itself the same cluster gets nothing from it; the folder itself, changed to another
  name or CA, is refused.
- Files named `*.yaml` or `*.yml` are read, one YAML document each; an editor's lock file (`.#…`)
  and macOS's metadata (`._…`) are not. A `dir` that can't be looked at stops every folder. A folder that is there but can't be loaded never counts as "no
  folder": SSH stays refused.
- The same ownership rules as config.d apply to these files and the socket. A file in clusters.d
  that can't be read (another account's, others can write it, an unknown field, broken YAML) is an
  error for every folder until it is fixed or removed: no folder falls back to SSH or a credential.
- `kvoadm init --from` refuses for a cluster whose CA an entry names, in any folder.
- What kvoadm sends to the control plane goes to the socket, in the form above, with no
  credential. `kvoadm kvo` writes a kvo-admin.yaml whose context is the same proxy, and which doesn't read a
  config.d (`ignore-config-d: true`): the folder may be a repository that ships one.
- **No SSH.** The program holds the admin's SSH key too, and nothing passes SSH through a proxy
  yet: every command that would log in to a machine is refused on the folder it acts on, before any
  key is looked for. A folder that doesn't load (a merge conflict in its cluster.yaml) still counts
  when an entry names it. `kvoadm init --from` is the exception: which cluster it rebuilds is known
  only from the machines, so it reads them over SSH first, and refuses before it writes anything.
- kvoadm writes no admin credential beside a proxy, and a local.yaml that names one as well is an
  error: keep one.
- An entry that can't be used (two entries for one folder, no dir or CA, a socket that isn't a full
  path) still counts as a proxy, and every use says why: nothing falls back to a credential or to SSH.
- Otherwise the proxy decides what passes: what it refuses is its `ProxyRefused`.

## Protocol

HTTP/1.1, no TLS, over the socket. A request is the API's own with `/clusters/NAME` in front:
`GET /clusters/home/apis/kevaso/v1/hosts`. Watches are long answers and exec, ssh and files are
`Upgrade: kevaso-exec`, as at a control plane. The proxy decides what it passes on, and adds its
sign-in.

What the proxy says for itself is an API error (`{"code", "reason", "message"}`) with one of these
reasons, and the header `Kevaso-Proxy-Answer: REASON`. The proxy takes that header off everything
the cluster answers (early answers and trailers too), so a reason is the proxy's only with the
header: the cluster can't speak for the proxy, or the other way round. kvo prints the message
alone, cleaned, so it is written for the person; a reason it doesn't know, with the header, is
printed the same way.

| reason | code | |
|---|---|---|
| `ProxyLocked` | 503 | its sign-ins are locked |
| `ProxyNotRunning` | 503 | it can't serve this now; kvo says it itself when nothing answers on the socket |
| `ProxyOff` | 403 | its owner switched this use off |
| `ProxySignedOut` | 401 | its sign-in to the cluster has ended |
| `ProxyRefused` | 403 | it doesn't pass this request on |
| `ProxyUnknownCluster` | 404 | it has no such cluster |
| `ProxyUnreachable` | 502 | it couldn't reach the cluster, or use its answer |

**No redirects.** A proxy answers a redirect from the cluster with an error of its own, never
passes one on, and kvo (and `api/client.NewProxied`) never follows one on the socket: on the same
socket it could name another cluster, which the proxy would sign in to.

**This user's program only.** On macOS and Linux, `NewProxied` asks the connected socket who is at
the other end and refuses a program of another account; kvo also refuses a socket file another
account owns. On Windows the socket's folder access list is the check.

A proxy ends the watches and streams it passes on when it locks, is switched off, or its sign-in
ends: what was open stops with the access. A command that then asks again gets the reason.

`api/client` has the reasons and `NewProxied(socket, cluster)`, for other programs too.

## Not in it

- No new kind of sign-in at the cluster: the proxy signs in as any user does.
- No port, and no proxy for SSH.
