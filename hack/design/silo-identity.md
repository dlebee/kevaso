# A silo's identity for the cluster API (ADR 0013)

A silo names a service account in its namespace (`spec.serviceAccount`; no default, and naming one
needs no permission of its own). Its host then writes, in the silo, and keeps fresh:

| file | what |
|---|---|
| `/run/kevaso/serviceaccount/token` | a token for the account, bound to the silo (its name and UID), valid an hour |
| `/run/kevaso/serviceaccount/ca.crt` | the cluster's CA |
| `/run/kevaso/serviceaccount/namespace` | the silo's namespace |
| `/run/kevaso/serviceaccount/server` | `http://169.254.42.1/api`: the API from inside the silo |

The files are deliveries the control plane's broker hands the silo's host, like a Grant's file
secrets (tmpfs only, written atomically). Their version turns every 30 minutes, so the host
writes a new token within a resync (30s) of that; a token is good for an hour. A token stops
working as soon as its silo is deleted (or re-made under the same name), no longer names the
account, or the account is deleted. An account that doesn't exist yet gives no files.

The host's endpoint (`169.254.42.1`, reachable only from the silo's own port) passes a request
under `/api/` on to the API with the silo's `Authorization` header and nothing else of it: a
client with no certificate of the host's. Only `/api/apis/…`, `/api/auth/whoami` and
`/api/auth/can-i` are passed; a silo that doesn't run as an account is refused; a watch streams
for as long as it lasts. Every request needs `Kevaso-Local: 1`, as every endpoint request does.

In Go: `client.InCluster("")` (api/client) is that client; `controller.LeaderElector`
(sdk/controller) runs a controller's work on one copy at a time through a `LeaderLease` (namespaced:
holder, leaseDurationSeconds, acquireTime, renewTime, transitions). A copy stops leading when its
lease is taken, or when it can't renew it before it would expire for the others.

What the account may do is its roles: in `kevaso-system` a cluster admin binds them.
