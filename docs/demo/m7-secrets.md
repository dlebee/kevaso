# Demo: secrets in a silo, and a key that never enters it (M7)

One host (control plane + worker). You put a password, an API token and a signing key in
`Secret`s, and a silo uses each its own way: an environment variable, a file the host writes, a file
that can be read once, its local endpoint, signatures from a key that stays outside, and a header
added to its requests by its host (`proxy` and `intercept`). An `EgressPolicy` limits where the silo
goes. Then a rotation. About 15 minutes, most of it the first boot.

## 0. Build

```bash
go build -o bin/kvo ./cmd/kvo && go build -o bin/kvoadm ./cmd/kvoadm && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "-X kevaso.com/core/internal/version.Version=v0.3.1" -o bin/kevasod-linux-arm64 ./cmd/kevasod
```

## 1. A machine, a control plane and a worker

```bash
limactl create --name=kevaso-demo --vm-type=vz --nested-virt --cpus=4 --memory=6 --disk=60 --mount-none --tty=false template:ubuntu-24.04 && limactl start kevaso-demo
```

```bash
eval "$(awk '/^ *(Hostname|Port|User|IdentityFile) /{gsub(/"/,"",$2); print "SSH_"toupper($1)"="$2}' ~/.lima/kevaso-demo/ssh.config)" && PIN=$(limactl shell kevaso-demo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}') && bin/kvoadm init --ssh-key "$SSH_IDENTITYFILE" --cluster demo && bin/kvoadm system install --host "$SSH_USER@$SSH_HOSTNAME" --ssh-port "$SSH_PORT" --host-key "$PIN" --kevasod bin/kevasod-linux-arm64 --name hv1 --api-server https://127.0.0.1:6443 --worker --loop-storage 40G
```

At the end it prints a **recovery key** (`KVR1-…`), once. It's what restores secrets from a backup;
for the demo you can let it go.

## 2. Secrets, from stdin (never on the command line)

```bash
printf 'apiVersion: kevaso/v1\nkind: Namespace\nmetadata: { name: dev }\n' | bin/kvo apply -f - && printf 'demo-key-123' | bin/kvo create secret api-key -n dev --from-file token=- --write-only && printf 's3cret-pw' | bin/kvo create secret db-password -n dev --from-file password=- && bin/kvo create secret validator-key -n dev --type ed25519 --generate private-key
```

```bash
bin/kvo get secrets -n dev
```

`api-key` is write-only; `validator-key` was made on the server, and nobody, not even you, can
read it.

```bash
bin/kvo get secret api-key -n dev --reveal --key token
```

Refused: write-only. A silo can still use it. `--allow` limits the ways a silo may use a secret
(`--allow once,broker,proxy,intercept`; `proxy` and `intercept` are listed apart). Without it, every
way is allowed.

## 3. A policy and a silo

A silo may name any secret of its namespace: it needs no service account and no `use`. RBAC on
secrets is for the people who maintain them.

```bash
printf 'apiVersion: kevaso/v1\nkind: EgressPolicy\nmetadata: { name: agent, namespace: dev }\nspec:\n  siloSelector: { app: agent }\n  egress:\n    - { to: httpbin.org }\n---\napiVersion: kevaso/v1\nkind: Silo\nmetadata: { name: agent, namespace: dev, labels: { app: agent } }\nspec:\n  runtime: cloud-hypervisor\n  vm: { image: ubuntu-24.04 }\n  resources: { requests: { cpu: 1, memory: 1Gi } }\n  disk: { size: 10Gi }\n  env:\n    - { name: DB_PASSWORD, valueFrom: { secretKeyRef: { name: db-password, key: password } } }\n  secrets:\n    - { name: db-password, key: password, deliver: file, path: /run/secrets/db }\n    - { name: api-key, key: token, deliver: once }\n    - { name: api-key, key: token, deliver: proxy, to: { host: httpbin.org } }\n    - { name: api-key, key: token, deliver: intercept, to: { host: postman-echo.com } }\n    - { name: api-key, key: token }\n    - { name: validator-key, deliver: sign }\n' | bin/kvo apply -f -
```

An entry with no `deliver` is `broker`, the default: the silo asks its local endpoint when it needs
the value. `proxy` and `intercept` name one key and one host each (section 6).

```bash
bin/kvo describe silo agent -n dev
```

It lists each secret and how it comes in, and the policy that limits its egress.

```bash
bin/kvo watch silos -n dev
```

Wait for `phase=Running` (Ctrl-C to stop watching).

## 4. An environment variable, a file, a file read once

```bash
bin/kvo exec silo agent -n dev -- sh -lc 'echo $DB_PASSWORD; cat /run/secrets/db; echo'
```

The password twice: from the environment of a login shell (the host wrote it; root only), and from
a tmpfs file the host wrote.

```bash
bin/kvo exec silo agent -n dev -- sh -c 'cat /run/secrets/api-key/token; echo; cat /run/secrets/api-key/token 2>&1'
```

The token, then `No such file or directory`: a `once` file gives its value to its first reader and
is gone.

## 5. The local endpoint, and a key that stays outside

```bash
bin/kvo exec silo agent -n dev -- sh -c 'curl -sS -H "Kevaso-Local: 1" http://169.254.42.1/v1/secrets/api-key/token; echo; curl -sS -H "Kevaso-Local: 1" http://169.254.42.1/v1/secrets/db-password/password'
```

The token, asked for. Then an error: `db-password` is a file and an environment variable for this
silo, not a broker secret, so the endpoint doesn't give it.

```bash
bin/kvo exec silo agent -n dev -- sh -c "printf 'transfer 10 to alice' | curl -sS -H 'Kevaso-Local: 1' --data-binary @- http://169.254.42.1/v1/sign/validator-key"
```

A signature; the key stayed on the control plane.

## 6. A header the host adds: proxy and intercept

The key goes to one host as a header (`Authorization: Bearer VALUE` by default). It never enters
the silo.

`proxy`: the silo sends plain HTTP to its host's egress proxy, `http://169.254.42.1:3128`. The proxy
adds the header and calls `https://httpbin.org` itself. Kevaso sets no variable: you point the app
at the proxy, in whichever of three ways it takes:

- as a forward proxy: `HTTP_PROXY=http://169.254.42.1:3128` and `http://httpbin.org/…` URLs (plain
  `http://`: the proxy can't add a header to a CONNECT tunnel);
- as a base URL with the host in its path: `http://169.254.42.1:3128/proxy/httpbin.org`, what an
  SDK's base-URL setting takes (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, a client's `base_url`);
- as a base URL with `Host: httpbin.org`, for a client that lets you set the Host header.

On OpenShell the same proxy is at `https://10.66.0.1:15443/proxy/HOST`, with the header
`Kevaso-Token: $KEVASO_TOKEN` (OpenShell swaps in the silo's token).

```bash
bin/kvo exec silo agent -n dev -- sh -c 'HTTP_PROXY=http://169.254.42.1:3128 curl -sS http://httpbin.org/headers; curl -sS http://169.254.42.1:3128/proxy/httpbin.org/headers; curl -sS -H "Host: httpbin.org" http://169.254.42.1:3128/headers'
```

`"Authorization": "Bearer demo-key-123"`, three times. httpbin.org shows the header it got; a real API
wouldn't. A host with no `proxy` entry gets a 403, and an `https://` URL a 400: the proxy calls
https itself.

`intercept`: the silo's own HTTPS to postman-echo.com goes through the egress gate. The gate ends
TLS with a CA of this silo's own, which the host put in the silo's trust store.

```bash
bin/kvo exec silo agent -n dev -- sh -c 'curl -sS https://postman-echo.com/headers; echo; openssl x509 -in /etc/kevaso/intercept-ca.crt -noout -subject -enddate -ext nameConstraints'
```

The header again, then the CA: it can sign for postman-echo.com only (name constraints), and it
lasts a week. A successor comes with 3 days left and signs from 1 day left. Each silo has its own,
and it goes with the silo. The policy doesn't list postman-echo.com: a silo always reaches its own
`proxy` and `intercept` hosts.

A client that pins certificates, or trusts only its own CA list, refuses the gate:

```bash
bin/kvo exec silo agent -n dev -- curl -sS --max-time 5 --cacert /etc/ssl/certs/ISRG_Root_X1.pem https://postman-echo.com/headers; limactl shell kevaso-demo sudo journalctl -u kevasod --no-pager | grep 'refused Kevaso' | tail -1
```

curl fails, and the host's log says why and what to use instead: `proxy`, `broker` or `env`.

## 7. Where it goes

```bash
bin/kvo exec silo agent -n dev -- curl -s --max-time 5 -o /dev/null -w '%{http_code}\n' https://httpbin.org/get
```

`200`: the policy lists httpbin.org.

```bash
bin/kvo exec silo agent -n dev -- curl -s --max-time 5 https://example.com
```

Nothing: a policy selects the silo, so it reaches only what the policies list. A silo no policy
selects reaches anything outside the cluster.

## 8. Rotate

```bash
printf 'demo-key-456' | bin/kvo secret set api-key -n dev --from-file token=- && printf 'n3w-pw' | bin/kvo secret set db-password -n dev --from-file password=- && sleep 2 && bin/kvo exec silo agent -n dev -- sh -c 'curl -sS -H "Kevaso-Local: 1" http://169.254.42.1/v1/secrets/api-key/token; echo; cat /run/secrets/db; echo'
```

`demo-key-456` and `n3w-pw`: the endpoint gives the new token, and the host rewrote the file. The
`once` file isn't given again.

## 9. The recovery key leaked

```bash
eval "$(awk '/^ *(Hostname|Port|User|IdentityFile) /{gsub(/"/,"",$2); print "SSH_"toupper($1)"="$2}' ~/.lima/kevaso-demo/ssh.config)" && bin/kvoadm kms rotate "$SSH_USER@$SSH_HOSTNAME" --ssh-port "$SSH_PORT" --ssh-key "$SSH_IDENTITYFILE" --host-key "$(limactl shell kevaso-demo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')" --new-recovery-key
```

A new master key and a new recovery key, printed once: the old recovery key opens nothing backed
up from now on. The secrets didn't change, and the silo didn't notice:

```bash
bin/kvo exec silo agent -n dev -- curl -sS -H 'Kevaso-Local: 1' http://169.254.42.1/v1/secrets/db-password/password
```

## 10. Clean up

```bash
limactl delete -f kevaso-demo && rm -rf ~/.kevaso
```
