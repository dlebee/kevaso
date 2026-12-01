# Demo: secrets in a silo, and a key that never enters it (M7)

One host (control plane + worker). You put a password, an API token and a signing key in
`Secret`s, and a silo uses each its own way: an environment variable, a file the host writes, a file
that can be read once, its local endpoint, and signatures from a key that stays outside. An
`EgressPolicy` limits where the silo goes. Then a rotation. About 15 minutes, most of it the first
boot.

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

Refused: write-only. A silo can still use it.

## 3. A service account, its secrets, a policy and a silo

A silo that uses secrets runs as a `ServiceAccount`. Both you and that account need `use` on each
secret: it's checked when you apply the silo and at every delivery.

```bash
printf 'apiVersion: kevaso/v1\nkind: ServiceAccount\nmetadata: { name: agent, namespace: dev }\n---\napiVersion: kevaso/v1\nkind: Role\nmetadata: { name: agent-secrets, namespace: dev }\nrules:\n  - { verbs: [use], resources: [secrets], resourceNames: [api-key, db-password, validator-key] }\n---\napiVersion: kevaso/v1\nkind: RoleBinding\nmetadata: { name: agent-secrets, namespace: dev }\nroleRef: { kind: Role, name: agent-secrets }\nsubjects: [{ kind: ServiceAccount, name: agent }]\n---\napiVersion: kevaso/v1\nkind: EgressPolicy\nmetadata: { name: agent, namespace: dev }\nspec:\n  siloSelector: { app: agent }\n  egress:\n    - { to: httpbin.org }\n---\napiVersion: kevaso/v1\nkind: Silo\nmetadata: { name: agent, namespace: dev, labels: { app: agent } }\nspec:\n  runtime: cloud-hypervisor\n  serviceAccount: agent\n  vm: { image: ubuntu-24.04 }\n  resources: { requests: { cpu: 1, memory: 1Gi } }\n  disk: { size: 10Gi }\n  env:\n    - { name: DB_PASSWORD, valueFrom: { secretKeyRef: { name: db-password, key: password } } }\n  secrets:\n    - { name: db-password, key: password, deliver: file, path: /run/secrets/db }\n    - { name: api-key, key: token, deliver: once }\n    - { name: api-key, key: token }\n    - { name: validator-key, deliver: sign }\n' | bin/kvo apply -f -
```

The last two entries use the default, `broker`: the silo asks its local endpoint when it needs the
value.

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

## 6. Where it goes

```bash
bin/kvo exec silo agent -n dev -- curl -s --max-time 5 -o /dev/null -w '%{http_code}\n' https://httpbin.org/get
```

`200`: the policy lists httpbin.org.

```bash
bin/kvo exec silo agent -n dev -- curl -s --max-time 5 https://example.com
```

Nothing: a policy selects the silo, so it reaches only what the policies list. A silo no policy
selects reaches anything outside the cluster.

## 7. Rotate

```bash
printf 'demo-key-456' | bin/kvo secret set api-key -n dev --from-file token=- && printf 'n3w-pw' | bin/kvo secret set db-password -n dev --from-file password=- && sleep 2 && bin/kvo exec silo agent -n dev -- sh -c 'curl -sS -H "Kevaso-Local: 1" http://169.254.42.1/v1/secrets/api-key/token; echo; cat /run/secrets/db; echo'
```

`demo-key-456` and `n3w-pw`: the endpoint gives the new token, and the host rewrote the file. The
`once` file isn't given again.

## 8. The recovery key leaked

```bash
eval "$(awk '/^ *(Hostname|Port|User|IdentityFile) /{gsub(/"/,"",$2); print "SSH_"toupper($1)"="$2}' ~/.lima/kevaso-demo/ssh.config)" && bin/kvoadm kms rotate "$SSH_USER@$SSH_HOSTNAME" --ssh-port "$SSH_PORT" --ssh-key "$SSH_IDENTITYFILE" --host-key "$(limactl shell kevaso-demo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')" --new-recovery-key
```

A new master key and a new recovery key, printed once: the old recovery key opens nothing backed
up from now on. The secrets didn't change, and the silo didn't notice:

```bash
bin/kvo exec silo agent -n dev -- curl -sS -H 'Kevaso-Local: 1' http://169.254.42.1/v1/secrets/db-password/password
```

## 9. Clean up

```bash
limactl delete -f kevaso-demo && rm -rf ~/.kevaso
```
