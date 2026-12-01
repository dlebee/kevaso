# Example operator: sessions

An operator that adds two kinds, `SessionTemplate` and `Session` (`sessions.example.dev/v1`), and
the controller for them: each Session gets `spec.replicas` silos (default 1) made from its
template, named `SESSION-0`, `SESSION-1`, …, and its status says which exist and how far along
they are. An operator is a custom kind plus a silo running its controller (brainstorm §6, rule
2): nothing is installed on the hosts; a cluster admin applies it with kvo.

| File | What it is |
|---|---|
| `kinds.yaml` | The two `KindDefinition`s (a scale subresource, a transition rule: the template can't change) |
| `policies.yaml` | A `ValidationPolicy` on sessions |
| `operator.yaml` | Its namespace, the controller's ServiceAccount, its ClusterRole and Role (its LeaderLease) with their bindings, and the SiloSet running the controller |
| `Dockerfile` | The controller's image |
| `session/` | The controller, on `kevaso.com/core/api` and `kevaso.com/core/sdk` only: `client.InCluster` (the silo's service account) and `controller.LeaderElector` (one copy acts) |
| `cmd/kevaso-operator-session/` | Its program |
| `sample.yaml` | A template and a session |

Nothing publishes the controller's image: build it from core's root, push it where the cluster's
workers pull from, and name it in `operator.yaml` (IMAGE), by its digest:

```bash
docker buildx build --platform linux/amd64,linux/arm64 -f examples/operator-session/Dockerfile -t REGISTRY/kevaso-operator-session:dev --push .
```

A private registry needs a pull secret on the SiloSet's template (examples/08-images-and-registries.yaml).

Apply it, try it, and remove it:

```bash
kvo apply -f examples/operator-session/kinds.yaml
```

```bash
kvo apply -f examples/operator-session/policies.yaml
```

```bash
kvo apply -f examples/operator-session/operator.yaml
```

```bash
kvo apply -f examples/operator-session/sample.yaml -n dev
```

```bash
kvo get sessions -n dev
```

```bash
kvo scale session fix-login-bug --replicas 2 -n dev
```

```bash
kvo delete session fix-login-bug -n dev
```

```bash
kvo delete sessiontemplate claude -n dev
```

Then the operator itself: its cluster role binding first (a namespace that a binding outside it
still names can't be deleted), then its namespace (the SiloSet, the service account, its Role and
binding go with it), its cluster role, its policy and its kinds.

```bash
kvo delete clusterrolebinding sessions-controller
```

```bash
kvo delete namespace sessions-system --yes
```

```bash
kvo delete clusterrole sessions-controller
```

```bash
kvo delete validationpolicy sessions-not-in-system
```

```bash
kvo delete kinddefinition sessions.example.dev
```

```bash
kvo delete kinddefinition sessiontemplates.example.dev
```
