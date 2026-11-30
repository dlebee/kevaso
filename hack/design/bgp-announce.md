# Announcing shared addresses over BGP (ADR 0013)

A silo reached on a shared address (an IP whose class announces) runs on one worker at a time; that
worker puts the address's /32 on its loopback while the silo runs there. The worker's built-in
announcer (internal/drivers/bgp, from provider-linode's node side, itself after Linode's lelastic)
announces each such /32 to the peers of the **BGPPeering** that selects its Host, and withdraws it
as soon as it leaves the loopback (within 2s).

```yaml
apiVersion: kevaso/v1
kind: BGPPeering                       # cluster-scoped; written by a provider controller
metadata: { name: linode-us-ord }
spec:
  hostSelector: { kevaso.com/provider: linode, kevaso.com/region: us-ord }   # required
  localASN: 65001
  routerID: 10.0.0.1                   # IPv4
  peers:
    - { address: "2600:3c0f:18:34::1", asn: 65000, multihop: 16 }
  communities: ["65000:1"]
  timers: { connectRetry: 5, holdTime: 9, keepalive: 3 }   # the defaults
```

A worker follows at most one peering: none selecting it, it announces nothing; two, it announces
for neither and logs which. A changed peering restarts the announcer (its sessions close first, so
every route is withdrawn). The announcer listens on no port and takes no routes in. Workers read
BGPPeerings; only a cluster admin (or a provider controller's account bound to it) writes them.
