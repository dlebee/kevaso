package apiserver

import (
	"fmt"
	"strings"

	"cel.dev/cel-go/cel"
)

// Rule is a CEL validation rule over the object (`self`), like Kubernetes' x-kubernetes-validations.
// Built-in kinds use them, and KindDefinitions will declare their own (M17).
type Rule struct {
	Expr    string
	Message string
}

// builtinRules are the CEL rules of the built-in kinds. Field types, names and unknown fields are
// checked before these run (strict decoding into the Go types).
var builtinRules = map[string][]Rule{
	"Silo": {
		{`self.spec.runtime in ['cloud-hypervisor', 'openshell', 'docker', 'podman', 'openshell-container', 'tart']`,
			"spec.runtime must be one of cloud-hypervisor, openshell, docker, podman, openshell-container, tart"},
		{`!has(self.spec.resources) || !has(self.spec.resources.cpu) || self.spec.resources.cpu >= 0`,
			"spec.resources.cpu can't be negative"},
		{`!has(self.spec.tolerations) || self.spec.tolerations.all(t, t.key != '')`,
			"every toleration needs a key"},
		{`!has(self.spec.tolerations) || self.spec.tolerations.all(t, !has(t.effect) || t.effect in ['NoSchedule', 'PreferNoSchedule'])`,
			"toleration effect must be NoSchedule or PreferNoSchedule"},
		{`!has(self.spec.init) || (has(self.spec.init.steps) && self.spec.init.steps.size() > 0 && self.spec.init.steps.all(s, s.name != '' && s.run != ''))`,
			"every init step needs a name and something to run"},
		{`!has(self.spec.init) || !has(self.spec.init.when) || self.spec.init.when in ['firstBoot', 'everyBoot']`,
			"init.when must be firstBoot or everyBoot"},
		{`!has(self.spec.init) || !has(self.spec.init.steps) || self.spec.init.steps.all(a, self.spec.init.steps.exists_one(b, b.name == a.name))`,
			"init step names must be unique"},
		{`!has(self.spec.availability) || !has(self.spec.availability.onHostLoss) || self.spec.availability.onHostLoss in ['Wait', 'Recreate', 'Move']`,
			"availability.onHostLoss must be Wait, Recreate or Move"},
		{`!has(self.spec.volumes) || self.spec.volumes.all(v, v.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$') && v.mountPath.matches('^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$') && !v.mountPath.matches('(^|/)[.][.]?(/|$)') && (!has(v.class) || v.class.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')))`,
			"every volume needs a name (lower-case letters, digits, -), an absolute mountPath of letters, digits, . _ - and / (no . or .. part), and a class: local, or a plugin's (e.g. linode-block)"},
		{`!has(self.spec.volumes) || self.spec.volumes.all(v, !has(v.class) || v.class == 'local' || (has(v.size) && v.size != ''))`,
			"a volume on a plugin's storage class needs a size (e.g. 10Gi)"},
		{`!has(self.spec.volumes) || self.spec.volumes.all(a, self.spec.volumes.exists_one(b, b.name == a.name))`,
			"volume names must be unique"},
		{`!has(self.spec.volumes) || self.spec.volumes.all(v, (has(v.claim) && v.claim != '') || !has(v.class) || v.class == 'local')`,
			"a volume on a provider's storage class is a VolumeClaim's: make the claim, then name it here (claim: NAME)"},
		{`!has(self.spec.volumes) || self.spec.volumes.all(v, !has(v.claim) || v.claim == '' || v.claim.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$'))`,
			"a volume's claim is a VolumeClaim's name (lower-case letters, digits, -)"},
		{`!has(self.spec.update) || !has(self.spec.update.strategy) || self.spec.update.strategy in ['StopFirst', 'StartFirst']`,
			"update.strategy must be StopFirst or StartFirst"},
		{`!has(self.spec.update) || !has(self.spec.update.strategy) || self.spec.update.strategy != 'StartFirst'`,
			"update.strategy StartFirst on a single silo needs its disk cloned, which comes with moves (M14); use StopFirst, or a SiloSet, whose update.strategy StartFirst starts extra instances first"},
		{`!has(self.spec.exclusive) || !self.spec.exclusive || !has(self.spec.availability) || !has(self.spec.availability.onHostLoss) || self.spec.availability.onHostLoss == 'Wait'`,
			"exclusive: true forbids automatic failover: onHostLoss must be Wait (a move is manual, once the old copy is provably stopped)"},
		{`!has(self.spec.daemons) || self.spec.daemons.all(d, d.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$') && d.run != '' && (!has(d.restart) || d.restart in ['always', 'onFailure', 'never']))`,
			"every daemon needs a name (lower-case letters, digits, -), something to run, and restart: always, onFailure or never"},
		{`!has(self.spec.daemons) || self.spec.daemons.all(a, self.spec.daemons.exists_one(b, b.name == a.name))`,
			"daemon names must be unique"},
		{`!has(self.spec.upkeep) || self.spec.upkeep.all(u, u.name != '' && u.every != '' && u.check != '' && u.fix != '')`,
			"every upkeep task needs a name, every (e.g. 6h), a check and a fix"},
		{`!has(self.spec.upkeep) || self.spec.upkeep.all(a, self.spec.upkeep.exists_one(b, b.name == a.name))`,
			"upkeep names must be unique"},
		{`!has(self.spec.panes) || !has(self.spec.panes.allow) || self.spec.panes.allow.all(k, k in ['status', 'html'])`,
			"panes.allow: status, html"},
		{`!has(self.spec.panes) || !has(self.spec.panes.maxPanes) || (self.spec.panes.maxPanes >= 0 && self.spec.panes.maxPanes <= 16)`,
			"panes.maxPanes: 0 to 16"},
		{`!has(self.spec.panes) || (has(self.spec.panes.http) && has(self.spec.panes.http.port) && self.spec.panes.http.port >= 1 && self.spec.panes.http.port <= 65535)`,
			"panes needs http.port (1 to 65535): where the silo answers its host's pane requests; without spec.panes there are none"},
		{`!has(self.spec.panes) || !has(self.spec.panes.http) || !has(self.spec.panes.http.path) || (self.spec.panes.http.path.startsWith('/') && self.spec.panes.http.path.size() <= 200 && !self.spec.panes.http.path.contains('?') && !self.spec.panes.http.path.contains('#'))`,
			"panes.http.path: an absolute path (starting with /), no query, at most 200 characters"},
		{`!has(self.spec.container) || !has(self.spec.container.pull) || (has(self.spec.container.pull.secrets) && self.spec.container.pull.secrets.size() > 0 && self.spec.container.pull.secrets.size() <= 16 && self.spec.container.pull.secrets.all(n, n != ''))`,
			"container.pull needs secrets: 1 to 16 registry secrets in the namespace, tried in order before the service account's"},
		{`!has(self.spec.placement) || !has(self.spec.placement.spread) || (self.spec.placement.spread.by in ['host', 'zone', 'region'] && has(self.spec.placement.spread.selector) && self.spec.placement.spread.selector.size() > 0)`,
			"placement.spread needs by (host, zone or region) and a selector"},
		{`!has(self.spec.openshellPolicies) || (self.spec.openshellPolicies.size() <= 32 && self.spec.openshellPolicies.all(n, n.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')))`,
			"openshellPolicies: at most 32 names, each a lower-case name (letters, digits, -)"},
		{`!has(self.spec.openshellPolicies) || self.spec.openshellPolicies.all(a, self.spec.openshellPolicies.exists_one(b, b == a))`,
			"openshellPolicies names must be unique"},
	},
	"VMImage": {
		{`has(self.spec.versions) && self.spec.versions.size() > 0`, "a VMImage needs at least one version"},
		{`self.spec.versions.all(v, v.name.matches('^[A-Za-z0-9][-._A-Za-z0-9]*$'))`,
			"every version needs a name (letters, digits, '.', '_', '-')"},
		{`self.spec.versions.all(a, self.spec.versions.exists_one(b, b.name == a.name))`, "version names must be unique"},
		{`self.spec.versions.all(v, has(v.disk))`,
			"every version is a bootable disk (url and sha256): VMImages are disks for cloud-hypervisor; a container silo names a registry reference in container.image instead"},
		{`self.spec.versions.all(v, !has(v.disk) || (v.disk.url.startsWith('https://') && v.disk.sha256.matches('^[0-9a-fA-F]{64}$')))`,
			"a disk needs an https:// url and its sha256 (64 hex digits): hosts check what they fetch"},
	},
	"SiloSet": {
		{`self.spec.instances >= 0 && (!has(self.spec.standby) || self.spec.standby >= 0)`, "instances and standby can't be negative"},
		{`!has(self.spec.volumeClaimTemplates) || self.spec.volumeClaimTemplates.all(c, c.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$') && c.spec.class.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$') && c.spec.class != 'local' && c.spec.size != '' && (!has(c.spec.volume) || c.spec.volume == ''))`,
			"every volumeClaimTemplate needs a name, a provider's class (not local) and a size, and names no Volume (each instance's claim gets its own)"},
		{`!has(self.spec.volumeClaimTemplates) || self.spec.volumeClaimTemplates.all(a, self.spec.volumeClaimTemplates.exists_one(b, b.name == a.name))`,
			"volumeClaimTemplate names must be unique"},
		{`!has(self.spec.spread) || self.spec.spread in ['host', 'zone', 'region']`, "spread must be host, zone or region"},
		{`!has(self.spec.upgradePolicy) || self.spec.upgradePolicy in ['Manual', 'Rolling']`, "upgradePolicy must be Manual or Rolling"},
		{`!has(self.spec.scaleInPolicy) || self.spec.scaleInPolicy in ['NewestFirst', 'OldestFirst']`, "scaleInPolicy must be NewestFirst or OldestFirst"},
		{`!has(self.spec.update) || !has(self.spec.update.strategy) || self.spec.update.strategy in ['StopFirst', 'StartFirst']`,
			"update.strategy must be StopFirst or StartFirst"},
		{`!has(self.spec.update) || ((!has(self.spec.update.maxUnavailable) || self.spec.update.maxUnavailable >= 0) && (!has(self.spec.update.maxSurge) || self.spec.update.maxSurge >= 0))`,
			"update.maxUnavailable and update.maxSurge can't be negative"},
		{`!has(self.spec.template.exclusive) || !self.spec.template.exclusive || !has(self.spec.update) || ((!has(self.spec.update.strategy) || self.spec.update.strategy == 'StopFirst') && (!has(self.spec.update.maxSurge) || self.spec.update.maxSurge == 0))`,
			"exclusive instances update one at a time, stop-first: never two copies, so no StartFirst or maxSurge"},
		{`!has(self.spec.template.labels) || self.spec.template.labels.all(k, !k.startsWith('kevaso.com/'))`,
			"template.labels can't use kevaso.com/ labels: the set sets those"},
		{`self.metadata.name.size() <= 56`, "a SiloSet's name is at most 56 characters (its instances add -N)"},
	},
	"Service": {
		{`has(self.spec.selector) && self.spec.selector.size() > 0`, "spec.selector is required: the labels of the silos it serves"},
		{`has(self.spec.ports) && self.spec.ports.size() > 0 && self.spec.ports.all(p, p.name != '' && p.port >= 1 && p.port <= 65535 && (!has(p.protocol) || p.protocol in ['TCP', 'UDP']))`,
			"every port needs a name, a port from 1 to 65535, and protocol TCP or UDP"},
		{`self.spec.ports.all(a, self.spec.ports.exists_one(b, b.name == a.name))`, "port names must be unique"},
		{`!has(self.spec.routeWhen) || self.spec.routeWhen in ['ready', 'running']`,
			"routeWhen must be ready or running"},
	},
	"Secret": {
		{`!has(self.spec.type) || self.spec.type in ['opaque', 'ed25519', 'ecdsa-p256', 'registry']`,
			"spec.type must be opaque, ed25519, ecdsa-p256 or registry"},
		{`!has(self.spec.type) || self.spec.type != 'registry' || (has(self.spec.server) && self.spec.server != '' && has(self.spec.username) && self.spec.username != '')`,
			"a registry secret needs spec.server (the registry host, e.g. ghcr.io) and spec.username; its value is the password or token"},
		{`(has(self.spec.type) && self.spec.type == 'registry') || (!has(self.spec.server) && !has(self.spec.username))`,
			"spec.server and spec.username are for type: registry"},
		{`!has(self.spec.type) || self.spec.type != 'registry' || ((!has(self.spec.allowedDelivery) || self.spec.allowedDelivery.size() == 0) && (!has(self.spec.generate) || self.spec.generate == ''))`,
			"a registry secret is never delivered to a silo (only a host's agent gets it, for a pull) and isn't generated: drop allowedDelivery and generate"},
		{`!has(self.spec.allowedDelivery) || self.spec.allowedDelivery.all(m, m in ['broker', 'inject', 'file', 'env', 'sign'])`,
			"spec.allowedDelivery: broker, inject, file, env or sign"},
		{`!has(self.spec.type) || self.spec.type in ['opaque', 'registry'] || !has(self.spec.valueReadable) || !self.spec.valueReadable`,
			"a signing key is never readable: drop valueReadable"},
		{`!has(self.spec.type) || self.spec.type in ['opaque', 'registry'] || !has(self.spec.allowedDelivery) || self.spec.allowedDelivery.all(m, m == 'sign')`,
			"a signing key is only used through sign: allowedDelivery can only be [sign]"},
		{`!has(self.spec.generate) || self.spec.generate == '' || (!has(self.spec.data) && !has(self.spec.setData))`,
			"spec.generate and spec.data don't go together: the server makes the key"},
	},
	"Grant": {
		{`has(self.spec.egress) || has(self.spec.secrets) || has(self.spec.operations)`,
			"a grant needs egress, secrets or operations"},
		{`!has(self.spec.secrets) || self.spec.secrets.all(s, s.name != '' && (!has(s.deliver) || s.deliver in ['broker', 'inject', 'file', 'env']))`,
			"every grant secret needs a name, and deliver: broker, inject, file or env (signing keys go in operations.sign)"},
		{`!has(self.spec.secrets) || self.spec.secrets.all(s, !has(s.deliver) || s.deliver != 'inject' || (has(s.to) && s.to.host != ''))`,
			"deliver: inject needs to.host: the destination the gate adds it to"},
		{`!has(self.spec.secrets) || self.spec.secrets.all(s, !has(s.to) || (has(s.deliver) && s.deliver == 'inject'))`,
			"to goes with deliver: inject"},
		{`!has(self.spec.secrets) || self.spec.secrets.all(s, !has(s.path) || (has(s.deliver) && s.deliver == 'file'))`,
			"path goes with deliver: file"},
		{`!has(self.spec.secrets) || self.spec.secrets.all(s, !has(s.env) || (has(s.deliver) && s.deliver in ['env', 'inject']))`,
			"env goes with deliver: env (or inject, on OpenShell: the variable holding the placeholder)"},
		{`!has(self.spec.operations) || !has(self.spec.operations.sign) || self.spec.operations.sign.keyRef != ''`,
			"operations.sign needs a keyRef"},
		{`!has(self.spec.requires) || !has(self.spec.requires.assurance) || self.spec.requires.assurance in ['host', 'vtpm', 'confidential']`,
			"requires.assurance must be host, vtpm or confidential"},
		{`!has(self.spec.secrets) || self.spec.secrets.all(s, !has(s.approval) || !has(s.approval.required) || !s.approval.required || !has(s.deliver) || s.deliver in ['broker', 'inject'])`,
			"approval works with deliver: broker or inject (and operations.sign): once a value sits in a file or an env var, nothing can ask again"},
	},
	"OpenShellPolicy": {
		{`has(self.spec.networkPolicies) && self.spec.networkPolicies.size() > 0 && self.spec.networkPolicies.size() <= 32`,
			"an OpenShellPolicy needs 1 to 32 network policies"},
		{`!has(self.spec.networkPolicies) || self.spec.networkPolicies.all(p, p.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$'))`,
			"every network policy needs a name (lower-case letters, digits, -)"},
		{`!has(self.spec.networkPolicies) || self.spec.networkPolicies.all(a, self.spec.networkPolicies.exists_one(b, b.name == a.name))`,
			"network policy names must be unique"},
		{`!has(self.spec.networkPolicies) || self.spec.networkPolicies.all(p, has(p.endpoints) && p.endpoints.size() > 0 && p.endpoints.size() <= 16)`,
			"every network policy needs 1 to 16 endpoints"},
		{`!has(self.spec.networkPolicies) || self.spec.networkPolicies.all(p, !has(p.endpoints) || p.endpoints.all(e, e.host != '' && e.port >= 1 && e.port <= 65535 && (!has(e.protocol) || e.protocol == 'rest') && (!has(e.access) || e.access in ['read-only', 'read-write'])))`,
			"every endpoint needs a host, a port from 1 to 65535, protocol rest or none, and access read-only, read-write or none"},
		{`!has(self.spec.networkPolicies) || self.spec.networkPolicies.all(p, !has(p.binaries) || (p.binaries.size() >= 1 && p.binaries.size() <= 16 && p.binaries.all(b, has(b.path) && b.path != '')))`,
			"binaries, when set, are 1 to 16 paths"},
	},
	"LeaderLease": {
		{`self.spec.leaseDurationSeconds >= 1 && self.spec.leaseDurationSeconds <= 3600`, "spec.leaseDurationSeconds is from 1 to 3600"},
	},
	"VolumeClaim": {
		{`self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$') && self.metadata.name.size() <= 63`, "a VolumeClaim's name is lower-case letters, digits and -, at most 63"},
		{`self.spec.class.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$') && self.spec.class != 'local'`, "spec.class is a provider's StorageClass (local volumes are still written in the silo, with no claim)"},
		{`self.spec.size != ''`, "spec.size is needed (e.g. 10Gi)"},
		{`!has(self.spec.volume) || self.spec.volume == '' || self.spec.volume.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')`, "spec.volume names a Released Volume to take"},
	},
	"Volume": {
		{`self.spec.class.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')`, "spec.class is a StorageClass"},
		{`self.spec.size != ''`, "spec.size is needed"},
		{`!has(self.spec.reclaimPolicy) || self.spec.reclaimPolicy in ['Delete', 'Retain']`, "spec.reclaimPolicy is Delete or Retain"},
	},
	"StorageClass": {
		{`self.metadata.name != 'local' || ((!has(self.spec.provider) || self.spec.provider == '') && (!has(self.spec.driver) || self.spec.driver == '') && (!has(self.spec.parameters) || self.spec.parameters.size() == 0) && (!has(self.spec.secretRef) || !has(self.spec.secretRef.name) || self.spec.secretRef.name == ''))`,
			"local is the built-in class (the host's own disk): its object sets only spec.reclaimPolicy (no provider, driver, parameters or secretRef)"},
		{`self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$') && self.metadata.name.size() <= 63`, "a StorageClass's name is lower-case letters, digits and -, at most 63 (volumes name it)"},
		{`self.metadata.name == 'local' || (has(self.spec.provider) && self.spec.provider.matches('^[a-z][a-z0-9-]{0,30}$'))`, "spec.provider is a Provider's name"},
		{`self.metadata.name == 'local' || (has(self.spec.driver) && self.spec.driver.matches('^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$'))`, "spec.driver is a storage driver its provider serves (kvo get provider NAME lists them)"},
		{`!has(self.spec.reclaimPolicy) || self.spec.reclaimPolicy in ['Delete', 'Retain']`, "spec.reclaimPolicy is Delete or Retain (the default: the data is kept where it lives)"},
		{`!has(self.spec.secretRef) || !has(self.spec.secretRef.name) || self.spec.secretRef.name == '' || self.spec.secretRef.name.matches('^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$')`, "spec.secretRef.name is a Secret's name in kevaso-system"},
	},
	"Provider": {
		{`self.metadata.name.matches('^[a-z][a-z0-9-]{0,30}$')`, "a Provider's name is a lower-case letter, then letters, digits and -, at most 31"},
		{`has(self.spec.version) && self.spec.version != ''`, "spec.version is needed (the provider's version)"},
		{`has(self.spec.drivers) && self.spec.drivers.size() > 0 && self.spec.drivers.all(d, d in ['khi', 'ksi', 'klbi', 'kai', 'kdi'])`, "spec.drivers lists the interfaces it brings: khi, ksi, klbi, kai, kdi"},
		{`has(self.spec.nodeSide) || has(self.spec.controllerSide)`, "a Provider has a node side, a controller side, or both"},
		{`(!has(self.spec.nodeSide) || (has(self.spec.nodeSide.runtime) && self.spec.nodeSide.runtime in ['process', 'openshell'])) && (!has(self.spec.controllerSide) || (has(self.spec.controllerSide.runtime) && self.spec.controllerSide.runtime in ['process', 'openshell']))`,
			"each side needs its runtime: process (a hardened systemd unit) or openshell (an OpenShell sandbox)"},
		{`!has(self.spec.secretRef) || self.spec.secretRef.name.matches('^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$')`, "spec.secretRef.name is a Secret's name in kevaso-system"},
		{`(!has(self.spec.nodeSide) || (has(self.spec.nodeSide.sources) && self.spec.nodeSide.sources.size() > 0 && self.spec.nodeSide.sources.all(x, x.os in ['linux', 'darwin'] && x.arch in ['amd64', 'arm64'] && x.sha256.matches('^[0-9a-f]{64}$')))) && (!has(self.spec.controllerSide) || (has(self.spec.controllerSide.sources) && self.spec.controllerSide.sources.size() > 0 && self.spec.controllerSide.sources.all(x, x.os in ['linux', 'darwin'] && x.arch in ['amd64', 'arm64'] && x.sha256.matches('^[0-9a-f]{64}$'))))`,
			"each side has sources, one per OS (linux, darwin) and CPU (amd64, arm64), each with the binary's url and sha256 (64 hex digits)"},
		{`!has(self.spec.controllerSide) || !has(self.spec.controllerSide.placement) || ((!has(self.spec.controllerSide.placement.on) || self.spec.controllerSide.placement.on in ['workers', 'systemNodes']) && (!has(self.spec.controllerSide.placement.copies) || self.spec.controllerSide.placement.copies >= 0))`,
			"controllerSide.placement.on is workers (the default) or systemNodes; copies is 0 or more"},
	},
	"IngressClass": {
		{`has(self.spec.controller.driver) && self.spec.controller.driver != ''`, "spec.controller.driver names the proxy's driver (nginx, caddy, kong…)"},
		{`has(self.spec.controller.namespace) && self.spec.controller.namespace != '' && (has(self.spec.controller.silo) && self.spec.controller.silo != '' ? 1 : 0) + (has(self.spec.controller.siloSet) && self.spec.controller.siloSet != '' ? 1 : 0) == 1`,
			"spec.controller needs its namespace and one of silo or siloSet"},
	},
	"Ingress": {
		{`self.spec.ingressClass != ''`, "spec.ingressClass is required"},
		{`has(self.spec.hosts) && self.spec.hosts.size() > 0`, "spec.hosts needs at least one host name"},
		{`has(self.spec.rules) && self.spec.rules.size() > 0 && self.spec.rules.all(r, r.service.name != '' && r.service.port != '')`,
			"every rule needs a service (its name) and one of its ports (by name)"},
		{`self.spec.rules.all(r, !has(r.path) || r.path.startsWith('/'))`, "paths start with /"},
		{`!has(self.spec.tls) || (has(self.spec.tls.issuer) ? 1 : 0) + (has(self.spec.tls.secretName) ? 1 : 0) + (has(self.spec.tls.none) && self.spec.tls.none ? 1 : 0) <= 1`,
			"tls: at most one of issuer, secretName or none (none of them: the cluster's default issuer for the class)"},
	},
	"Issuer": {
		{`(has(self.spec.acme) ? 1 : 0) + (has(self.spec.internalCA) && self.spec.internalCA ? 1 : 0) + (has(self.spec.controller) && self.spec.controller != '' ? 1 : 0) == 1`,
			"an Issuer names one cert-controller: controller (with config), or the shorthand acme or internalCA"},
		{`!has(self.spec.acme) || self.spec.acme.server.startsWith('https://')`, "acme.server is an https:// directory URL"},
		{`!has(self.spec.acme) || !has(self.spec.acme.solvers) || self.spec.acme.solvers.all(s, (has(s.http01) ? 1 : 0) + (has(s.dns01) ? 1 : 0) == 1)`,
			"each acme solver is exactly one of http01 or dns01"},
		{`!has(self.spec.acme) || !has(self.spec.acme.solvers) || self.spec.acme.solvers.all(s, !has(s.dns01) || (has(s.dns01.provider) && s.dns01.provider != ''))`,
			"a dns01 solver names a DNS provider registered on the control plane"},
	},
	"Certificate": {
		{`has(self.spec.hosts) && self.spec.hosts.size() > 0`, "spec.hosts needs at least one host name"},
		{`self.spec.issuer != '' && self.spec.secretName != ''`, "spec.issuer and spec.secretName are required"},
	},
	"Role":               rbacRuleRules,
	"ClusterRole":        rbacRuleRules,
	"RoleBinding":        append([]Rule{{`self.roleRef.kind in ['Role', 'ClusterRole']`, "roleRef.kind must be Role or ClusterRole"}}, bindingRules...),
	"ClusterRoleBinding": append([]Rule{{`self.roleRef.kind == 'ClusterRole'`, "a ClusterRoleBinding can only grant a ClusterRole"}}, bindingRules...),
	// IP and IPSet are checked in Go (semantic: checkIP, checkIPSet), so each refusal names the fix.
	"Host": {
		{`(has(self.spec.internalIP) && self.spec.internalIP != '') || (has(self.spec.externalIP) && self.spec.externalIP != '')`,
			"a host needs spec.internalIP (its address on its own network), spec.externalIP (its address reachable from outside it), or both"},
		{`has(self.spec.components.controlPlane) || has(self.spec.components.worker)`,
			"a host needs at least one component: controlPlane or worker"},
		{`!has(self.spec.components.worker) || !has(self.spec.components.worker.taints) || self.spec.components.worker.taints.all(t, t.key != '' && t.effect in ['NoSchedule', 'PreferNoSchedule'])`,
			"every taint needs a key and an effect of NoSchedule or PreferNoSchedule (there's no NoExecute: silos are stateful)"},
		{`!has(self.spec.components.worker) || !has(self.spec.components.worker.runtimes) || self.spec.components.worker.runtimes.all(r, r.name in ['cloud-hypervisor', 'openshell', 'docker', 'podman', 'openshell-container', 'tart'])`,
			"unknown runtime in spec.components.worker.runtimes"},
	},
}

var rbacRuleRules = []Rule{
	{`!has(self.rules) || self.rules.all(r, has(r.verbs) && r.verbs.size() > 0 && has(r.resources) && r.resources.size() > 0)`,
		"every rule needs verbs and resources"},
	{`!has(self.rules) || self.rules.all(r, r.verbs.all(v, v in ['*', 'get', 'list', 'watch', 'create', 'update', 'patch', 'delete', 'use', 'read-value', 'write', 'approve', 'open']))`,
		"verbs must be *, get, list, watch, create, update, patch, delete, or for secrets use, read-value, write and approve, for ips use, or for silos/exposure open and approve"},
	{`!has(self.rules) || self.rules.all(r, !has(r.selector) || r.resources.all(x, x == 'secrets' || x == 'silos/exposure'))`,
		"a rule's selector (by label) only works on secrets and silos/exposure"},
}

var bindingRules = []Rule{
	{`self.roleRef.name != ''`, "roleRef.name is required"},
	{`has(self.subjects) && self.subjects.size() > 0`, "a binding needs at least one subject"},
	{`self.subjects.all(s, s.kind in ['User', 'Group', 'ServiceAccount'] && s.name != '')`,
		"every subject needs a name and a kind of User, Group or ServiceAccount"},
}

type compiledRule struct {
	rule Rule
	prg  cel.Program
}

// validator evaluates the CEL rules of each kind.
type validator struct {
	rules map[string][]compiledRule
}

func newValidator(rules map[string][]Rule) (*validator, error) {
	env, err := cel.NewEnv(cel.Variable("self", cel.DynType))
	if err != nil {
		return nil, err
	}
	v := &validator{rules: map[string][]compiledRule{}}
	for kind, rs := range rules {
		for _, r := range rs {
			ast, iss := env.Compile(r.Expr)
			if iss != nil && iss.Err() != nil {
				return nil, fmt.Errorf("%s rule %q: %w", kind, r.Expr, iss.Err())
			}
			prg, err := env.Program(ast)
			if err != nil {
				return nil, fmt.Errorf("%s rule %q: %w", kind, r.Expr, err)
			}
			v.rules[kind] = append(v.rules[kind], compiledRule{rule: r, prg: prg})
		}
	}
	return v, nil
}

// validate returns every failed rule's message (nil when all pass).
func (v *validator) validate(kind string, obj map[string]any) []string {
	var failed []string
	for _, cr := range v.rules[kind] {
		out, _, err := cr.prg.Eval(map[string]any{"self": obj})
		if err != nil {
			// A rule that can't evaluate (a field missing where it expected one) counts as failed,
			// with the error, so a malformed object never slips through.
			failed = append(failed, fmt.Sprintf("%s (%v)", cr.rule.Message, err))
			continue
		}
		if ok, isBool := out.Value().(bool); !isBool || !ok {
			failed = append(failed, cr.rule.Message)
		}
	}
	return failed
}

func joinMessages(ms []string) string { return strings.Join(ms, "; ") }
