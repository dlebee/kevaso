package rbac

import (
	"slices"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// BuiltinLabel marks the roles and bindings the control plane creates (and keeps).
const BuiltinLabel = "kevaso.com/builtin"

// ConfirmOffResource is the cluster-scoped permission to assert that a host's old copy of a
// silo is off: create on it. kvo move --confirm-fenced and --insist need it. cluster-admin has
// it (the role grants every resource); the built-in editor and admin do not, and they keep
// plain moves (create on silos/move). A check uses an empty namespace, so a RoleBinding in the
// silo's namespace does not grant it.
const ConfirmOffResource = "hosts/confirm-off"

var (
	read  = []string{"get", "list", "watch"}
	write = []string{"get", "list", "watch", "create", "update", "patch", "delete"}
)

// workloads is what lives in a namespace and its users work with.
var workloads = []string{"silos", "silosets", "services", "vmimages", "serviceaccounts", "openshellpolicies", "ingresses", "certificates", "volumeclaims", "dnsrecords"}

// Secret powers by role: admins do everything a person can, editors can create secrets but never
// read a value back, viewers see that they exist. A silo names any secret of its namespace.
var (
	secretsAdmin  = v1.PolicyRule{Verbs: []string{"list", v1.VerbWrite, v1.VerbReadValue, v1.VerbApprove}, Resources: []string{"secrets"}}
	secretsEditor = v1.PolicyRule{Verbs: []string{"list", v1.VerbWrite}, Resources: []string{"secrets"}}
	secretsViewer = v1.PolicyRule{Verbs: []string{"list"}, Resources: []string{"secrets"}}
)

// Approvals (design §8.7) and panes (§10.1): everyone with a role in the namespace sees the queue; admins also answer
// (approve on secrets, above) and clear old ones. Nobody creates them: the broker does.
var (
	approvalsRead  = v1.PolicyRule{Verbs: read, Resources: []string{"approvals", "panes", "leases"}}
	approvalsAdmin = v1.PolicyRule{Verbs: []string{"get", "list", "watch", "delete"}, Resources: []string{"approvals", "panes", "leases"}}
)

// Port leases (design §7.2d): editors may open and close a silo's leased ports (within the exposure
// an admin made); admins also answer the leases that need a yes. Both on silos/exposure.
var (
	exposureEditor = v1.PolicyRule{Verbs: []string{v1.VerbOpen}, Resources: []string{v1.ResourceExposure}}
	exposureAdmin  = v1.PolicyRule{Verbs: []string{v1.VerbOpen, v1.VerbApprove}, Resources: []string{v1.ResourceExposure}}
)

// IPs and IP sets (networking v2): an address costs money and is what peers point at, so admins
// reserve and release them (and use them); editors may put a silo they edit on one an admin made
// (use), and see them; viewers see them. Naming an IP in a service (or an IPSet on a SiloSet)
// needs use on it, like a secret.
var (
	ipsAdmin  = v1.PolicyRule{Verbs: append(slices.Clone(write), v1.VerbUse), Resources: []string{"ips", "ipsets"}}
	ipsEditor = v1.PolicyRule{Verbs: append(slices.Clone(read), v1.VerbUse), Resources: []string{"ips", "ipsets"}}
	ipsViewer = v1.PolicyRule{Verbs: read, Resources: []string{"ips", "ipsets"}}
)

// EgressPolicies say what silos may reach outside the cluster: every built-in role reads them, and
// only cluster-admin, or someone given a role on egresspolicies explicitly, writes them (as with
// hosts/confirm-off, the namespace's admin and editor don't).
var egressRead = v1.PolicyRule{Verbs: read, Resources: []string{"egresspolicies"}}

// siloShell is a terminal in a silo (create silos/ssh, kvo ssh) and its files (get silos/files to
// read, create to write: kvo cp, kvo ui): as strong as exec, so the same roles have it.
var (
	siloShell = v1.PolicyRule{Verbs: []string{"create"}, Resources: []string{"silos/ssh"}}
	siloFiles = v1.PolicyRule{Verbs: []string{"get", "create"}, Resources: []string{"silos/files"}}
	// siloUsage is what a silo uses now (kvo top): everyone who may read silos may read it.
	// A host's usage (hosts/usage) is a cluster-admin's, like hosts.
	siloUsage = v1.PolicyRule{Verbs: []string{"get", "list"}, Resources: []string{"silos/usage"}}
)

// BuiltinRoles are the roles of design §9.3: cluster-admin (everything, including create on
// hosts/confirm-off), admin (a namespace, its roles included, service-account tokens, and
// exposing silos publicly and publishing DNS records; plain moves, not confirm-fenced), editor (workloads, exec, plain
// moves; not public exposure or DNS publishing, not service-account tokens, not hosts/confirm-off),
// viewer (read workloads).
func BuiltinRoles() []*v1.ClusterRole {
	mk := func(name string, rules ...v1.PolicyRule) *v1.ClusterRole {
		return &v1.ClusterRole{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "ClusterRole"},
			ObjectMeta: meta.ObjectMeta{Name: name, Labels: map[string]string{BuiltinLabel: "true"}}, Rules: rules}
	}
	return []*v1.ClusterRole{
		mk("cluster-admin", v1.PolicyRule{Verbs: []string{"*"}, Resources: []string{"*"}}),
		mk("admin",
			v1.PolicyRule{Verbs: write, Resources: slices.Concat(workloads, []string{"roles", "rolebindings"})},
			v1.PolicyRule{Verbs: []string{"create"}, Resources: []string{"silos/exec", "silos/move", "serviceaccounts/token", "services/expose-public", "ingresses/publish-public", v1.ResourceDNSPublish}},
			siloShell, siloFiles, siloUsage, secretsAdmin, approvalsAdmin, exposureAdmin, ipsAdmin, egressRead),
		// No serviceaccounts/token for editors (K-077): a token holds whatever its account holds,
		// and an admin may have bound that account wider than the editor's own role.
		mk("editor",
			v1.PolicyRule{Verbs: write, Resources: workloads},
			v1.PolicyRule{Verbs: []string{"create"}, Resources: []string{"silos/exec", "silos/move"}},
			siloShell, siloFiles, siloUsage, secretsEditor, approvalsRead, exposureEditor, ipsEditor, egressRead),
		mk("viewer", v1.PolicyRule{Verbs: read, Resources: workloads}, siloUsage, secretsViewer, approvalsRead, ipsViewer, egressRead),
	}
}

// BuiltinBindings: the cluster-admins group has cluster-admin.
func BuiltinBindings() []*v1.ClusterRoleBinding {
	return []*v1.ClusterRoleBinding{{
		TypeMeta:   meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "ClusterRoleBinding"},
		ObjectMeta: meta.ObjectMeta{Name: "cluster-admins", Labels: map[string]string{BuiltinLabel: "true"}},
		RoleRef:    v1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects:   []v1.Subject{{Kind: "Group", Name: ClusterAdmins}},
	}}
}
