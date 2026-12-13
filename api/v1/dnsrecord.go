package v1

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"kevaso.com/core/api/meta"
)

// DNSRecord is a DNS name published through a DNS provider (KDI). Namespaced. Most point at
// something in the namespace (spec.target): a service, whose outside address the record follows
// (a LoadBalancer's IPv4 and IPv6, or the public IP of the host a HostPort service runs on), or
// an Ingress (its address). The record type comes from the address: A for IPv4, AAAA for IPv6,
// both when there are both. A record for something outside Kevaso gives its values instead: TXT
// (domain checks, _dmarc) or CNAME (a host elsewhere). An Ingress on a class with dns makes one
// per host name, pointing at itself, and owns it (deleting the Ingress deletes them). Its name
// must be assigned to its namespace on some IngressClass (spec.hosts), as a Certificate's host
// must be. Writing one by hand needs create on dnsrecords/publish in the namespace, on top of
// writing it: a record is public. The provider marks every name it writes as this namespace's (a
// TXT record beside it) and never changes a name someone else owns.
type DNSRecord struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            DNSRecordSpec   `json:"spec"`
	Status          DNSRecordStatus `json:"status,omitempty"`
}

// DNSRecordSpec is the name and what it points at: a target, or a type and values.
type DNSRecordSpec struct {
	Provider string     `json:"provider"`         // a DNS provider name, e.g. linode
	Name     string     `json:"name"`             // fully qualified, e.g. api.example.com
	Target   *DNSTarget `json:"target,omitempty"` // what in the namespace it points at
	// Type and Values are for a name pointing outside Kevaso, without a target: TXT (text) or
	// CNAME (one host name).
	Type   string   `json:"type,omitempty"`
	Values []string `json:"values,omitempty"`
	TTL    int      `json:"ttl,omitempty"` // seconds (default 300)
}

// DNSTarget is what a record points at, in the record's namespace: exactly one of them.
type DNSTarget struct {
	// Service is a service's name: a Service, or a silo's service (names are unique in a
	// namespace across both). Its outside address: a LoadBalancer's, or the public IP of the host
	// a HostPort service runs on. A service reachable only inside the cluster has none.
	Service string `json:"service,omitempty"`
	Ingress string `json:"ingress,omitempty"` // an Ingress's name: its address
}

// String is the target as kvo shows it: service/NAME or ingress/NAME.
func (t *DNSTarget) String() string {
	switch {
	case t == nil:
		return ""
	case t.Service != "":
		return "service/" + t.Service
	default:
		return "ingress/" + t.Ingress
	}
}

// DNSRecordStatus is what is published now.
type DNSRecordStatus struct {
	// Published are the record sets the provider holds for this object (one per type), until
	// it's deleted.
	Published  []PublishedRecord `json:"published,omitempty"`
	Conditions []meta.Condition  `json:"conditions,omitempty"`
}

// PublishedRecord is a record set as it was last written.
type PublishedRecord struct {
	Provider string   `json:"provider"`
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Values   []string `json:"values,omitempty"`
	TTL      int      `json:"ttl,omitempty"`
}

// The DNS record types a DNSRecord gives by hand (a target's are A and AAAA, from its address).
var DNSRecordTypes = []string{"TXT", "CNAME"}

// ConditionDNS is a DNSRecord's (and an Ingress's) condition: True Published; False with reason
// Failed, OwnedElsewhere (the name is someone else's), Duplicate (an older DNSRecord of the
// namespace has the same name and kind), ProviderMissing, TargetMissing (no such service or
// Ingress), or NoAddress (the target has no outside address, or none yet).
const ConditionDNS = "DNS"

// LabelIngress names the Ingress that made a DNSRecord.
const LabelIngress = "kevaso.com/ingress"

// DefaultDNSTTL is a record's time to live when none is set.
const DefaultDNSTTL = 300

// TTLOrDefault is the record's time to live.
func (s DNSRecordSpec) TTLOrDefault() int {
	if s.TTL > 0 {
		return s.TTL
	}
	return DefaultDNSTTL
}

// Key is the record's name and what it publishes there (normalized): ADDRESS for a target (A and
// AAAA), else its type. Two records of a namespace with one key would write the same sets.
func (s DNSRecordSpec) Key() string { return NormalizeDNS(s.Name) + "/" + s.Kind() }

// Kind is ADDRESS for a record with a target, else its type (upper case).
func (s DNSRecordSpec) Kind() string {
	if s.Target != nil {
		return "ADDRESS"
	}
	return strings.ToUpper(s.Type)
}

// Covers reports whether a record of this spec publishes record sets of type typ.
func (s DNSRecordSpec) Covers(typ string) bool {
	if s.Target != nil {
		return typ == "A" || typ == "AAAA"
	}
	return strings.ToUpper(s.Type) == typ
}

// dnsLabel is a DNS label as records use it: letters, digits and hyphens, or a leading underscore
// (_dmarc, _acme-challenge).
var dnsLabel = regexp.MustCompile(`^(_?[a-z0-9]([a-z0-9-]*[a-z0-9])?|_[a-z0-9])$`)

// ValidRecordName reports whether n is a fully qualified record name (two labels at least, no
// wildcard).
func ValidRecordName(n string) bool {
	n = NormalizeDNS(n)
	if n == "" || len(n) > 253 || net4or6(n) {
		return false
	}
	ls := strings.Split(n, ".")
	if len(ls) < 2 {
		return false
	}
	for _, l := range ls {
		if len(l) == 0 || len(l) > 63 || !dnsLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func net4or6(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

// targetName is an object name as a target names it.
var targetName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

func validTargetName(n string) bool { return targetName.MatchString(n) }

// RecordSets are the address record sets for addrs: A for the IPv4 ones, AAAA for the IPv6 ones
// (sorted, each once; anything not an address is left out).
func RecordSets(addrs []string) map[string][]string {
	out := map[string][]string{}
	seen := map[string]bool{}
	for _, s := range addrs {
		a, err := netip.ParseAddr(strings.Trim(s, "[]"))
		if err != nil || a.IsUnspecified() {
			continue
		}
		a = a.Unmap()
		typ := "A"
		if a.Is6() {
			typ = "AAAA"
		}
		if v := a.String(); !seen[v] {
			seen[v] = true
			out[typ] = append(out[typ], v)
		}
	}
	for _, v := range out {
		sort.Strings(v)
	}
	return out
}

// DNSRecordProblems are what is wrong with a record's spec (empty: nothing).
func DNSRecordProblems(s DNSRecordSpec) []string {
	var errs []string
	if s.Provider == "" {
		errs = append(errs, "spec.provider is required (a DNS provider, e.g. linode)")
	}
	if !ValidRecordName(s.Name) {
		errs = append(errs, fmt.Sprintf("spec.name: %q isn't a fully qualified record name (e.g. api.example.com)", s.Name))
	}
	if s.TTL < 0 {
		errs = append(errs, "spec.ttl can't be negative")
	}
	if s.Target != nil {
		if s.Type != "" || len(s.Values) > 0 {
			errs = append(errs, "spec.type and spec.values go without a target: a target's address gives the record (A, AAAA)")
		}
		t := s.Target
		switch {
		case (t.Service == "") == (t.Ingress == ""):
			errs = append(errs, "spec.target needs exactly one of service and ingress")
		case !validTargetName(t.Service + t.Ingress):
			errs = append(errs, fmt.Sprintf("spec.target: %q isn't a name in the namespace", t.Service+t.Ingress))
		}
		return errs
	}
	typ := s.Type
	known := false
	for _, t := range DNSRecordTypes {
		known = known || t == typ
	}
	if !known {
		return append(errs, fmt.Sprintf("spec.type: %q isn't one of %s (or give spec.target: a service or an Ingress, for its address)", typ, strings.Join(DNSRecordTypes, ", ")))
	}
	if len(s.Values) == 0 {
		return append(errs, "spec.values needs at least one value")
	}
	seen := map[string]bool{}
	for _, v := range s.Values {
		if seen[v] {
			errs = append(errs, fmt.Sprintf("spec.values: %q is listed twice", v))
		}
		seen[v] = true
		switch typ {
		case "TXT":
			if v == "" || len(v) > 2048 {
				errs = append(errs, "spec.values: a TXT value is 1 to 2048 characters")
			}
		case "CNAME":
			if !ValidRecordName(v) {
				errs = append(errs, fmt.Sprintf("spec.values: %q isn't a host name (a CNAME points at one)", v))
			}
		}
	}
	if typ == "CNAME" && len(s.Values) > 1 {
		errs = append(errs, "spec.values: a CNAME has exactly one value")
	}
	return errs
}

// DNSRecordNameProblem is why namespace may not publish a record named name: it is an API server
// name, or it isn't assigned to the namespace on any IngressClass (spec.hosts), the same list
// Ingresses and Certificates are checked against. A name under an assigned one-label suffix
// (*.example.com) is allowed, as for Ingresses. Empty if it may.
func DNSRecordNameProblem(name, namespace string, classes []*IngressClass, apiNames []string) string {
	if why := APINameProblem(name, apiNames); why != "" {
		return why
	}
	for _, c := range classes {
		if c != nil && c.AllowsHost(namespace, name) {
			return ""
		}
	}
	return fmt.Sprintf("record name %q is not assigned to namespace %s on an ingress class: ask a cluster admin to assign it (IngressClass spec.hosts, or kvo ingress assign CLASS --host %s=%s)",
		NormalizeDNS(name), namespace, NormalizeDNS(name), namespace)
}

// IngressRecordName is the DNSRecord an Ingress makes for one of its hosts.
func IngressRecordName(ingress, host string) string {
	sum := sha256.Sum256([]byte(NormalizeDNS(host)))
	base := ingress
	if len(base) > 40 {
		base = base[:40]
	}
	return strings.TrimRight(base, "-.") + "-dns-" + hex.EncodeToString(sum[:])[:8]
}

// DNSOwner marks the records a namespace publishes in a cluster: one owner per namespace, so
// records of different types at one name (an Ingress's A and a TXT beside it) live together, and
// another namespace's name is never changed.
func DNSOwner(cluster, namespace string) string {
	return fmt.Sprintf("kevaso:%s/dns/%s", cluster, namespace)
}

// ResourceDNSPublish is the permission to publish a DNS record by hand (create on it, in the
// record's namespace).
const ResourceDNSPublish = "dnsrecords/publish"
