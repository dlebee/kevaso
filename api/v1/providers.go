package v1

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"kevaso.com/core/api/meta"
)

// Providers (ADR 0013): a provider's controller is a silo in kevaso-system. It declares what it
// offers with LoadBalancerClass and DNSProvider objects, writes Host status.provider on its own
// machines, and answers the requests the control plane writes: LoadBalancer, AddressClaim and
// DNSRecord (and Volume, for its block classes). The control plane decides when (finalizers, node
// ports, backends, fencing, its records) and says what is wanted; the provider decides how. A
// request says nothing about sharing: one balancer per request, or one shared balancer with a rule
// per request, is the provider's choice. Its status answers per request.

// LoadBalancerClass is a kind of address a provider offers, for services of type LoadBalancer and
// for IPs of type Provider. Cluster-scoped; its provider's controller applies it.
type LoadBalancerClass struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            LoadBalancerClassSpec `json:"spec"`
}

// LoadBalancerClassSpec is what the class's addresses do, as far as Kevaso must know to place
// silos and open ports: never how the provider groups them.
type LoadBalancerClassSpec struct {
	// Provider is the provider whose controller serves it (linode). Only its machines (Host
	// status.provider) are its backends.
	Provider    string `json:"provider"`
	Description string `json:"description,omitempty"`
	// NodePorts: the provider reaches backends on node ports Kevaso allocates (a NodeBalancer).
	NodePorts bool `json:"nodePorts,omitempty"`
	// Announce: the address is on the silo's host itself, which announces it (BGPPeering): the
	// worker puts it on its loopback while the silo runs there.
	Announce bool `json:"announce,omitempty"`
	// Reserve: the provider holds an address apart from any balancer (an IP of type Provider).
	Reserve bool `json:"reserve,omitempty"`
	// SendsFrom: the silo can send from the address (it is on its host).
	SendsFrom bool `json:"sendsFrom,omitempty"`
	// Follows is where an address can go with its silo: host | region | global (default region).
	Follows string `json:"follows,omitempty"`
	// FiltersSources: the balancer itself accepts clients only from a port's sources. A class whose
	// address isn't announced must, for a port with sources, or that port is left out.
	FiltersSources bool `json:"filtersSources,omitempty"`
	// FrontWithIP: a kept IP of the provider's can front one of these balancers.
	FrontWithIP bool `json:"frontWithIP,omitempty"`
	// KeepsClientIP: the backend sees the client's own address.
	KeepsClientIP bool `json:"keepsClientIP,omitempty"`
	// IPv6: its reserved addresses can be IPv6; when not, NoIPv6 says why (said on refusal).
	IPv6   bool   `json:"ipv6,omitempty"`
	NoIPv6 string `json:"noIPv6,omitempty"`
	// Regions are where it has addresses (empty: any).
	Regions []string `json:"regions,omitempty"`
	// Annotations are the provider's own knobs services and IPs may carry, by key in its domain
	// (PROVIDER.kevaso.com/KEY): Kevaso refuses others in the domain at apply, checks these, and
	// passes them on untouched.
	Annotations []ProviderAnnotation `json:"annotations,omitempty"`
}

// ProviderAnnotation is one knob a provider reads.
type ProviderAnnotation struct {
	Key         string   `json:"key"` // e.g. nodebalancer (the full name is PROVIDER.kevaso.com/KEY)
	Description string   `json:"description,omitempty"`
	Type        string   `json:"type,omitempty"`    // string (default) | int | bool | enum
	Values      []string `json:"values,omitempty"`  // enum's values
	Pattern     string   `json:"pattern,omitempty"` // string: an RE2 expression the whole value matches
	Min         *int64   `json:"min,omitempty"`
	Max         *int64   `json:"max,omitempty"`
	On          []string `json:"on,omitempty"` // service | ip (default service)
}

// DNSProvider is a DNS service a provider's controller keeps records in (for Ingress host names and
// ACME dns01). Cluster-scoped; the provider's controller applies it.
type DNSProvider struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            DNSProviderSpec `json:"spec"`
}

// DNSProviderSpec says whose it is.
type DNSProviderSpec struct {
	Provider    string `json:"provider"`
	Description string `json:"description,omitempty"`
}

// ProviderHost is one of a provider's machines in a request: its Host's name, and what the
// provider said about it (Host status.provider).
type ProviderHost struct {
	Name           string `json:"name"`
	ID             string `json:"id"`
	Region         string `json:"region,omitempty"`
	PrivateAddress string `json:"privateAddress,omitempty"`
}

// LoadBalancerObject (kind LoadBalancer) asks a provider for an address reaching some ports of a
// service (a silo's service, a Service, or an IP's holder). Cluster-scoped (spec.namespace says
// whose), named RequestName("lb", ID). Made, changed and deleted by the control plane only; the
// provider writes its status. It keeps the finalizer kevaso.com/request until the provider says
// Deleted.
type LoadBalancerObject struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            LoadBalancerRequestSpec `json:"spec"`
	Status          LoadBalancerAnswer      `json:"status,omitempty"`
}

// LoadBalancerRequestSpec is what is wanted.
type LoadBalancerRequestSpec struct {
	Class string `json:"class"`
	// ID is its stable identity (a silo's UID/SERVICE, a Service's UID, an IP's UID): the provider
	// finds what it made for it by this.
	ID string `json:"id"`
	// Namespace and For name what it is for, for people: silo/NAME, service/NAME or ip/NAME.
	Namespace string `json:"namespace"`
	For       string `json:"for"`
	// Address is an address the request must be reachable at (a held IP's), if any.
	Address string         `json:"address,omitempty"`
	Ports   []BalancerPort `json:"ports"`
	// Backends are every port's backends together; Hosts every one of the provider's machines in
	// the cluster (an announced address can follow its silo to any of them).
	Backends    []ProviderHost    `json:"backends"`
	Hosts       []ProviderHost    `json:"hosts,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"` // in the provider's domain, untouched
}

// BalancerPort is one port wanted: where it goes and, for node-port classes, the backend port.
type BalancerPort struct {
	Name        string            `json:"name"`
	Protocol    string            `json:"protocol"` // TCP | UDP
	Port        int               `json:"port"`
	NodePort    int               `json:"nodePort,omitempty"`
	Sources     []string          `json:"sources,omitempty"` // client CIDRs (nil: anywhere)
	Backends    []ProviderHost    `json:"backends,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// LoadBalancerAnswer is the provider's answer to this request.
type LoadBalancerAnswer struct {
	Address     string `json:"address,omitempty"`
	AddressIPv6 string `json:"addressIPv6,omitempty"`
	// Ports are where each wanted port is reachable at (its own address and port: two requests
	// may share an address on different ports, or not; Kevaso doesn't mind). Empty: Address and
	// the wanted port numbers.
	Ports []AnsweredPort `json:"ports,omitempty"`
	// SourceRanges are where the provider reaches the hosts from (node-port classes).
	SourceRanges       []string `json:"sourceRanges,omitempty"`
	Handle             string   `json:"handle,omitempty"`
	Phase              string   `json:"phase,omitempty"` // Pending | Ready | Deleting | Deleted | Failed
	Message            string   `json:"message,omitempty"`
	ObservedGeneration int64    `json:"observedGeneration,omitempty"`
}

// AnsweredPort is where a wanted port is reachable.
type AnsweredPort struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// AddressClaim asks a provider to hold an address for an IP of type Provider. Cluster-scoped,
// named RequestName("addr", ID). The control plane's only; the provider writes its status, and
// says Deleted once it has released the address.
type AddressClaim struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            AddressClaimSpec   `json:"spec"`
	Status          AddressClaimAnswer `json:"status,omitempty"`
}

// AddressClaimSpec is the address wanted.
type AddressClaimSpec struct {
	Class       string            `json:"class"`
	ID          string            `json:"id"` // the IP's UID
	Namespace   string            `json:"namespace"`
	IP          string            `json:"ip"` // the IP's name
	Region      string            `json:"region"`
	Family      string            `json:"family,omitempty"`  // "" (IPv4) | IPv6
	Address     string            `json:"address,omitempty"` // one already owned at the provider; empty: any
	Annotations map[string]string `json:"annotations,omitempty"`
}

// AddressClaimAnswer is the held address.
type AddressClaimAnswer struct {
	Address            string `json:"address,omitempty"`
	Region             string `json:"region,omitempty"`
	Handle             string `json:"handle,omitempty"`
	Phase              string `json:"phase,omitempty"`
	Message            string `json:"message,omitempty"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
}

// DNSRecord asks a provider to keep a record set: every value of one name and type. Cluster-scoped
// (names aren't a namespace's); the control plane's only.
type DNSRecord struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Spec            DNSRecordSpec   `json:"spec"`
	Status          DNSRecordAnswer `json:"status,omitempty"`
}

// DNSRecordSpec is the record set.
type DNSRecordSpec struct {
	Provider string   `json:"provider"` // a DNSProvider's name
	Name     string   `json:"name"`     // fully qualified, no trailing dot
	Type     string   `json:"type"`     // A | AAAA | TXT
	Values   []string `json:"values"`
	TTL      int      `json:"ttl,omitempty"`
	// Owner marks the record as this cluster's (kevaso:CLUSTER/…): a provider never changes or
	// deletes a record set someone else owns.
	Owner string `json:"owner"`
}

// DNSRecordAnswer is whether it is there.
type DNSRecordAnswer struct {
	Phase              string `json:"phase,omitempty"`
	Message            string `json:"message,omitempty"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
}

// The phases of a request (LoadBalancer, AddressClaim, DNSRecord; Volume has its own).
const (
	RequestPending  = "Pending"
	RequestReady    = "Ready"
	RequestDeleting = "Deleting"
	RequestDeleted  = "Deleted"
	RequestFailed   = "Failed"
)

// FinalizerRequest holds a request until its provider has removed what it made.
const FinalizerRequest = "kevaso.com/request"

// RequestName is a request object's name: its kind's prefix (lb, addr, dns) and 16 hex digits of
// what identifies it (a balancer's or claim's ID; a record's provider, name and type).
func RequestName(prefix string, id ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(id, "\x00")))
	return prefix + "-" + hex.EncodeToString(sum[:8])
}
