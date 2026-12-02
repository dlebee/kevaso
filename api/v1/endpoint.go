package v1

import "time"

// The local endpoint (design §8.2, ADR 0009): a plain HTTP endpoint every silo on the bridge
// reaches at the same link-local address, answered by its own host, for what the silo asks for
// itself: a broker secret, a signature or a public key, a port lease. Who is asking is where the
// request arrived (its source address on the bridge, which a silo can't fake), never anything in
// the request.
const (
	// EndpointAddress is where every silo reaches its host's endpoint (a /32 on the silo bridge).
	// Not 169.254.169.254: clouds use that for their own metadata, which the host may need.
	EndpointAddress = "169.254.42.1"
	EndpointPort    = 80
	// EndpointHeader must be on every request, with the value "1": a browser can't send it without a
	// CORS preflight (refused), and a URL some program is tricked into fetching doesn't carry it.
	EndpointHeader = "Kevaso-Local"
	// ProxyAddress and ProxyPort are where every silo reaches its host's egress proxy (deliver:
	// proxy): plain HTTP, as a forward proxy (HTTP_PROXY=http://169.254.42.1:3128, requests for
	// http://HOST/…) or as a base URL (http://169.254.42.1:3128/…, with Host: HOST). The proxy adds
	// the secret and calls https://HOST itself.
	ProxyAddress = EndpointAddress
	ProxyPort    = 3128
	// SandboxEndpointAddress and SandboxEndpointPort are where an OpenShell sandbox reaches its
	// host's endpoint and proxy instead (it has no network card, and OpenShell never lets it reach
	// link-local): HTTPS at https://10.66.0.1:15443, an address on a dummy interface of the host's
	// own, reached through OpenShell's proxy. Who is asking is the TokenHeader OpenShell adds: the
	// silo's own identity token, which the sandbox never holds (its TokenEnv is a placeholder
	// OpenShell swaps for it). Routes are the local endpoint's, and /proxy/HOST/… is the egress
	// proxy (deliver: proxy) as a base URL.
	SandboxEndpointAddress = "10.66.0.1"
	SandboxEndpointPort    = 15443
	TokenHeader            = "Kevaso-Token"
	TokenEnv               = "KEVASO_TOKEN"
)

// NeedsEndpoint reports whether a silo has anything to ask its endpoint for: a broker secret, a
// signing key, a leased port, pane reports, or the cluster API (it runs as a service account). A
// silo that doesn't has no endpoint at all. Pure.
func NeedsEndpoint(s *Silo) bool {
	if s.Spec.ServiceAccount != "" {
		return true // the cluster API, through it (SiloAPIPath)
	}
	if s.Spec.Panes != nil {
		return true // it pushes panes (POST /v1/panes)
	}
	for _, sv := range s.Spec.Services {
		for _, p := range sv.Ports {
			if p.Lease != nil {
				return true
			}
		}
	}
	for _, e := range s.Spec.Secrets {
		if d := e.Delivery(); d == DeliverBroker || d == DeliverSign {
			return true
		}
	}
	return false
}

// HostWrites reports whether the host writes secrets into the silo (env, file or once deliveries,
// its service account's identity, or its intercept CAs in its trust store). Pure.
func HostWrites(s *Silo) bool {
	if s.Spec.ServiceAccount != "" || len(s.Spec.Env) > 0 || len(s.Spec.EnvFrom) > 0 {
		return true // its identity: ServiceAccountDir
	}
	for _, e := range s.Spec.Secrets {
		if d := e.Delivery(); d == DeliverFile || d == DeliverOnce || d == DeliverIntercept {
			return true
		}
	}
	return false
}

// A silo that runs as a service account (spec.serviceAccount) finds its identity for the cluster
// API here, written by its host and kept fresh (ADR 0013): token (bound to the silo, an hour,
// renewed every ServiceAccountRenew), ca.crt (the cluster's CA), namespace, and server (the API's
// address from inside the silo: its host's endpoint, which passes requests on to the API with the
// silo's token and nothing of the host's).
const (
	ServiceAccountDir   = "/run/kevaso/serviceaccount"
	ServiceAccountRenew = 30 * time.Minute
	ServiceAccountTTL   = time.Hour
	// SiloAPIPath is where the endpoint passes requests on to the cluster API.
	SiloAPIPath = "/api"
	// ServiceAccountDelivery names the identity's files among a silo's deliveries: not a Secret's
	// name, so never one of them.
	ServiceAccountDelivery = "kevaso.com/serviceaccount"
)

// SiloAPIServer is the API's address from inside a silo.
func SiloAPIServer() string { return "http://" + EndpointAddress + SiloAPIPath }
