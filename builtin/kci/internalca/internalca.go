// Package internalca is the built-in "internal-ca" cert-controller: certificates from a CA of its
// own, for private hosts (api.payments.kevaso, a LAN name). That CA is not the one clients pin for
// the API. No challenge: the cluster vouches for its own names.
package internalca

import (
	"context"

	"kevaso.com/core/sdk/kci"
)

// Sign signs a CSR (DER) as a server certificate for hosts, returning the chain (DER, leaf first).
// The control plane gives it its CA.
type Sign func(csr []byte, hosts []string) ([][]byte, error)

// Controller is the internal-ca cert-controller.
type Controller struct{ Sign Sign }

// Info implements kci.CertController.
func (c *Controller) Info() kci.Info {
	return kci.Info{Name: "internal-ca", Description: "a CA of its own, for private hosts (not the API's CA)"}
}

// Issue implements kci.CertController.
func (c *Controller) Issue(_ context.Context, r kci.Request) ([][]byte, error) {
	return c.Sign(r.CSR, r.Hosts)
}

var _ kci.CertController = (*Controller)(nil)
