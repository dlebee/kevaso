package client

import (
	"context"
	"net/http"
	"net/url"

	v1 "kevaso.com/core/api/v1"
)

// usagePath is …/silos/NAME/usage or …/hosts/NAME/usage (NAME "-": every one; namespace "":
// every namespace's silos).
func usagePath(kind, namespace, name string) string {
	p := "/apis/kevaso/v1/"
	if namespace != "" {
		p += "namespaces/" + url.PathEscape(namespace) + "/"
	}
	return p + kind + "/" + url.PathEscape(name) + "/usage"
}

// SiloUsage is what one silo uses now (kvo top silos NAME).
func (c *Client) SiloUsage(ctx context.Context, namespace, name string) (v1.SiloUsage, error) {
	var u v1.SiloUsage
	err := c.do(ctx, http.MethodGet, usagePath("silos", namespace, name), nil, &u)
	return u, err
}

// SiloUsages is what every silo of a namespace uses now ("": every namespace's).
func (c *Client) SiloUsages(ctx context.Context, namespace string) ([]v1.SiloUsage, error) {
	var l v1.SiloUsageList
	err := c.do(ctx, http.MethodGet, usagePath("silos", namespace, v1.UsageAll), nil, &l)
	return l.Items, err
}

// HostUsage is what one host uses now (kvo top hosts NAME).
func (c *Client) HostUsage(ctx context.Context, name string) (v1.HostUsage, error) {
	var u v1.HostUsage
	err := c.do(ctx, http.MethodGet, usagePath("hosts", "", name), nil, &u)
	return u, err
}

// HostUsages is what every host uses now.
func (c *Client) HostUsages(ctx context.Context) ([]v1.HostUsage, error) {
	var l v1.HostUsageList
	err := c.do(ctx, http.MethodGet, usagePath("hosts", "", v1.UsageAll), nil, &l)
	return l.Items, err
}
