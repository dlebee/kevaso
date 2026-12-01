package client

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// InCluster is a client for a program in a silo that runs as a service account (spec.
// serviceAccount): the API through the silo's host endpoint, as that account. dir is where the
// host writes the silo's identity ("": /run/kevaso/serviceaccount). The token is read again for
// each request: the host renews it in place.
func InCluster(dir string) (*Client, error) {
	if dir == "" {
		dir = "/run/kevaso/serviceaccount"
	}
	server, err := os.ReadFile(filepath.Join(dir, "server"))
	if err != nil {
		return nil, errors.New("no identity for the cluster API in this silo (" + dir + "/server): does it run as a service account (spec.serviceAccount)?")
	}
	tokenFile := filepath.Join(dir, "token")
	c := New(strings.TrimSpace(string(server)))
	c.HTTP = &http.Client{Transport: localHeader{http.DefaultTransport}}
	c.Token = func(context.Context) (string, error) {
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return c, nil
}

// Namespace is the silo's namespace, from its identity (dir as in InCluster).
func Namespace(dir string) (string, error) {
	if dir == "" {
		dir = "/run/kevaso/serviceaccount"
	}
	b, err := os.ReadFile(filepath.Join(dir, "namespace"))
	return strings.TrimSpace(string(b)), err
}

// localHeader adds the header the host endpoint asks of every request (Kevaso-Local: 1).
type localHeader struct{ base http.RoundTripper }

func (l localHeader) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Kevaso-Local", "1")
	return l.base.RoundTrip(r)
}
