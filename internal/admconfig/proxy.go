package admconfig

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	yaml "go.yaml.in/yaml/v3"

	"kevaso.com/core/api/client"
	"kevaso.com/core/internal/kvoconfig"
)

// ProxyDir is the folder under Root (~/.kevaso/clusters.d) where another program on this machine
// says that it holds a cluster's admin sign-in (ADR 0016), one file per program, so that none
// writes into a cluster's folder, which may be a team's repository. A file names clusters by the
// cluster: of their cluster.yaml:
//
//	clusters:
//	  home:
//	    ca: sha256:…   # the cluster CA's fingerprint, as kvo login --ca takes it
//	    proxy:
//	      socket: /Users/bob/.some-program/kvoadm.sock
//	      cluster: home
//
// A name alone doesn't say which cluster it is (two folders can call theirs home), so the entry
// names the CA too, and kvoadm takes the proxy only for a folder whose cluster.yaml has that CA.
// Removing the file removes the proxy. kvoadm then sends what goes to the control plane to the
// proxy's socket with no credential of its own, and logs in to no machine over SSH.
const ProxyDir = "clusters.d"

// warnProxy is where a file in clusters.d that can't be read is reported. Tests replace it.
var warnProxy = func(format string, args ...any) { fmt.Fprintf(os.Stderr, format, args...) }

type proxyFile struct {
	Clusters map[string]struct {
		CA    string           `yaml:"ca"`
		Proxy *kvoconfig.Proxy `yaml:"proxy"`
	} `yaml:"clusters"`
}

// findProxy is the proxy that a file in root's clusters.d names for cluster, and that file. A file
// that can't be read is reported and left out; two files that name the cluster are an error, as
// is an entry with no usable proxy: an admin is never taken from a guess.
func findProxy(root, cluster string, caPEM []byte) (*kvoconfig.Proxy, string, error) {
	dir := filepath.Join(root, ProxyDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var found *kvoconfig.Proxy
	var from string
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".yaml" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		file := filepath.Join(dir, n)
		if fi, err := os.Stat(file); err == nil {
			if err := kvoconfig.OwnedFile(fi); err != nil {
				warnProxy("kvoadm: skipping %s: %v\n", file, err)
				continue
			}
		}
		b, err := os.ReadFile(file)
		if err != nil {
			warnProxy("kvoadm: skipping %v\n", err)
			continue
		}
		var f proxyFile
		d := yaml.NewDecoder(bytes.NewReader(b))
		d.KnownFields(true)
		if err := d.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
			warnProxy("kvoadm: skipping %s: %v\n", file, err)
			continue
		}
		e, ok := f.Clusters[cluster]
		if !ok {
			continue
		}
		if from != "" {
			return nil, "", fmt.Errorf("cluster %s: both %s and %s name its proxy: remove one", cluster, from, file)
		}
		if err := (kvoconfig.Context{Proxy: e.Proxy}).ProxyProblem(); err != nil {
			return nil, "", fmt.Errorf("cluster %s in %s %w", cluster, file, err)
		}
		if err := sameCA(e.CA, caPEM); err != nil {
			return nil, "", fmt.Errorf("cluster %s in %s: %w", cluster, file, err)
		}
		found, from = e.Proxy, file
	}
	return found, from, nil
}

// sameCA is why pin doesn't name the cluster CA in caPEM, or nil.
func sameCA(pin string, caPEM []byte) error {
	if pin == "" {
		return errors.New("names no ca (sha256:…): the proxy is taken only for the cluster with that CA")
	}
	if len(caPEM) == 0 {
		return errors.New("this folder's cluster.yaml has no ca to check the proxy's against")
	}
	fp, err := client.Fingerprint(caPEM)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(pin), fp) {
		return fmt.Errorf("its ca %s is not this folder's cluster CA (%s): it is another cluster's", pin, fp)
	}
	return nil
}

// Proxied says whether another program on this machine holds this cluster's admin sign-in.
func (c *Config) Proxied() bool { return c.proxy != nil || c.proxyErr != nil }

// ProxyFile is the file in clusters.d that names this cluster's proxy ("" when there is none).
func (c *Config) ProxyFile() string { return c.proxyFrom }

// Proxy is the cluster's proxy (nil when there is none).
func (c *Config) Proxy() *kvoconfig.Proxy { return c.proxy }

// ErrSSHProxied is what a command that would log in to a machine says for a proxied admin: the
// program that holds the sign-in holds the SSH key too, and nothing passes SSH through it yet.
func (c *Config) ErrSSHProxied() error {
	if c.proxyErr != nil {
		return c.proxyErr
	}
	return fmt.Errorf("cluster %s: its admin sign-in is held by a proxy (%s), and kvoadm doesn't log in to machines over SSH through one yet. "+
		"Use a cluster folder with an admin credential and SSH key of its own on this machine for this", c.Cluster(), c.proxyFrom)
}

func (c *Config) errCredentialProxied() error {
	if c.proxyErr != nil {
		return c.proxyErr
	}
	return fmt.Errorf("cluster %s: its admin sign-in is held by a proxy (%s): kvoadm writes no admin credential beside it. "+
		"Remove that file first to keep a credential in the folder", c.Cluster(), c.proxyFrom)
}

func (c *Config) proxiedClient() (*client.Client, error) {
	if c.proxyErr != nil {
		return nil, c.proxyErr
	}
	if c.Local.Certificate != "" || c.Local.Key != "" {
		return nil, fmt.Errorf("cluster %s: %s names an admin credential and %s a proxy: keep one", c.Cluster(), c.LocalPath(), c.proxyFrom)
	}
	if err := kvoconfig.OwnedSocket(c.proxy.Socket); err != nil {
		return nil, fmt.Errorf("cluster %s: %w", c.Cluster(), err)
	}
	return client.NewProxied(c.proxy.Socket, c.proxy.Cluster), nil
}
