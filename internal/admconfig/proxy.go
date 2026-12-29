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
//	    dir: /Users/bob/infra/clusters/home   # the cluster folder, a full path
//	    ca: sha256:…   # the cluster CA's fingerprint, as kvo login --ca takes it
//	    proxy:
//	      socket: /Users/bob/.some-program/kvoadm.sock
//	      cluster: home
//
// cluster.yaml is the team's (often a repository's), so neither its name nor its CA alone may pick
// whose admin sign-in is used: an entry counts only for the folder it names, and only while that
// folder's cluster.yaml has its name and CA.
// Removing the file removes the proxy. kvoadm then sends what goes to the control plane to the
// proxy's socket with no credential of its own, and logs in to no machine over SSH.
const ProxyDir = "clusters.d"

type proxyFile struct {
	Clusters map[string]proxyEntry `yaml:"clusters"`
}

type proxyEntry struct {
	Dir   string           `yaml:"dir"` // the cluster folder it is for, a full path
	CA    string           `yaml:"ca"`  // the cluster CA's fingerprint
	Proxy *kvoconfig.Proxy `yaml:"proxy"`
}

// findProxy is the proxy that a file in root's clusters.d names for the cluster folder folder, and
// that file. An entry counts for a folder only when its dir is that folder, the folder's
// cluster.yaml has the entry's name, and its CA is the entry's: cluster.yaml is the team's file, and
// what it says alone never picks whose admin sign-in is used. Nothing here is a guess: a file in
// clusters.d that can't be read, two entries for one folder, or one that doesn't match its folder
// is an error, and the folder counts as proxied (no credential of its own, no SSH) until it's fixed.
func findProxy(root, folder, cluster string, caPEM []byte) (*kvoconfig.Proxy, string, error) {
	dir := filepath.Join(root, ProxyDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if err := kvoconfig.OwnedDir(dir); err != nil {
		return nil, "", fmt.Errorf("%s can't be used (%v): fix it; until then no cluster folder here uses SSH or a credential of its own", dir, err)
	}
	here, err := realDir(folder)
	if err != nil {
		return nil, "", err
	}
	var found *proxyEntry
	var from, name string
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".yaml" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		file := filepath.Join(dir, n)
		f, err := readProxyFile(file)
		if err != nil {
			return nil, "", fmt.Errorf("%s can't be used (%v): fix or remove it; until then no cluster folder here uses SSH or a credential of its own", file, err)
		}
		keys := make([]string, 0, len(f.Clusters))
		for k := range f.Clusters {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			e := f.Clusters[k]
			if e.Dir == "" {
				return nil, "", fmt.Errorf("cluster %s in %s names no dir (the cluster folder's full path): it is taken for no folder", k, file)
			}
			if !filepath.IsAbs(e.Dir) {
				return nil, "", fmt.Errorf("cluster %s in %s: its dir %q is not a full path", k, file, e.Dir)
			}
			if d, err := realDir(e.Dir); err != nil || d != here {
				continue // another folder's
			}
			if found != nil {
				return nil, "", fmt.Errorf("folder %s: both %s and %s name a proxy for it: remove one", folder, from, file)
			}
			found, from, name = &e, file, k
		}
	}
	if found == nil {
		return nil, "", nil
	}
	if name != cluster {
		return nil, "", fmt.Errorf("folder %s: %s names it cluster %s, but its cluster.yaml says %s", folder, from, name, cluster)
	}
	if err := (kvoconfig.Context{Proxy: found.Proxy}).ProxyProblem(); err != nil {
		return nil, "", fmt.Errorf("cluster %s in %s %w", name, from, err)
	}
	if err := sameCA(found.CA, caPEM); err != nil {
		return nil, "", fmt.Errorf("cluster %s in %s: %w", name, from, err)
	}
	return found.Proxy, from, nil
}

// readProxyFile reads one file of clusters.d strictly: the person's own, and nothing unknown in it.
func readProxyFile(file string) (proxyFile, error) {
	var f proxyFile
	b, err := kvoconfig.ReadOwnFile(file)
	if err != nil {
		return f, err
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return f, err
	}
	return f, nil
}

// realDir is dir as a full path with its links followed, to compare two folders.
func realDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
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

// HeldByProxy names the file in clusters.d with an entry for the cluster whose CA is caPEM, in any
// folder, or "": kvoadm init --from would otherwise write an admin credential of its own beside the
// program's (and --replace could revoke the program's certificate). A clusters.d that can't be read
// is an error: nothing here is a guess.
func HeldByProxy(caPEM []byte) (string, error) {
	root, err := Root()
	if err != nil {
		return "", nil
	}
	fp, err := client.Fingerprint(caPEM)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, ProxyDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		file := filepath.Join(dir, e.Name())
		f, err := readProxyFile(file)
		if err != nil {
			return "", fmt.Errorf("%s can't be used (%v): fix or remove it", file, err)
		}
		for _, c := range f.Clusters {
			if strings.EqualFold(strings.TrimSpace(c.CA), fp) {
				return file, nil
			}
		}
	}
	return "", nil
}
