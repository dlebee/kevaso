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
	"golang.org/x/text/unicode/norm"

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
	stopped := func(what string, err error) error {
		return fmt.Errorf("%q can't be used (%s): fix or remove it. Until then every cluster folder on this machine is stopped "+
			"from using SSH or an admin credential of its own", what, kvoconfig.OneLine(err.Error()))
	}
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, "", nil // no clusters.d (a link to a folder that's gone is not "none": ReadDir says so)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", stopped(dir, err)
	}
	if err := kvoconfig.OwnedDir(dir); err != nil {
		return nil, "", stopped(dir, err)
	}
	here, err := os.Stat(folder)
	if err != nil {
		return nil, "", err
	}
	var found *proxyEntry
	var from, name string
	files := proxyFiles(entries)
	for _, n := range files {
		file := filepath.Join(dir, n)
		f, err := readProxyFile(file)
		if err != nil {
			return nil, "", stopped(file, err)
		}
		keys := make([]string, 0, len(f.Clusters))
		for k := range f.Clusters {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			e := f.Clusters[k]
			if e.Dir == "" {
				return nil, "", stopped(file, fmt.Errorf("cluster %q names no dir, the cluster folder's full path", k))
			}
			if !filepath.IsAbs(e.Dir) {
				return nil, "", stopped(file, fmt.Errorf("cluster %q: its dir %q is not a full path", k, e.Dir))
			}
			// The same folder however its path is spelled (case, Unicode form, links, firmlinks).
			fi, err := os.Stat(e.Dir)
			if errors.Is(err, os.ErrNotExist) {
				continue // a folder that isn't there is not this one
			}
			if err != nil { // can't tell whether it is this folder
				return nil, "", stopped(file, fmt.Errorf("cluster %q: its dir can't be looked at: %v", k, err))
			}
			if !os.SameFile(fi, here) {
				continue // another folder's
			}
			if found != nil {
				return nil, "", fmt.Errorf("folder %q: both %q and %q name a proxy for it: remove one", folder, from, file)
			}
			found, from, name = &e, file, k
		}
	}
	if found == nil {
		return nil, "", nil
	}
	if name != cluster {
		return nil, "", fmt.Errorf("folder %q: %q names it cluster %q, but its cluster.yaml says %q", folder, from, name, cluster)
	}
	if err := (kvoconfig.Context{Proxy: found.Proxy}).ProxyProblem(); err != nil {
		return nil, "", fmt.Errorf("cluster %q in %q %w", name, from, err)
	}
	if err := sameCA(found.CA, caPEM); err != nil {
		return nil, "", fmt.Errorf("cluster %q in %q: %w", name, from, err)
	}
	return found.Proxy, from, nil
}

// proxyFiles are the names in clusters.d that are read, sorted: .yaml or .yml in any case, but not
// an editor's lock file (.#…) or macOS's metadata (._…).
func proxyFiles(entries []os.DirEntry) []string {
	var names []string
	for _, e := range entries {
		n := e.Name()
		switch strings.ToLower(filepath.Ext(n)) {
		case ".yaml", ".yml":
			if !strings.HasPrefix(n, ".#") && !strings.HasPrefix(n, "._") { // an editor's lock file, macOS's metadata
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	return names
}

// readProxyFile reads one file of clusters.d strictly: the person's own, one YAML document, and
// nothing unknown in it.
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
	var more any
	if err := d.Decode(&more); !errors.Is(err, io.EOF) {
		return f, errors.New("more than one YAML document")
	}
	return f, nil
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
		return fmt.Errorf("its ca %q is not this folder's cluster CA (%s): it is another cluster's", pin, fp)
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
	return fmt.Errorf("cluster %q: its admin sign-in is held by a proxy (%q), and kvoadm doesn't log in to machines over SSH through one yet. "+
		"Use a cluster folder with an admin credential and SSH key of its own on this machine for this", c.Cluster(), c.proxyFrom)
}

func (c *Config) errCredentialProxied() error {
	if c.proxyErr != nil {
		return c.proxyErr
	}
	return fmt.Errorf("cluster %q: its admin sign-in is held by a proxy (%q): kvoadm writes no admin credential beside it. "+
		"Remove that file first to keep a credential in the folder", c.Cluster(), c.proxyFrom)
}

func (c *Config) proxiedClient() (*client.Client, error) {
	if c.proxyErr != nil {
		return nil, c.proxyErr
	}
	if c.Local.Certificate != "" || c.Local.Key != "" {
		return nil, fmt.Errorf("cluster %q: %s names an admin credential and %q a proxy: keep one", c.Cluster(), c.LocalPath(), c.proxyFrom)
	}
	if err := kvoconfig.OwnedSocket(c.proxy.Socket); err != nil {
		return nil, fmt.Errorf("cluster %s: %w", c.Cluster(), err)
	}
	return client.NewProxied(c.proxy.Socket, c.proxy.Cluster), nil
}

// HeldByProxy names the file in clusters.d with an entry for the cluster whose CA is caPEM (in any
// folder), or for the folder folder (with any CA), or "": kvoadm init --from would otherwise write
// an admin credential of its own beside the program's (and --replace could revoke the program's
// certificate). A clusters.d that can't be read is an error: nothing here is a guess.
func HeldByProxy(folder string, caPEM []byte) (string, error) {
	root, err := Root()
	if err != nil {
		return "", nil
	}
	fp, err := client.Fingerprint(caPEM)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, ProxyDir)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	if err := kvoconfig.OwnedDir(dir); err != nil {
		return "", fmt.Errorf("%q can't be used (%s): fix it", dir, kvoconfig.OneLine(err.Error()))
	}
	for _, n := range proxyFiles(entries) {
		file := filepath.Join(dir, n)
		f, err := readProxyFile(file)
		if err != nil {
			return "", fmt.Errorf("%q can't be used (%s): fix or remove it", file, kvoconfig.OneLine(err.Error()))
		}
		for _, c := range f.Clusters {
			if strings.EqualFold(strings.TrimSpace(c.CA), fp) || sameFolder(c.Dir, folder) {
				return file, nil
			}
		}
	}
	return "", nil
}

// sameFolder says whether a and b are one folder: the same file once both are there, else the same
// cleaned full path (case aside, for a folder that is yet to be made on a case-blind disk).
func sameFolder(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	fa, ea := os.Stat(a)
	fb, eb := os.Stat(b)
	if ea == nil && eb == nil {
		return os.SameFile(fa, fb)
	}
	aa, _ := filepath.Abs(a)
	ab, _ := filepath.Abs(b)
	aa, ab = filepath.Clean(aa), filepath.Clean(ab)
	if strings.EqualFold(aa, ab) {
		return true
	}
	// One not made yet: the same name in the same parent, however the parent is spelled, going up
	// until something is there (a link to a folder whose own folders aren't made yet).
	if !strings.EqualFold(norm.NFC.String(filepath.Base(aa)), norm.NFC.String(filepath.Base(ab))) {
		return false
	}
	pa, pb := filepath.Dir(aa), filepath.Dir(ab)
	if pa == aa || pb == ab {
		return false
	}
	return sameFolder(pa, pb)
}

// NamesFolder names the file in clusters.d with an entry whose dir is one of dirs, and that dir, or
// "": a folder kvoadm can't load (a merge conflict in cluster.yaml) is still a proxied one when an
// entry names it. A clusters.d that can't be read is an error.
func NamesFolder(dirs ...string) (file, dir string, err error) {
	root, err := Root()
	if err != nil {
		return "", "", nil
	}
	cd := filepath.Join(root, ProxyDir)
	if _, err := os.Lstat(cd); errors.Is(err, os.ErrNotExist) {
		return "", "", nil
	}
	entries, err := os.ReadDir(cd)
	if err != nil {
		return cd, "", err
	}
	if err := kvoconfig.OwnedDir(cd); err != nil {
		return cd, "", err
	}
	for _, n := range proxyFiles(entries) {
		f := filepath.Join(cd, n)
		pf, err := readProxyFile(f)
		if err != nil {
			return f, "", err
		}
		for _, e := range pf.Clusters {
			for _, d := range dirs {
				if sameFolder(e.Dir, d) {
					return f, d, nil
				}
			}
		}
	}
	return "", "", nil
}

// Unusable stands for a cluster folder that is there but can't be loaded: it counts as proxied with
// err as the reason, so no command logs in over SSH or uses a credential on a guess that there is
// no proxy.
func Unusable(dir string, err error) *Config {
	return &Config{dir: dir, proxyErr: fmt.Errorf("cluster folder %s can't be read (%w): fix it first", dir, err)}
}

// SameFolder says whether a and b are one folder (sameFolder).
func SameFolder(a, b string) bool { return sameFolder(a, b) }
