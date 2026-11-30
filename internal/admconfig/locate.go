package admconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// Where is what a command was told about the cluster folder.
type Where struct {
	Dir     string // --cluster-dir
	Cluster string // --cluster
	Cwd     string // where the search for a cluster.yaml starts ("": the current directory)
}

// Locate names the folder of the cluster a command acts on. In order:
//
//  1. --cluster-dir;
//  2. $KVOADM_CLUSTER_DIR;
//  3. the current directory or the nearest parent that holds kvoadm's cluster.yaml, as git finds
//     .git;
//  4. ~/.kevaso/clusters/NAME, NAME being --cluster, else $KVOADM_CLUSTER, else the only one.
//
// A --cluster that names another cluster than the folder found by 1 to 3 is refused: acting on
// a cluster other than the one asked for is never right.
func Locate(w Where) (string, error) {
	if dir, how, err := w.given(); err != nil || dir != "" {
		if err != nil {
			return "", err
		}
		if name, ok := clusterIn(dir); ok {
			if err := w.sameCluster(dir, name, how); err != nil {
				return "", err
			}
		}
		return dir, nil
	}
	root, err := Root()
	if err != nil {
		return "", err
	}
	name, err := Pick(root, w.Cluster)
	if err != nil {
		return "", err
	}
	return Dir(root, name), nil
}

// ForInit names the folder kvoadm init makes, or the one it adopts (a teammate's clone: the
// cluster.yaml is there, this machine's local.yaml isn't). The order is Locate's; where Locate
// would look for a folder by name, init makes ~/.kevaso/clusters/NAME (NAME: --cluster, else
// $KVOADM_CLUSTER, else "kevaso"). exists says a cluster.yaml is already there.
func ForInit(w Where) (dir string, exists bool, err error) {
	dir, how, err := w.given()
	if err != nil {
		return "", false, err
	}
	if dir == "" {
		root, err := Root()
		if err != nil {
			return "", false, err
		}
		name := w.Cluster
		if name == "" {
			name = os.Getenv(EnvCluster)
		}
		if name == "" {
			name = DefaultCluster
		}
		dir, how = Dir(root, name), ""
	}
	name, exists := clusterIn(dir)
	if exists && how != "" {
		if err := w.sameCluster(dir, name, how); err != nil {
			return "", false, err
		}
	}
	return dir, exists, nil
}

// given is the folder steps 1 to 3 name ("" when none does), and how it was found.
func (w Where) given() (dir, how string, err error) {
	if w.Dir != "" {
		abs, err := filepath.Abs(w.Dir)
		return abs, "--cluster-dir", err
	}
	if d := os.Getenv(EnvDir); d != "" {
		abs, err := filepath.Abs(d)
		return abs, "$" + EnvDir, err
	}
	cwd := w.Cwd
	if cwd == "" {
		if cwd, err = os.Getwd(); err != nil {
			return "", "", nil // no current directory: nothing to search
		}
	}
	if d := findUp(cwd); d != "" {
		return d, "found from the current directory", nil
	}
	return "", "", nil
}

func (w Where) sameCluster(dir, name, how string) error {
	if w.Cluster == "" || w.Cluster == name {
		return nil
	}
	return fmt.Errorf("%s (%s) is cluster %q's folder, but --cluster %s was given: leave --cluster out to act on %s, or name the other cluster's folder with --cluster-dir PATH",
		dir, how, name, w.Cluster, name)
}

// findUp is dir or its nearest parent that holds kvoadm's cluster.yaml ("" when none does).
func findUp(dir string) string {
	for {
		if _, ok := clusterIn(dir); ok {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// clusterIn reads the cluster's name from dir's cluster.yaml, and says whether the file is
// kvoadm's: other tools have a cluster.yaml too, so it must name a cluster and hold no field
// kvoadm doesn't write. (LoadDir then reads it strictly and explains what's wrong with it.)
func clusterIn(dir string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(dir, SharedFile))
	if err != nil {
		return "", false
	}
	var doc map[string]any
	if yaml.Unmarshal(b, &doc) != nil {
		return "", false
	}
	for k := range doc {
		switch k {
		case "cluster", "server", "ca", "hosts", "admins":
		default:
			return "", false
		}
	}
	name, ok := doc["cluster"].(string)
	return name, ok && name != ""
}

// EnsureGitignore puts kvoadm's private files (local.yaml, the admin credential, the keys) in
// the folder's .gitignore, keeping what the file already holds. It reports whether the folder is
// inside a git repository.
func (c *Config) EnsureGitignore() (inRepo bool, err error) {
	inRepo = insideGit(c.dir)
	path := filepath.Join(c.dir, ".gitignore")
	have, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return inRepo, err
	}
	if strings.Contains(string(have), gitignoreMark) {
		return inRepo, nil
	}
	text := string(have)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	text += gitignoreMark + "\n" + strings.Join(PrivateFiles, "\n") + "\n"
	return inRepo, writeAtomic(path, []byte(text), 0o644)
}

// insideGit reports whether dir is in a git work tree (it or a parent holds .git).
func insideGit(dir string) bool {
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}
