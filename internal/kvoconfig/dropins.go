package kvoconfig

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
)

// DropInDir is the folder next to the config where other programs put their proxied contexts, one
// file per program (or more), so that none edits the person's config. A file is a config with only
// contexts in it:
//
//	contexts:
//	  work/home:
//	    proxy:
//	      socket: /Users/bob/.some-program/kvo.sock
//	      cluster: home
//
// Removing the file removes the contexts.
const DropInDir = "config.d"

// addDropIns adds the contexts of dir's *.yaml files. Only proxied contexts are taken: these files
// say where a proxy is, never which credential to use. The config's own context wins over one of
// the same name. A file or context that can't be used is reported and left out: another program's
// mistake doesn't stop kvo.
func (c *Config) addDropIns(dir string) {
	entries, err := os.ReadDir(dir) // sorted by name
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			warnFile("kvo: skipping %v\n", err)
		}
		return
	}
	if err := OwnedDir(dir); err != nil {
		warnFile("kvo: skipping %s: %v\n", dir, err)
		return
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		file := filepath.Join(dir, e.Name())
		b, err := ReadOwnFile(file)
		if err != nil {
			warnFile("kvo: skipping %s: %v\n", file, err)
			continue
		}
		in, err := parseConfig(b, file)
		if err != nil {
			warnFile("kvo: skipping %v\n", err)
			continue
		}
		names := make([]string, 0, len(in.Contexts))
		for name := range in.Contexts {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			ctx := in.Contexts[name]
			err := errors.New("is not a proxied context")
			if name == "" {
				err = errors.New("has no name")
			} else if ctx.Proxied() {
				err = ctx.ProxyProblem()
				if err == nil && !printsAsIs(name, ctx.Namespace, ctx.Proxy.Socket, ctx.Proxy.Cluster) {
					err = errors.New("has a name, namespace, socket or cluster with control characters, line breaks or tabs")
				}
			}
			if _, taken := c.Contexts[name]; taken && err == nil {
				err = errors.New("is already the name of another context")
			}
			if err != nil {
				warnFile("kvo: skipping context %q of %s: it %v\n", name, file, err)
				continue
			}
			ctx.dropIn = file
			if ns := c.Namespaces[name]; ns != "" {
				ctx.Namespace = ns
			}
			c.Contexts[name] = ctx
		}
	}
}

// SetNamespace sets a context's default namespace (kvo ns).
func (c *Config) SetNamespace(name, namespace string) {
	ctx := c.Contexts[name]
	ctx.Namespace = namespace
	c.Contexts[name] = ctx
	if ctx.dropIn != "" {
		if c.Namespaces == nil {
			c.Namespaces = map[string]string{}
		}
		c.Namespaces[name] = namespace
	}
}

// printsAsIs says whether each of ss is one plain line already: another program's names are shown
// by many commands, so a context with one that isn't is not taken at all.
func printsAsIs(ss ...string) bool {
	for _, s := range ss {
		if OneLine(s) != s {
			return false
		}
	}
	return true
}
