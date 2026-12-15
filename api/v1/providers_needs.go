package v1

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"kevaso.com/core/api/meta"
)

var (
	capName    = regexp.MustCompile(`^CAP_[A-Z_]+$`)
	deviceName = regexp.MustCompile(`^/dev/[a-z0-9/_-]+$`)
)

// ProviderWriteRoots are the folders provider data lives in. Provider NAME may write exactly
// ROOT/kevaso-provider-NAME for the first three, and /srv/NAME: never a folder deeper (the side owns
// the one above it and could make it a symlink before its next start), never a system folder or
// Kevaso's own (/var/lib/kevaso, /etc/kevaso), never another provider's.
var ProviderWriteRoots = []string{"/var/lib", "/var/cache", "/var/log", "/srv"}

// ProviderWritePaths are the folders provider name may ask to write.
func ProviderWritePaths(name string) []string {
	var out []string
	for _, root := range ProviderWriteRoots[:3] {
		out = append(out, root+"/kevaso-provider-"+name)
	}
	return append(out, "/srv/"+name)
}

// WritePathProblem says why provider name may not be given folder p to write, or nil.
func WritePathProblem(name, p string) error {
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, " \t\n\r\"'\\%$;") {
		return fmt.Errorf("write path %q: a clean absolute folder", p)
	}
	for _, own := range ProviderWritePaths(name) {
		if p == own {
			return nil
		}
	}
	return fmt.Errorf("write path %q: provider %s may write only its own folders: %s", p, name, strings.Join(ProviderWritePaths(name), ", "))
}

// Check says what's wrong with provider name's needs on one side.
func (n ProviderNeeds) Check(name, side string) error {
	for _, c := range n.Capabilities {
		if !capName.MatchString(c) {
			return fmt.Errorf("%sSide.needs: capability %q (like CAP_SYS_ADMIN)", side, c)
		}
	}
	for _, d := range n.Devices {
		if !deviceName.MatchString(d) || path.Clean(d) != d {
			return fmt.Errorf("%sSide.needs: device %q (a path under /dev)", side, d)
		}
	}
	for _, p := range n.WritePaths {
		if err := WritePathProblem(name, p); err != nil {
			return fmt.Errorf("%sSide.needs: %w", side, err)
		}
	}
	switch {
	case n.HostMounts && !n.Root:
		return fmt.Errorf("%sSide.needs: hostMounts needs root", side)
	case n.HostMounts && len(n.WritePaths) > 0:
		return fmt.Errorf("%sSide.needs: writePaths with hostMounts: nothing is read-only in the host's mount namespace", side)
	}
	return nil
}

// Privileged reports whether the side asks for more than the default.
func (n ProviderNeeds) Privileged() bool {
	return n.Root || len(n.Capabilities) > 0 || len(n.Devices) > 0 || n.HostMounts || len(n.WritePaths) > 0
}

// Mounts reports whether the side may mount file systems (CAP_SYS_ADMIN).
func (n ProviderNeeds) Mounts() bool {
	for _, c := range n.Capabilities {
		if c == "CAP_SYS_ADMIN" {
			return true
		}
	}
	return false
}

// Source is the side's binary for an OS and CPU, if the Provider has one.
func (s *ProviderSide) Source(goos, arch string) (ProviderSource, bool) {
	if s == nil {
		return ProviderSource{}, false
	}
	for _, src := range s.Sources {
		if src.OS == goos && src.Arch == arch {
			return src, true
		}
	}
	return ProviderSource{}, false
}

// PlacedOn is where the controller side runs: workers (the default) or systemNodes.
func (s *ProviderSide) PlacedOn() string {
	if s != nil && s.Placement != nil && s.Placement.On != "" {
		return s.Placement.On
	}
	return PlacementWorkers
}

// Side is the Provider's side by name (node | controller), nil if it has none.
func (p *Provider) Side(side string) *ProviderSide {
	switch side {
	case SideNode:
		return p.Spec.NodeSide
	case SideController:
		return p.Spec.ControllerSide
	}
	return nil
}

// ControllerHosts are the workers that run p's controller side when it is placed on workers: the
// first placement.copies (default 1) ready workers, by name, that its selectors pick. Every host
// works it out the same from the Hosts, so no one has to hand out the places.
func ControllerHosts(p *Provider, hosts []*Host) []string {
	cs := p.Spec.ControllerSide
	if cs == nil || cs.PlacedOn() != PlacementWorkers {
		return nil
	}
	copies := 1
	var placeSel map[string]string
	if cs.Placement != nil {
		placeSel = cs.Placement.HostSelector
		if cs.Placement.Copies > 0 {
			copies = cs.Placement.Copies
		}
	}
	var names []string
	for _, h := range hosts {
		if h.Spec.Components.Worker == nil || h.DeletionTimestamp != nil {
			continue
		}
		if r := meta.FindCondition(h.Status.Conditions, "Ready"); r == nil || r.Status != meta.ConditionTrue {
			continue
		}
		// A host that said its OS and CPU and that the Provider has no binary for would refuse
		// the side (NoSource) and hold it there: it isn't a candidate. One that hasn't said yet (an
		// older kevasod) still is.
		if h.Status.OS != "" {
			if _, ok := cs.Source(h.Status.OS, h.Status.Arch); !ok {
				continue
			}
		}
		l := HostLabels(h)
		if hostSelects(cs.HostSelector, l) && hostSelects(placeSel, l) {
			names = append(names, h.Name)
		}
	}
	sort.Strings(names)
	if len(names) > copies {
		names = names[:copies]
	}
	return names
}

// hostSelects reports whether every label of sel is on the host (an empty selector picks every host).
func hostSelects(sel, labels map[string]string) bool {
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}
