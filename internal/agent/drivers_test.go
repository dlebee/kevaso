package agent

import "kevaso.com/core/internal/providers"

// testDrivers is a worker's storage drivers in a test: a node per mounted class, a device prefix
// per block class.
type testDrivers struct {
	nodes    map[string]providers.Node
	prefixes map[string]string
}

func (d testDrivers) Mounter(class string) (providers.Node, bool) {
	n, ok := d.nodes[class]
	return n, ok
}

func (d testDrivers) DevicePrefixes(class string) ([]string, bool, error) {
	p, ok := d.prefixes[class]
	if !ok {
		return nil, false, nil
	}
	return []string{p}, true, nil
}
