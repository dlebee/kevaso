package agent_test

import "kevaso.com/core/internal/providers"

// mountDrivers is a worker's storage drivers in a test: one node mounting the named classes.
type mountDrivers map[string]providers.Node

func (d mountDrivers) Mounter(class string) (providers.Node, bool) {
	n, ok := d[class]
	return n, ok
}

func (mountDrivers) DevicePrefixes(string) ([]string, bool, error) { return nil, false, nil }
