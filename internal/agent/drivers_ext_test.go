package agent_test

import "kevaso.com/core/sdk/kplugin"

// mountDrivers is a worker's storage drivers in a test: one node mounting the named classes.
type mountDrivers map[string]kplugin.Node

func (d mountDrivers) Mounter(class string) (kplugin.Node, bool) {
	n, ok := d[class]
	return n, ok
}

func (mountDrivers) DevicePrefixes(string) ([]string, bool, error) { return nil, false, nil }
