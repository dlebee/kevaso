//go:build !linux

package worker

import "errors"

// ensureSandboxIface: OpenShell runs on Linux workers only.
func ensureSandboxIface() error { return errors.New("the sandbox endpoint is a Linux worker's") }
