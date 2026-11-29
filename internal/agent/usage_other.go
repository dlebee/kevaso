//go:build !linux && !darwin

package agent

import (
	"context"
	"fmt"
	"runtime"

	"kevaso.com/core/sdk/kri"
)

// readHostCounters: a host on another OS doesn't run silos (kevasod is Linux and macOS only).
func readHostCounters(context.Context) (HostCounters, error) {
	return HostCounters{}, fmt.Errorf("%w on %s", kri.ErrNoUsage, runtime.GOOS)
}
