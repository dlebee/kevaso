package agent

import (
	"context"
	"os"

	"kevaso.com/core/builtin/kri/hostusage"
)

// readHostCounters reads /proc/stat and /proc/meminfo.
func readHostCounters(context.Context) (HostCounters, error) {
	h, err := hostusage.ReadHost(os.ReadFile)
	return HostCounters{CPUSeconds: h.CPUSeconds, Cores: h.Cores, Memory: h.Memory, MemoryCapacity: h.MemoryCapacity}, err
}
