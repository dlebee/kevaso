package v1

import (
	"time"

	"kevaso.com/core/api/meta"
)

// SiloUsage is what one silo uses now (`kvo top silos`, GET …/silos/NAME/usage; every silo of a
// namespace: …/silos/-/usage). It isn't stored and has no history: its host's agent reads the
// silo's counters every UsageWindow, and this is its latest reading.
type SiloUsage struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	Host            string `json:"host,omitempty"`
	Runtime         string `json:"runtime,omitempty"`
	// CPU is the cores it used over Window (0.25: a quarter of one core); nil until its host has
	// read it twice (a silo started less than one window ago).
	CPU *float64 `json:"cpu,omitempty"`
	// CPULimit is the cores it may use: a container's resources.limits.cpu, a VM's vCPUs (its
	// request rounded up). 0: no cap (a container with no limit).
	CPULimit float64 `json:"cpuLimit,omitempty"`
	// Memory is what it holds of its host's memory, in bytes: its cgroup's working set (memory
	// less inactive file cache), or its VM process's memory where it has no cgroup of its own.
	Memory *int64 `json:"memory,omitempty"`
	// MemoryLimit is what Memory is held to: its container's limit, its VM's size (0: none).
	MemoryLimit int64 `json:"memoryLimit,omitempty"`
	// MemoryNote says what Memory means where it isn't the silo's own use (a tart VM: its whole
	// size, since a macOS guest holds all its memory).
	MemoryNote string `json:"memoryNote,omitempty"`
	// OOMKills counts the out-of-memory kills inside it since it started (containers).
	OOMKills int64 `json:"oomKills,omitempty"`
	// SampledAt is when it was read, over Window (the time between its last two readings).
	SampledAt *time.Time `json:"sampledAt,omitempty"`
	Window    string     `json:"window,omitempty"`
	// Unknown, if set, says why there are no numbers: the silo doesn't run, its host doesn't
	// answer, its runtime can't tell (a host on cgroup v1).
	Unknown string `json:"unknown,omitempty"`
}

// SiloUsageList is every silo's usage of a namespace, or of the cluster.
type SiloUsageList struct {
	meta.TypeMeta `json:",inline"`
	Items         []SiloUsage `json:"items"`
}

// HostUsage is what a host uses now (`kvo top hosts`, GET /hosts/NAME/usage; every host:
// /hosts/-/usage): the whole machine's, and its silos' sum, beside what the scheduler counts.
type HostUsage struct {
	meta.TypeMeta   `json:",inline"`
	meta.ObjectMeta `json:"metadata"`
	// CPU is the cores in use on the whole machine over Window, of CPUCapacity.
	CPU         *float64 `json:"cpu,omitempty"`
	CPUCapacity int      `json:"cpuCapacity,omitempty"`
	// Memory is the memory in use on the whole machine (total less available), of
	// MemoryCapacity.
	Memory         *int64 `json:"memory,omitempty"`
	MemoryCapacity int64  `json:"memoryCapacity,omitempty"`
	// Allocatable is what its worker offers silos (status.allocatable); Requested the sum of the
	// resources of the silos placed on it: whether another silo fits is Requested against
	// Allocatable, what scheduling counts.
	Allocatable HostResources   `json:"allocatable,omitempty"`
	Requested   UsageQuantities `json:"requested,omitempty"`
	// SilosUsing is the sum of its silos' usage: against Requested, whether its silos ask for
	// more than they use.
	SilosUsing UsageQuantities `json:"silosUsing,omitempty"`
	// Silos counts the silos placed on it.
	Silos     int        `json:"silos,omitempty"`
	SampledAt *time.Time `json:"sampledAt,omitempty"`
	Window    string     `json:"window,omitempty"`
	Unknown   string     `json:"unknown,omitempty"`
}

// UsageQuantities are cores and bytes.
type UsageQuantities struct {
	CPU    float64 `json:"cpu,omitempty"`
	Memory int64   `json:"memory,omitempty"`
}

// HostUsageList is every host's usage.
type HostUsageList struct {
	meta.TypeMeta `json:",inline"`
	Items         []HostUsage `json:"items"`
}

// UsageWindow is how often a host's agent reads its silos' counters and its own (E058: 20 silos
// every 15 s cost 0.05% of one core).
const UsageWindow = 15 * time.Second

// UsageAll is the name that means every silo (or host) in a usage path: …/silos/-/usage. It is
// never an object's name ("-" isn't a DNS label).
const UsageAll = "-"
