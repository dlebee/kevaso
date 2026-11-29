package hostusage

import (
	"sync"

	"kevaso.com/core/sdk/kri"
)

// Dirs remembers where each silo's counters are (a cgroup, a process id), so a sample reads files
// and asks the engine only when what it remembered is gone. The zero value is ready.
type Dirs struct {
	mu sync.Mutex
	m  map[kri.ID]string
}

// Get is what is remembered for id ("": nothing).
func (d *Dirs) Get(id kri.ID) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.m[id]
}

// Set remembers v for id.
func (d *Dirs) Set(id kri.ID, v string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[kri.ID]string{}
	}
	d.m[id] = v
}

// Forget drops what is remembered for id.
func (d *Dirs) Forget(id kri.ID) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.m, id)
}
