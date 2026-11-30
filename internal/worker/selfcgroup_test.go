package worker

import "testing"

// The agent's cgroup, which the silo firewall lets reach the host's silos (kni Host.Self), is the
// unified hierarchy's line of /proc/self/cgroup.
func TestCgroupV2PathIsTheUnifiedLine(t *testing.T) {
	for in, want := range map[string]string{
		"0::/system.slice/kevasod.service\n":                             "system.slice/kevasod.service",
		"12:cpu,cpuacct:/system.slice\n0::/system.slice/kevasod.service": "system.slice/kevasod.service",
		"0::/\n":                         "", // the root: nothing to tell apart
		"4:memory:/system.slice/kevasod": "", // cgroup v1 only
		"":                               "",
	} {
		if got := cgroupV2Path([]byte(in)); got != want {
			t.Errorf("cgroupV2Path(%q) = %q, want %q", in, got, want)
		}
	}
}
