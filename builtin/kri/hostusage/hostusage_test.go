package hostusage

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"kevaso.com/core/sdk/kri"
)

func files(m map[string]string) Read {
	return func(p string) ([]byte, error) {
		if v, ok := m[p]; ok {
			return []byte(v), nil
		}
		return nil, fmt.Errorf("open %s: %w", p, fs.ErrNotExist)
	}
}

func TestCgroupIsTheWorkingSet(t *testing.T) {
	d := "/sys/fs/cgroup/system.slice/docker-1.scope"
	r := files(map[string]string{
		d + "/cpu.stat":       "usage_usec 10030000\nuser_usec 9000000\n",
		d + "/memory.current": "419430400\n",
		d + "/memory.stat":    "anon 300000000\nactive_file 5\ninactive_file 104857600\n",
		d + "/memory.max":     "536870912\n",
		d + "/memory.events":  "low 0\nhigh 0\nmax 4\noom 2\noom_kill 2\n",
	})
	u, err := Cgroup(r, d)
	if err != nil {
		t.Fatal(err)
	}
	if u.CPUSeconds != 10.03 || u.Memory != 300<<20 || u.MemoryLimit != 512<<20 || u.OOMKills != 2 {
		t.Fatalf("%+v", u)
	}
}

func TestCgroupWithNoLimit(t *testing.T) {
	d := "/sys/fs/cgroup/system.slice/kevaso-silo-a.service"
	u, err := Cgroup(files(map[string]string{d + "/cpu.stat": "usage_usec 1\n", d + "/memory.current": "4096\n", d + "/memory.max": "max\n"}), d)
	if err != nil || u.MemoryLimit != 0 || u.Memory != 4096 {
		t.Fatalf("%+v %v", u, err)
	}
}

func TestCgroupGoneIsNotExist(t *testing.T) {
	if _, err := Cgroup(files(nil), "/sys/fs/cgroup/x"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestCheckV2(t *testing.T) {
	if err := CheckV2(files(map[string]string{"/sys/fs/cgroup/cgroup.controllers": "cpu memory"})); err != nil {
		t.Fatal(err)
	}
	if err := CheckV2(files(nil)); !errors.Is(err, ErrCgroupV1) {
		t.Fatal(err)
	}
}

func TestCgroupOf(t *testing.T) {
	r := files(map[string]string{"/proc/42/cgroup": "0::/system.slice/docker-abc.scope\n", "/proc/7/cgroup": "12:memory:/x\n1:name=systemd:/x\n"})
	if d, err := CgroupOf(r, 42); err != nil || d != "/sys/fs/cgroup/system.slice/docker-abc.scope" {
		t.Fatal(d, err)
	}
	if _, err := CgroupOf(r, 7); !errors.Is(err, ErrCgroupV1) {
		t.Fatal(err)
	}
}

func TestProcessNameWithSpaces(t *testing.T) {
	r := files(map[string]string{
		"/proc/433180/stat":   "433180 (libkrun VM) S 1 433180 433180 0 -1 4194560 1 0 0 0 702 300 0 0 20 0 9 0 1 1 1",
		"/proc/433180/status": "Name:\tlibkrun VM\nVmRSS:\t 500000 kB\nRssAnon:\t  454656 kB\nRssFile:\t 1000 kB\n",
	})
	u, err := Process(r, 433180)
	if err != nil {
		t.Fatal(err)
	}
	if u.CPUSeconds != 10.02 || u.Memory != 454656<<10 {
		t.Fatalf("%+v", u)
	}
}

func TestHost(t *testing.T) {
	r := files(map[string]string{
		"/proc/stat":    "cpu  100 0 50 1000 10 5 5 0 0 0\ncpu0 50 0 25 500 5 2 3 0 0 0\ncpu1 50 0 25 500 5 3 2 0 0 0\nintr 1\n",
		"/proc/meminfo": "MemTotal:  1000 kB\nMemFree:  100 kB\nMemAvailable:  600 kB\n",
	})
	h, err := ReadHost(r)
	if err != nil {
		t.Fatal(err)
	}
	if h.CPUSeconds != 1.6 || h.Cores != 2 || h.MemoryCapacity != 1000<<10 || h.Memory != 400<<10 {
		t.Fatalf("%+v", h)
	}
}

func TestAddKeepsTheSmallerLimit(t *testing.T) {
	a := Add(Add(Usage0(), usage(1, 10, 0)), usage(2, 20, 100))
	if a.CPUSeconds != 3 || a.Memory != 30 || a.MemoryLimit != 100 {
		t.Fatalf("%+v", a)
	}
}

func Usage0() kri.Usage { return kri.Usage{} }

func usage(cpu float64, mem, limit int64) kri.Usage {
	return kri.Usage{CPUSeconds: cpu, Memory: mem, MemoryLimit: limit}
}
