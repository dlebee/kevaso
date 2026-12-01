package kvoadm

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/admconfig"
)

func TestParseHostArg(t *testing.T) {
	for _, c := range []struct {
		in   string
		want hostArg
	}{
		{"203.0.113.9", hostArg{User: "root", Address: "203.0.113.9", Role: "full"}},
		{"a=ubuntu@203.0.113.9", hostArg{Name: "a", User: "ubuntu", Address: "203.0.113.9", Role: "full"}},
		{"c=203.0.113.11,db-only", hostArg{Name: "c", User: "root", Address: "203.0.113.11", Role: "db-only"}},
		{"b=ubuntu@cp2.example.com:2222,full,internal-ip=10.0.0.2,external-ip=203.0.113.10,host-key=SHA256:abc,region=ca,zone=a",
			hostArg{Name: "b", User: "ubuntu", Address: "cp2.example.com", Port: 2222, portGiven: true, Role: "full",
				InternalIP: "10.0.0.2", internalSet: true, ExternalIP: "203.0.113.10", extISSet: true, HostKey: "SHA256:abc", Region: "ca", Zone: "a"}},
		{"[fd00::5]:2222,db-only", hostArg{User: "root", Address: "fd00::5", Port: 2222, portGiven: true, Role: "db-only"}},
		{"b=10.0.0.2,api=https://cp2.example.com:6443", hostArg{Name: "b", User: "root", Address: "10.0.0.2", Role: "full", API: "https://cp2.example.com:6443"}},
	} {
		got, err := parseHostArg(c.in)
		if err != nil || got != c.want {
			t.Errorf("%s: %+v %v\nwant %+v", c.in, got, err, c.want)
		}
	}
	for in, want := range map[string]string{
		"c=db-only":                  "the role goes after the address, as in c=ADDRESS,db-only",
		"a=":                         "no address",
		"=203.0.113.9":               "the name before = is one word",
		"a=203.0.113.9,worker":       "a worker isn't a system node",
		"a=203.0.113.9,voter":        `"voter" is not a role (full, db-only) or KEY=VALUE`,
		"a=203.0.113.9,full,db-only": "one role",
		"a=203.0.113.9,color=red":    `unknown "color"`,
		"a=203.0.113.9:99999":        "bad port",
		"a=203.0.113.9,api=cp1:6443": "api= is the URL admins reach this host's API at, https://ADDRESS:PORT",
	} {
		if _, err := parseHostArg(in); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "--host "+in) {
			t.Errorf("%s: %v, want %q", in, err, want)
		}
	}
}

func TestParseSystem(t *testing.T) {
	// One host: the flags of one machine still work as flags.
	hosts, err := parseSystem([]string{"--host", "ubuntu@203.0.113.10", "--kevasod", "/k", "--name", "cp-1", "--ssh-port", "2222", "--worker", "--runtime", "docker"}, true)
	if err != nil || len(hosts) != 1 {
		t.Fatalf("%+v %v", hosts, err)
	}
	if h := hosts[0]; h.User != "ubuntu" || h.Address != "203.0.113.10" || h.Name != "cp-1" || h.SSHPort != 2222 || !h.Worker || h.Role != "full" || h.Store != "" || h.SSHKey != "" {
		t.Fatalf("%+v", h)
	}
	// Three hosts: names, roles and addresses from each --host, etcd from the start.
	hosts, err = parseSystem([]string{"--kevasod", "/k",
		"--host", "a=ubuntu@203.0.113.1:2201,internal-ip=10.0.0.1,host-key=SHA256:a",
		"--host", "b=203.0.113.2",
		"--host", "c=203.0.113.3,db-only", "--cluster-dns", "cp.example.com"}, true)
	if err != nil || len(hosts) != 3 {
		t.Fatalf("%+v %v", hosts, err)
	}
	a, b, c := hosts[0], hosts[1], hosts[2]
	if a.Name != "a" || a.SSHPort != 2201 || a.InternalIP != "10.0.0.1" || a.HostKey != "SHA256:a" || a.Store != "etcd" || a.dbOnly() {
		t.Fatalf("a: %+v", a)
	}
	if b.Name != "b" || b.User != "root" || b.SSHPort != 22 || b.InternalIP != "203.0.113.2" || b.Role != "full" {
		t.Fatalf("b: %+v", b)
	}
	if !c.dbOnly() || c.ClusterDNS != "cp.example.com" {
		t.Fatalf("c: %+v", c)
	}
	// Without a name, the address names the host, as for one machine.
	if hosts, err := parseSystem([]string{"--kevasod", "/k", "--host", "203.0.113.1", "--host", "203.0.113.2", "--host", "203.0.113.3"}, true); err != nil || hosts[2].Name != "203-0-113-3" {
		t.Fatalf("%+v %v", hosts, err)
	}
	for name, c := range map[string]struct {
		args    []string
		install bool
		want    string
	}{
		"no host":                     {[]string{"--kevasod", "/k"}, true, "which machine? give --host"},
		"no kevasod":                  {[]string{"--host", "a=203.0.113.1"}, true, "--kevasod PATH is required"},
		"a name with several":         {[]string{"--kevasod", "/k", "--host", "203.0.113.1", "--host", "203.0.113.2", "--host", "203.0.113.3", "--name", "x"}, true, "--name says something about one machine, and there are 3: put it in that machine's --host instead (NAME=ADDRESS)"},
		"an internal IP with several": {[]string{"--kevasod", "/k", "--host", "203.0.113.1", "--host", "203.0.113.2", "--host", "203.0.113.3", "--internal-ip", "10.0.0.1"}, true, "internal-ip=IP"},
		"a worker with several":       {[]string{"--kevasod", "/k", "--host", "203.0.113.1", "--host", "203.0.113.2", "--host", "203.0.113.3", "--worker"}, true, "kvoadm host enable-worker HOST"},
		"db-only first":               {[]string{"--kevasod", "/k", "--host", "a=203.0.113.1,db-only", "--host", "203.0.113.2", "--host", "203.0.113.3"}, true, "the first host makes the cluster and serves its API: it's full"},
		"the same name twice":         {[]string{"--kevasod", "/k", "--host", "a=203.0.113.1", "--host", "a=203.0.113.2", "--host", "203.0.113.3"}, true, "two --host are named a"},
		"the same machine twice":      {[]string{"--kevasod", "/k", "--host", "a=203.0.113.1", "--host", "b=203.0.113.1", "--host", "203.0.113.3"}, true, "are the same machine"},
		"sqlite with several":         {[]string{"--kevasod", "/k", "--host", "203.0.113.1", "--host", "203.0.113.2", "--host", "203.0.113.3", "--store", "sqlite"}, true, "--store sqlite is for one host"},
		"a name that is no address":   {[]string{"--kevasod", "/k", "--host", "a=cp1.example.com", "--host", "203.0.113.2", "--host", "203.0.113.3"}, true, "--host a=cp1.example.com: cp1.example.com isn't an IPv4 address"},
		"too many at once":            {[]string{"--kevasod", "/k", "--host", "203.0.113.1", "--host", "203.0.113.2", "--host", "203.0.113.3", "--host", "203.0.113.4", "--host", "203.0.113.5", "--host", "203.0.113.6"}, true, "4 hosts join at once at most"},
		"add: the first machine's":    {[]string{"--kevasod", "/k", "--host", "203.0.113.2", "--api-server", "https://x"}, false, "--api-server is for a cluster's first machine (kvoadm system install)"},
		"add: a store":                {[]string{"--kevasod", "/k", "--host", "203.0.113.2", "--store", "etcd"}, false, "--store is for a cluster's first machine"},
	} {
		if _, err := parseSystem(c.args, c.install); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v\nwant %q", name, err, c.want)
		}
	}
	// api=URL: where admins reach a full host's API. The first host's is --api-server said another way.
	hosts, err = parseSystem([]string{"--kevasod", "/k", "--host", "a=203.0.113.1,api=https://a.example.com:6443", "--host", "b=203.0.113.2,api=https://b.example.com:6443", "--host", "c=203.0.113.3,db-only"}, true)
	if err != nil || hosts[0].APIServer != "https://a.example.com:6443" || hosts[1].API != "https://b.example.com:6443" || hosts[2].API != "" {
		t.Fatalf("%+v %v", hosts, err)
	}
	for name, args := range map[string][]string{
		"api= on a db-only host":            {"--kevasod", "/k", "--host", "a=203.0.113.1", "--host", "b=203.0.113.2", "--host", "c=203.0.113.3,db-only,api=https://c:6443"},
		"api= and --api-server that differ": {"--kevasod", "/k", "--host", "a=203.0.113.1,api=https://a:6443", "--api-server", "https://other:6443"},
	} {
		if _, err := parseSystem(args, true); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// system add --host NAME: a host the cluster already has (a worker), by its name alone. No
	// address, and no --kevasod: it has one. A name with an address is a new machine.
	hosts, err = parseSystem([]string{"--host", "w1", "--host", "w2,db-only"}, false)
	if err != nil || !hosts[0].byName || hosts[0].Name != "w1" || !hosts[1].byName || !hosts[1].dbOnly() {
		t.Fatalf("%+v %v", hosts, err)
	}
	if hosts, err := parseSystem([]string{"--kevasod", "/k", "--host", "w1=203.0.113.9"}, false); err != nil || hosts[0].byName {
		t.Fatalf("%+v %v", hosts, err)
	}
	if _, err := parseSystem([]string{"--host", "w1=203.0.113.9"}, false); err == nil || !strings.Contains(err.Error(), "--kevasod PATH is required") {
		t.Fatalf("a new machine with no kevasod: %v", err)
	}
	if _, err := parseSystem([]string{"--kevasod", "/k", "--host", "w1", "--host", "203.0.113.2", "--host", "203.0.113.3"}, true); err == nil {
		t.Fatal("system install took a bare name for a machine")
	}
	// system add takes a db-only host alone (the shape is judged against the cluster, later).
	if hosts, err := parseSystem([]string{"--kevasod", "/k", "--host", "c=203.0.113.3,db-only"}, false); err != nil || !hosts[0].dbOnly() || hosts[0].Store != "" {
		t.Fatalf("%+v %v", hosts, err)
	}
}

// The shape of a control plane, judged before any machine is touched: one is fine, two is
// refused with why and what to do, three or more is fine, an even number is warned about.
func TestCheckShape(t *testing.T) {
	ok := func(existing, adding []string, wantWarn string) {
		t.Helper()
		warn, err := CheckShape(existing, adding)
		if err != nil || (wantWarn == "") != (warn == "") || !strings.Contains(warn, wantWarn) {
			t.Errorf("%v + %v: warning %q, error %v (want warning %q)", existing, adding, warn, err, wantWarn)
		}
	}
	ok(nil, []string{"a"}, "")
	ok(nil, []string{"a", "b", "c"}, "")
	ok(nil, []string{"a", "b", "c", "d"}, "4 voters (a, b, c, d) survive the loss of 1, no more than 3 would")
	ok(nil, []string{"a", "b", "c", "d", "e"}, "")
	ok([]string{"a"}, []string{"b", "c"}, "")
	ok([]string{"a", "b"}, []string{"c"}, "")
	ok([]string{"a", "b", "c"}, []string{"d"}, "an odd number is the better use of the machines")
	ok([]string{"a", "b", "c"}, []string{"d", "e", "f"}, "6 voters (a, b, c, d, e, f) survive the loss of 2, no more than 5 would")

	_, err := CheckShape(nil, []string{"a", "b"})
	if err == nil || !strings.Contains(err.Error(), "2 hosts (a, b) can't be a control plane") ||
		!strings.Contains(err.Error(), "losing either one stops the cluster") ||
		!strings.Contains(err.Error(), "Add a third host, full or db-only (--host NAME=ADDRESS,db-only)") {
		t.Fatalf("two hosts installed: %v", err)
	}
	_, err = CheckShape([]string{"a"}, []string{"b"})
	if err == nil || !strings.Contains(err.Error(), "adding b would leave the cluster with 2 voters (a, b)") ||
		!strings.Contains(err.Error(), "losing either one stops the cluster") ||
		!strings.Contains(err.Error(), "Add two hosts in the same command") {
		t.Fatalf("one voter grown to two: %v", err)
	}
}

func TestMemberOf(t *testing.T) {
	voter := host("a", true, false, false, "", "")
	voter.Status.ControlPlane = &v1.ControlPlaneStatus{Member: "voter"}
	learner := host("b", true, false, false, "", "")
	learner.Status.ControlPlane = &v1.ControlPlaneStatus{Member: "learner"}
	hosts := []v1.Host{voter, learner, host("c", true, true, false, "", ""), host("w", false, false, true, "", "")}
	for name, want := range map[string]string{"a": "voter", "b": "learner", "c": "declared", "w": "", "x": ""} {
		if got := memberOf(hosts, name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// A folder whose cluster has a machine never gets a second cluster: system install on a host that
// isn't the cluster's is refused before anything is dialled. An install that stopped before the
// API came up goes on, on the folder's own first machine.
func TestFirstInstalledNeverMakesASecondCluster(t *testing.T) {
	kc := admconfig.NewDir(filepath.Join(t.TempDir(), "c"), "prod")
	first := SystemHost{InitOptions: InitOptions{Name: "a"}, Role: "full"}
	if done, err := firstInstalled(context.Background(), kc, first); done || err != nil {
		t.Fatalf("a folder with no machine: %v %v", done, err)
	}
	kc.Shared.Server = "https://127.0.0.1:1" // nothing answers there
	kc.RecordHost("a", "root@203.0.113.1:22", "SHA256:a")
	kc.SetRole("a", admconfig.RoleFull, false)
	if done, err := firstInstalled(context.Background(), kc, first); done || err != nil {
		t.Fatalf("the folder's own first machine, its API down: %v %v", done, err)
	}
	other := SystemHost{InitOptions: InitOptions{Name: "z"}, Role: "full"}
	_, err := firstInstalled(context.Background(), kc, other)
	if err == nil || !strings.Contains(err.Error(), "cluster prod already has a control plane (a), and z isn't one of its hosts: one folder is one cluster") ||
		!strings.Contains(err.Error(), "kvoadm system add --host") || !strings.Contains(err.Error(), "kvoadm init --cluster OTHER") {
		t.Fatalf("another machine installed into a folder that has a cluster: %v", err)
	}
	other.Restore = "backup.kvb" // a restore brings the cluster back on a machine of its choosing
	if done, err := firstInstalled(context.Background(), kc, other); done || err != nil {
		t.Fatalf("a restore: %v %v", done, err)
	}
}

// The removed spellings say where the work went.
func TestRemovedSystemNodeSpellings(t *testing.T) {
	home := folderEnv(t)
	_, errs, code := runKvoadm("host", "add", "root@203.0.113.9", "--kevasod", "/k", "--install", "control-plane")
	if code == 0 || !strings.Contains(errs, "kvoadm host add is gone") || !strings.Contains(errs, "kvoadm system add --host") || !strings.Contains(errs, "kvoadm worker install --host") {
		t.Fatalf("host add: %d %s", code, errs)
	}
	_, errs, code = runKvoadm("worker", "install", "--host", "root@203.0.113.9", "--kevasod", "/k", "--state-only")
	if code == 0 || !strings.Contains(errs, "system nodes are added with kvoadm system add") {
		t.Fatalf("worker install --state-only: %d %s", code, errs)
	}
	_, errs, code = runKvoadm("host", "install", "w1", "control-plane")
	if code == 0 || !strings.Contains(errs, "kvoadm host install is gone: a worker becomes a system node with kvoadm system add --host HOST[,db-only]") {
		t.Fatalf("host install: %d %s", code, errs)
	}
	_, errs, code = runKvoadm("store", "migrate", "sys")
	if code == 0 || strings.Contains(errs, "store migrate") {
		t.Fatalf("store migrate is gone from the usage: %d %s", code, errs)
	}
	// Two hosts are refused before the folder or any machine is needed for anything else.
	if err := admconfig.NewDir(admconfig.Dir(filepath.Join(home, ".kevaso"), "c"), "c").Save(); err != nil {
		t.Fatal(err)
	}
	_, errs, code = runKvoadm("system", "install", "--kevasod", "/k", "--ssh-key", "/nonexistent", "--host", "a=203.0.113.1", "--host", "b=203.0.113.2")
	if code == 0 || !strings.Contains(errs, "2 hosts (a, b) can't be a control plane") {
		t.Fatalf("two hosts: %d %s", code, errs)
	}
}

// system install --worker settles what its flags leave out from the machine, as worker install
// does: on a machine with KVM and no volume group, silo disks go in a file, or cloud-hypervisor
// installs and stays Failed ("volume group kevaso missing"). Found on a Lima VM, the local guide.
func TestSystemInstallWorkerPlansStorage(t *testing.T) {
	kvm := map[string]string{"os_id": "ubuntu", "kvm": "yes", "kernel": "6.8.0", "vg": "no", "disk_free_gib": "37"}
	plan := func(args ...string) SystemHost {
		t.Helper()
		hosts, err := parseSystem(append([]string{"--host", "local=203.0.113.10", "--kevasod", "/k"}, args...), true)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := planSystemWorker(&hosts[0], kvm, strings.NewReader(""), &out); err != nil {
			t.Fatal(err)
		}
		return hosts[0]
	}
	h := plan("--worker")
	if strings.Join(h.Runtimes, ",") != "cloud-hypervisor" || h.LoopStorage != "27G" || h.StorageDevice != "" {
		t.Fatalf("--worker alone: runtimes %v, loop %q, device %q", h.Runtimes, h.LoopStorage, h.StorageDevice)
	}
	if got := strings.Join(workerArgs(h.InitOptions), " "); got != "--worker --runtime cloud-hypervisor --loop-storage /var/lib/kevaso-storage.img --loop-size 27G" {
		t.Fatalf("the unit's worker flags: %s", got)
	}
	// What the flags say is kept.
	if h := plan("--worker", "--runtime", "docker"); strings.Join(h.Runtimes, ",") != "docker" || h.LoopStorage != "" {
		t.Fatalf("--runtime docker: %v %q", h.Runtimes, h.LoopStorage)
	}
	if h := plan("--worker", "--loop-storage", "10G"); h.LoopStorage != "10G" {
		t.Fatalf("--loop-storage 10G: %q", h.LoopStorage)
	}
	// A volume group already there: nothing to set up.
	kvm["vg"] = "yes"
	if h := plan("--worker"); h.LoopStorage != "" || h.StorageDevice != "" {
		t.Fatalf("with a volume group: %q %q", h.LoopStorage, h.StorageDevice)
	}
}
