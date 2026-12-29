package openshell

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestDockerUsable(t *testing.T) {
	for _, ok := range []string{"28.0.0", "29.1.3", "29.1.3-0ubuntu3~24.04.2", "5:29.1.3-1~debian.12~bookworm"} {
		if err := DockerUsable(ok, ""); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, no := range []string{"20.10.24+dfsg1", "27.5.1", "24.0.7-0ubuntu4", "", "dev"} {
		if err := DockerUsable(no, ""); err == nil {
			t.Errorf("%q accepted", no)
		}
	}
	err := DockerUsable("20.10.24+dfsg1-1+deb12u1", "docker.io")
	for _, want := range []string{"Docker Engine 28.0 or later", "docker.io is 20.10.24+dfsg1-1+deb12u1 (not installed)", "https://docs.docker.com/engine/install/", "tries again"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %v lacks %q", err, want)
		}
	}
}

func TestAptCandidate(t *testing.T) {
	for policy, want := range map[string]string{
		"docker.io:\n  Installed: (none)\n  Candidate: 20.10.24+dfsg1-1+deb12u1\n": "20.10.24+dfsg1-1+deb12u1",
		"docker.io:\n  Installed: (none)\n  Candidate: (none)\n":                   "",
		"": "",
	} {
		if got := AptCandidate(policy); got != want {
			t.Errorf("AptCandidate(%q) = %q, want %q", policy, got, want)
		}
	}
}

// dockerHost is a host for the container driver's install: docker there or not, the version
// apt would install, and the version the daemon says.
type dockerHost struct {
	has       bool
	candidate string
	server    string
	cmds      []string
	files     map[string][]byte
}

func (h *dockerHost) Run(_ context.Context, c Cmd) (int, error) {
	line := c.Name + " " + strings.Join(c.Args, " ")
	h.cmds = append(h.cmds, line)
	out := func(s string) {
		if c.Stdout != nil {
			_, _ = io.WriteString(c.Stdout, s)
		}
	}
	switch {
	case line == "sh -c command -v docker":
		if !h.has {
			return 1, nil
		}
	case line == "apt-cache policy docker.io":
		out("docker.io:\n  Installed: (none)\n  Candidate: " + h.candidate + "\n")
	case strings.Contains(line, "apt-get") && strings.Contains(line, "install -y -q docker.io"):
		h.has = true
	case c.Name == "docker" && len(c.Args) > 0 && c.Args[0] == "version":
		out(h.server + "\n")
	case c.Name == "openshell":
		out("openshell " + strings.TrimPrefix(Version, "v") + "\n")
	}
	return 0, nil
}
func (h *dockerHost) WriteFile(p string, b []byte, _ os.FileMode) error {
	if h.files == nil {
		h.files = map[string][]byte{}
	}
	h.files[p] = append([]byte(nil), b...)
	return nil
}
func (h *dockerHost) ReadFile(p string) ([]byte, error) {
	if b, ok := h.files[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}
func (h *dockerHost) RemoveAll(p string) error      { delete(h.files, p); return nil }
func (h *dockerHost) Glob(string) ([]string, error) { return nil, nil }

func (h *dockerHost) ran(s string) bool {
	for _, c := range h.cmds {
		if strings.Contains(c, s) {
			return true
		}
	}
	return false
}

// Debian 12: docker.io is 20.10, whose copy into a sandbox fails ("getent unable to find entry
// \"1000:1000\""). The runtime says so at install, and doesn't install it.
func TestContainerDriverRefusesDebian12sDocker(t *testing.T) {
	h := &dockerHost{candidate: "20.10.24+dfsg1-1+deb12u1"}
	err := (&Runtime{Host: h, Driver: DriverDocker, Arch: "x86_64", Landlock: landlock(6, "6.12.48+deb12-cloud-amd64")}).Install(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "Docker Engine 28.0 or later") {
		t.Fatalf("install: %v", err)
	}
	if h.ran("install -y -q docker.io") || !h.ran("apt-get update") {
		t.Fatalf("commands: %v", h.cmds)
	}
	// One installed already (by hand) that is too old is refused too.
	h = &dockerHost{has: true, server: "20.10.24+dfsg1"}
	if err := (&Runtime{Host: h, Driver: DriverDocker, Arch: "x86_64", Landlock: landlock(6, "6.12.48+deb12-cloud-amd64")}).Install(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "runs Docker 20.10.24") {
		t.Fatalf("install: %v", err)
	}
}

// Ubuntu 24.04: docker.io is 29 in its updates; it's installed and used.
func TestContainerDriverInstallsANewEnoughDockerIO(t *testing.T) {
	h := &dockerHost{candidate: "29.1.3-0ubuntu3~24.04.2", server: "29.1.3"}
	if err := (&Runtime{Host: h, Driver: DriverDocker, Arch: "x86_64", Landlock: landlock(6, "6.12.48+deb12-cloud-amd64")}).Install(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !h.ran("install -y -q docker.io") || !h.ran("systemctl enable --now docker") {
		t.Fatalf("commands: %v", h.cmds)
	}
}

func landlock(abi int, kernel string) func() (int, string, error) {
	return func() (int, string, error) { return abi, kernel, nil }
}

// Debian 12's kernel (6.1) has Landlock ABI v2, and OpenShell's sandbox needs v3: every sandbox
// container exited at once. The runtime says so at install, before it installs anything.
func TestContainerDriverRefusesAKernelWithoutLandlockV3(t *testing.T) {
	h := &dockerHost{has: true, server: "29.1.3"}
	err := (&Runtime{Host: h, Driver: DriverDocker, Arch: "x86_64", Landlock: landlock(2, "6.1.0-56-cloud-amd64")}).Install(context.Background(), nil)
	for _, want := range []string{"Linux 6.2 or later", "6.1.0-56-cloud-amd64", "Landlock ABI v2", "bookworm-backports", "openshell runtime"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %v lacks %q", err, want)
		}
	}
	if len(h.cmds) != 0 {
		t.Errorf("ran %v before refusing", h.cmds)
	}
	off := func() (int, string, error) { return 0, "6.1.0", errors.New("operation not supported") }
	if err := (&Runtime{Host: h, Driver: DriverDocker, Landlock: off}).Install(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "no Landlock") {
		t.Errorf("Landlock off: %v", err)
	}
	// The VM driver's sandboxes run on their own kernel: not asked.
	called := false
	_ = (&Runtime{Host: h, Driver: DriverVM, Landlock: func() (int, string, error) { called = true; return 0, "", nil }}).Install(context.Background(), nil)
	if called {
		t.Error("the VM driver checked the host's Landlock")
	}
}

// Docker installed for openshell-container set the FORWARD policy to DROP, and every VM silo on the
// host lost its IPv4 traffic out. The runtime keeps Docker out of the host's firewall, like the
// container runtime does; a host already in that state (installed by an older kevasod) is repaired
// at the next start; the container runtime's kevaso-oci entry and the owner's keys stay; and a
// start with nothing to change restarts nothing.
func TestContainerDriverKeepsDockerOutOfTheFirewall(t *testing.T) {
	install := func(h *dockerHost) {
		t.Helper()
		if err := (&Runtime{Host: h, Driver: DriverDocker, Arch: "x86_64", Landlock: landlock(6, "6.8.0")}).Install(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
	}
	off := func(h *dockerHost) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(h.files["/etc/docker/daemon.json"], &m); err != nil {
			t.Fatalf("daemon.json: %v (%q)", err, h.files["/etc/docker/daemon.json"])
		}
		if m["iptables"] != false || m["ip6tables"] != false || m["bridge"] != "none" || m["live-restore"] != true {
			t.Fatalf("daemon.json leaves Docker in the firewall: %s", h.files["/etc/docker/daemon.json"])
		}
		return m
	}
	// A new host.
	h := &dockerHost{candidate: "29.1.3-0ubuntu3~24.04.2", server: "29.1.3"}
	install(h)
	off(h)
	if !h.ran("systemctl restart docker") || !h.ran("iptables -P FORWARD ACCEPT") {
		t.Fatalf("dockerd's firewall wasn't turned off: %v", h.cmds)
	}
	// Started again: nothing changed, dockerd keeps running (and the sandboxes in it).
	h.cmds = nil
	install(h)
	if h.ran("systemctl restart docker") {
		t.Fatalf("dockerd restarted with nothing changed: %v", h.cmds)
	}
	// A host an older kevasod left with Docker in the firewall, the container runtime's kevaso-oci
	// registered and a key of the owner's: repaired, and the rest kept.
	h = &dockerHost{has: true, server: "29.1.3", files: map[string][]byte{
		"/etc/docker/daemon.json": []byte(`{"log-driver": "journald", "runtimes": {"kevaso-oci": {"path": "/usr/local/libexec/kevaso/kevaso-oci"}}}`),
	}}
	install(h)
	m := off(h)
	if m["log-driver"] != "journald" {
		t.Errorf("the owner's key went: %s", h.files["/etc/docker/daemon.json"])
	}
	if rts, _ := m["runtimes"].(map[string]any); rts["kevaso-oci"] == nil {
		t.Errorf("the container runtime's kevaso-oci went: %s", h.files["/etc/docker/daemon.json"])
	}
	if !h.ran("systemctl restart docker") {
		t.Fatalf("the repaired configuration wasn't applied: %v", h.cmds)
	}
}
