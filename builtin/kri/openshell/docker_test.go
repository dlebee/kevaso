package openshell

import (
	"context"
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
func (h *dockerHost) WriteFile(string, []byte, os.FileMode) error { return nil }
func (h *dockerHost) ReadFile(string) ([]byte, error)             { return nil, os.ErrNotExist }
func (h *dockerHost) RemoveAll(string) error                      { return nil }
func (h *dockerHost) Glob(string) ([]string, error)               { return nil, nil }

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
	err := (&Runtime{Host: h, Driver: DriverDocker, Arch: "x86_64"}).Install(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "Docker Engine 28.0 or later") {
		t.Fatalf("install: %v", err)
	}
	if h.ran("install -y -q docker.io") || !h.ran("apt-get update") {
		t.Fatalf("commands: %v", h.cmds)
	}
	// One installed already (by hand) that is too old is refused too.
	h = &dockerHost{has: true, server: "20.10.24+dfsg1"}
	if err := (&Runtime{Host: h, Driver: DriverDocker, Arch: "x86_64"}).Install(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "runs Docker 20.10.24") {
		t.Fatalf("install: %v", err)
	}
}

// Ubuntu 24.04: docker.io is 29 in its updates; it's installed and used.
func TestContainerDriverInstallsANewEnoughDockerIO(t *testing.T) {
	h := &dockerHost{candidate: "29.1.3-0ubuntu3~24.04.2", server: "29.1.3"}
	if err := (&Runtime{Host: h, Driver: DriverDocker, Arch: "x86_64"}).Install(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !h.ran("install -y -q docker.io") || !h.ran("systemctl enable --now docker") {
		t.Fatalf("commands: %v", h.cmds)
	}
}
