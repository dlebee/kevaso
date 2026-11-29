package container

import (
	"context"
	"strings"
	"testing"
)

func aptInstall(cmds []string) string {
	for _, c := range cmds {
		if strings.Contains(c, "apt-get") && strings.Contains(c, " install ") {
			return c
		}
	}
	return ""
}

// The docker runtime installs docker.io, except on a host with Docker's own engine (docker-ce):
// there apt would remove it for the distribution's (Debian 12: 20.10), and openshell-container,
// which needs Docker 28, would be Failed again.
func TestDockerRuntimeKeepsDockersOwnEngine(t *testing.T) {
	f := newFake()
	r := &Runtime{Host: f, Engine: "docker"}
	_ = r.Install(context.Background(), nil)
	if c := aptInstall(f.cmds); !strings.HasSuffix(c, " docker.io nftables iproute2") {
		t.Fatalf("no docker-ce: apt %q, want docker.io", c)
	}
	f = newFake()
	f.replies = map[string]string{"dpkg-query -W -f=${Status} docker-ce": "install ok installed"}
	r = &Runtime{Host: f, Engine: "docker"}
	_ = r.Install(context.Background(), nil)
	if c := aptInstall(f.cmds); c == "" || strings.Contains(c, "docker.io") || !strings.HasSuffix(c, " nftables iproute2") {
		t.Fatalf("docker-ce: apt %q, want no docker.io", c)
	}
}
