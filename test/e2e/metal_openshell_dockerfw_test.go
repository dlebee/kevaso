//go:build metal

package e2e

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"kevaso.com/core/internal/cli/kvo"
)

// TestMetalOpenShellDockerFirewall: Docker installed for openshell-container set the FORWARD
// policy to DROP, and every VM silo on the host lost its IPv4 traffic out (IPv6, which Docker
// leaves alone, kept working). The host is put back in that state (Docker's daemon.json gone, as
// an older kevasod left it, dockerd restarted) with cloud-hypervisor and openshell-container as
// the worker's runtimes, and no docker runtime to hide it:
//
//   - a microVM silo reaches 1.1.1.1 over IPv4; with Docker's firewall on, it doesn't;
//   - kevasod started again repairs the host (daemon.json written, FORWARD back to ACCEPT), and
//     the microVM reaches 1.1.1.1 again;
//   - an openshell-container silo still has its network: with an EgressPolicy listing
//     one.one.one.one, it reaches it through OpenShell's proxy.
//
// Listens on nothing outside.
func TestMetalOpenShellDockerFirewall(t *testing.T) {
	c := metal(t)
	ns := "dockerfw"
	c.namespace(ns, "egresspolicy/net")

	c.enableWorker("cloud-hypervisor", "openshell-container")
	t.Cleanup(func() { c.enableWorker("cloud-hypervisor", "docker") })
	c.runtimeReady("openshell-container", 25*time.Minute)

	c.apply(vmEcho(ns, "vm", 8080))
	c.waitRunning(ns, 20*time.Minute, "vm")
	const curl4 = `curl -4 -sS -o /dev/null -m 10 -w '%{http_code}' https://1.1.1.1/ 2>&1 || true`
	code := regexp.MustCompile(`^[1-5]\d\d$`)
	reaches := func() (bool, string) {
		o, _ := c.in(ns, "vm", curl4)
		o = strings.TrimSpace(o)
		return code.MatchString(o), o
	}
	if !c.eventually("the microVM reaches 1.1.1.1 over IPv4", 3*time.Minute, reaches) {
		t.Fatal("no IPv4 out to begin with: " + c.mustSh("iptables -S FORWARD | head -3; cat /etc/docker/daemon.json 2>&1"))
	}

	// The state an older kevasod left: Docker with its own firewall on, started while IPv4
	// forwarding was off (as at boot), so it turned forwarding on and FORWARD to DROP.
	c.mustSh("rm -f /etc/docker/daemon.json && sysctl -qw net.ipv4.ip_forward=0 && systemctl restart docker")
	c.expect("Docker set FORWARD to DROP", c.mustSh("iptables -S FORWARD | head -1"), "-P FORWARD DROP")
	if ok, got := reaches(); ok {
		t.Fatalf("with Docker's firewall on, the microVM still reached 1.1.1.1 (%s): the test proves nothing", got)
	} else {
		t.Logf("with Docker's firewall on, the microVM can't reach 1.1.1.1 over IPv4 (%s)", got)
	}

	// kevasod started again: the openshell-container runtime's install repairs the host.
	c.mustSh("systemctl restart kevasod")
	c.runtimeReady("openshell-container", 10*time.Minute)
	c.eventually("Docker is kept out of the firewall again", 3*time.Minute, func() (bool, string) {
		o, _ := c.sh(`grep -c '"iptables": false' /etc/docker/daemon.json; iptables -S FORWARD | head -1`)
		return strings.Contains(o, "1\n-P FORWARD ACCEPT"), o
	})
	c.eventually("the microVM reaches 1.1.1.1 over IPv4 again", 3*time.Minute, reaches)

	// openshell-container keeps its network: through OpenShell's proxy, to a name its EgressPolicy lists.
	c.apply(egressPolicy(ns, "net", "egress=os", "{ to: one.one.one.one }") + withLabels(fmt.Sprintf(
		"apiVersion: kevaso/v1\nkind: Silo\nmetadata: { name: osct, namespace: %s }\nspec:\n  runtime: openshell-container\n  container: { image: ubuntu-24.04 }\n  resources: { requests: { cpu: 1, memory: 1Gi } }\n", ns), "egress: os"))
	c.waitRunning(ns, 35*time.Minute, "osct")
	var o bytes.Buffer
	if code := kvo.Run(c.ctx, []string{"exec", "silo", "osct", "-n", ns, "--", "sh", "-c", "gunzip -c > /sandbox/hget && chmod +x /sandbox/hget"}, bytes.NewReader(buildHget(t, c.arch)), &o, &o); code != 0 {
		t.Fatalf("upload hget: %d %s", code, o.String())
	}
	c.eventually("the openshell-container silo reaches one.one.one.one", 3*time.Minute, func() (bool, string) {
		got, _ := c.in(ns, "osct", `/sandbox/hget https://one.one.one.one/`)
		return code.MatchString(strings.Fields(got + " x")[0]), firstLineOf(got)
	})
	// And the microVM still does, with the sandbox running next to it.
	c.eventually("the microVM still reaches 1.1.1.1", time.Minute, reaches)
}
