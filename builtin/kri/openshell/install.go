package openshell

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"kevaso.com/core/builtin/kri/container"
	"kevaso.com/core/builtin/kri/hostpkg"
)

// Install readies the host: the pinned OpenShell package (checksum verified here), Docker for the
// container driver, /dev/kvm for the VM driver. The package's own per-user gateway service stays
// off: Kevaso runs its own, locked down (E028).
func (r *Runtime) Install(ctx context.Context, progress func(string)) error {
	if progress == nil {
		progress = func(string) {}
	}
	if r.Driver == DriverVM {
		if _, err := os.Stat("/dev/kvm"); err != nil {
			return ErrNoKVM
		}
	}
	if r.Driver == DriverDocker {
		if err := r.checkLandlock(); err != nil {
			return err
		}
		if err := r.ensureDocker(ctx, progress); err != nil {
			return err
		}
	}
	// Both runtimes (VM and container drivers) install the same package, at the same time.
	installMu.Lock()
	defer installMu.Unlock()
	var v bytes.Buffer
	_, _ = r.Host.Run(ctx, Cmd{Name: "openshell", Args: []string{"--version"}, Stdout: &v, Stderr: &v})
	if !strings.Contains(v.String(), strings.TrimPrefix(Version, "v")) {
		deb, ok := Debs[r.Arch]
		if !ok {
			return fmt.Errorf("openshell: no %s package for %s", Version, r.Arch)
		}
		progress("downloading OpenShell " + Version)
		path := filepath.Join("/var/cache/kevaso", deb.File)
		if err := download(ctx, DebURL(deb.File), path, deb.SHA256); err != nil {
			return err
		}
		progress("installing OpenShell " + Version)
		unlock := hostpkg.Lock()
		err := r.run(ctx, "sh", "-c", hostpkg.Recording("DEBIAN_FRONTEND=noninteractive apt-get -o "+hostpkg.LockTimeout+" install -y -q "+path))
		unlock()
		if err != nil {
			return err
		}
	}
	_ = r.run(ctx, "systemctl", "--global", "disable", "openshell-gateway.service")
	for _, d := range []string{StateDir, StateDir + "/gw"} {
		if err := r.run(ctx, "install", "-d", "-m", "0711", d); err != nil { // gateway users only traverse
			return err
		}
	}
	progress("OpenShell " + Version + " ready (" + r.Driver + " driver, gateway per " + r.scope() + ")")
	return nil
}

var installMu sync.Mutex

// MinDockerMajor is the oldest Docker Engine the container driver runs on: OpenShell's own minimum
// (MIN_DOCKER_ENGINE_MAJOR in its Docker driver, v0.1.8), which it only warns about. Older Docker
// fails every sandbox. OpenShell creates the container as its numeric user ("1000:1000") and
// copies the sandbox's files in with copyUIDGID; Docker before 28.0 looks that whole string up as
// a user name in the host's passwd database and answers 500 ("getent unable to find entry
// \"1000:1000\" in passwd database"), so the silo sat in Starting. Debian 12's docker.io is 20.10.
const MinDockerMajor = 28

// ensureDocker makes sure Docker Engine MinDockerMajor or later runs: docker.io where the
// distribution's is new enough (Ubuntu 24.04's updates: 29). An older one is refused here, with
// the way out, and not installed: a runtime that is Failed says why, where a silo stuck in
// Starting didn't. Docker is kept out of the host's firewall, as for the container runtime
// (container.ConfigureDocker): left alone it set FORWARD to DROP, and every VM silo on the host
// lost its IPv4 traffic out. OpenShell's sandboxes don't need Docker's own bridge or NAT: their
// traffic leaves through the gateway's proxy, a process on the host. This runs at every kevasod
// start, so a host already in that state is repaired then.
func (r *Runtime) ensureDocker(ctx context.Context, progress func(string)) error {
	if err := r.run(ctx, "sh", "-c", "command -v docker"); err != nil {
		unlock := hostpkg.Lock()
		err := r.installDockerIO(ctx, progress)
		unlock()
		if err != nil {
			return err
		}
	}
	if err := container.ConfigureDocker(ctx, r.Host, container.DockerFirewallConfig); err != nil {
		return err
	}
	var out, errb bytes.Buffer
	code, err := r.Host.Run(ctx, Cmd{Name: "docker", Args: []string{"version", "--format", "{{.Server.Version}}"}, Stdout: &out, Stderr: &errb})
	if err == nil && code != 0 {
		err = fmt.Errorf("exit %d", code)
	}
	if err != nil {
		return fmt.Errorf("docker version: %w: %s", err, strings.TrimSpace(errb.String()))
	}
	return DockerUsable(strings.TrimSpace(out.String()), "")
}

// installDockerIO installs the distribution's docker.io, unless the version apt would install is
// older than MinDockerMajor. The lists are refreshed first: Ubuntu 24.04's release pocket has 24.0.
func (r *Runtime) installDockerIO(ctx context.Context, progress func(string)) error {
	if err := r.run(ctx, "sh", "-c", hostpkg.Update); err != nil {
		return err
	}
	var policy bytes.Buffer
	if _, err := r.Host.Run(ctx, Cmd{Name: "apt-cache", Args: []string{"policy", "docker.io"}, Stdout: &policy, Stderr: io.Discard}); err == nil {
		if v := AptCandidate(policy.String()); v != "" {
			if err := DockerUsable(v, "docker.io"); err != nil {
				return err
			}
		}
	}
	progress("installing Docker (docker.io)")
	return r.run(ctx, "sh", "-c", hostpkg.Recording("DEBIAN_FRONTEND=noninteractive apt-get -o "+hostpkg.LockTimeout+" install -y -q docker.io"))
}

// MinLandlockABI is the Landlock ABI OpenShell's sandbox requires of the kernel it runs on (v3,
// Linux 6.2; OpenShell v0.1.8's mandatory baseline, ABI::V3). The container driver's sandboxes run
// on the host's kernel; the VM driver's run on their own. On Debian 12's 6.1 (ABI v2) every
// sandbox container exited at once ("Landlock ABI v3 or newer (Linux 6.2+) is required").
const MinLandlockABI = 3

// checkLandlock refuses the container driver on a kernel whose Landlock is older than
// MinLandlockABI, or off: no sandbox could start there.
func (r *Runtime) checkLandlock() error {
	probe := r.Landlock
	if probe == nil {
		probe = HostLandlock
	}
	abi, kernel, err := probe()
	if err == nil && abi >= MinLandlockABI {
		return nil
	}
	has := fmt.Sprintf("Landlock ABI v%d", abi)
	if err != nil {
		has = "no Landlock (" + err.Error() + ")"
	}
	return fmt.Errorf("openshell-container needs Linux 6.2 or later with Landlock (ABI v%d, which OpenShell's sandbox requires), and this kernel (%s) has %s. Boot a newer kernel (Debian 12: linux-image-cloud-amd64 or linux-image-amd64 from bookworm-backports), or use the openshell runtime, whose microVMs don't run on the host's kernel; Kevaso tries again every minute",
		MinLandlockABI, kernel, has)
}

// AptCandidate is the version apt-cache policy says it would install ("" for none). Pure.
func AptCandidate(policy string) string {
	for _, l := range strings.Split(policy, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Candidate:"); ok {
			if v = strings.TrimSpace(v); v != "(none)" {
				return v
			}
			return ""
		}
	}
	return ""
}

// DockerUsable refuses a Docker Engine older than MinDockerMajor. version is the server's
// ("20.10.24+dfsg1") or a package's ("5:29.1.3-1~debian.12~bookworm"); pkg names the package
// apt would install, "" for the Docker that runs. Pure.
func DockerUsable(version, pkg string) error {
	v := version
	if i := strings.Index(v, ":"); i >= 0 {
		v = v[i+1:] // a package epoch
	}
	major, err := strconv.Atoi(strings.SplitN(v, ".", 2)[0])
	if err == nil && major >= MinDockerMajor {
		return nil
	}
	what := "this host runs Docker " + version
	if pkg != "" {
		what = "this distribution's " + pkg + " is " + version + " (not installed)"
	}
	return fmt.Errorf("openshell-container needs Docker Engine %d.0 or later, and %s: OpenShell copies each sandbox's files in as its numeric user, which older Docker can't (\"getent unable to find entry\"). Install Docker Engine %d or later from Docker's own packages (https://docs.docker.com/engine/install/); Kevaso tries again every minute",
		MinDockerMajor, what, MinDockerMajor)
}

// download fetches url to path and checks its SHA-256 before keeping it.
func download(ctx context.Context, url, path, sum string) error {
	if b, err := os.ReadFile(path); err == nil {
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) == sum {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	tmp := path + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		_ = os.Remove(tmp)
		return fmt.Errorf("%s: sha256 %s, want %s", url, got, sum)
	}
	return os.Rename(tmp, path)
}
