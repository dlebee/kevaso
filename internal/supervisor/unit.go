package supervisor

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/sdk/driver"
)

// Where a provider's files are on a host.
const (
	// BinDir holds each side's binary, named by its sha256: a new version is a new file. Not under
	// /var/lib/kevaso (kevasod's data, root's alone): a side runs as a dynamic user by default, and
	// it must reach its own binary (BinDir and each provider's folder are 0755, the binary too).
	BinDir = "/opt/kevaso/providers"
	// EtcDir holds each provider's config.json and the controller side's secret (one file per key),
	// root's alone: the unit hands them to the side as systemd credentials.
	EtcDir = "/etc/kevaso/providers"
	// UnitDir is where the units go.
	UnitDir = "/etc/systemd/system"
)

var providerName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
var credKey = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// UnitName is a side's unit: each side its own, so a host running both has two.
func UnitName(name, side string) string { return "kevaso-provider-" + name + "-" + side + ".service" }

// Binary is where a side's binary with that sha256 is kept.
func Binary(name, side, sha string) string { return path.Join(BinDir, name, side+"-"+sha) }

// ConfigFile is a provider's config (spec.config as JSON).
func ConfigFile(name string) string { return path.Join(EtcDir, name, "config.json") }

// SecretDir holds the controller side's secret, one file per key.
func SecretDir(name string) string { return path.Join(EtcDir, name, "secret") }

// Socket is a side's socket.
func Socket(name, side string) string {
	sock := driver.NodeSocket
	if side == v1.SideController {
		sock = driver.ControllerSocket
	}
	return path.Join(driver.Dir, name, sock)
}

// Unit is the systemd unit side of provider p runs as, with binary (its path on the host) and the
// secret's keys (controller side only). By default: its own dynamic user, no capabilities, a
// read-only system, only the network and its socket's folder; config and secret through systemd's
// LoadCredential, readable by it alone. A side whose needs ask for more (root, capabilities,
// devices, the host's mount namespace, folders to write) gets exactly that and keeps every other
// restriction that still applies. The needs are checked again here, where they are granted.
func Unit(p *v1.Provider, side, binary string, secretKeys []string) (string, error) {
	if !providerName.MatchString(p.Name) {
		return "", fmt.Errorf("provider name %q", p.Name)
	}
	s := p.Side(side)
	if s == nil {
		return "", fmt.Errorf("provider %s has no %s side", p.Name, side)
	}
	n := s.Needs
	if err := n.Check(p.Name, side); err != nil {
		return "", fmt.Errorf("provider %s: %w", p.Name, err)
	}
	if side == v1.SideNode && len(secretKeys) > 0 {
		return "", fmt.Errorf("provider %s: the node side never gets the Provider's secret", p.Name)
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("[Unit]")
	w("Description=Kevaso provider %s %s (%s side)", p.Name, p.Spec.Version, side)
	w("After=network-online.target")
	w("Wants=network-online.target")
	w("")
	w("[Service]")
	// The config is a credential too: a dynamic user can't read /etc/kevaso.
	w("ExecStart=%s %s --socket %s --config %%d/config", binary, side, Socket(p.Name, side))
	if !n.Root {
		w("DynamicUser=yes")
	}
	// Both sides on one host share the folder: neither removes it when it stops.
	w("RuntimeDirectory=%s/%s", strings.TrimPrefix(driver.Dir, "/run/"), p.Name)
	w("RuntimeDirectoryMode=0750")
	w("RuntimeDirectoryPreserve=yes")
	w("LoadCredential=config:%s", ConfigFile(p.Name))
	keys := append([]string(nil), secretKeys...)
	sort.Strings(keys)
	for _, k := range keys {
		if !credKey.MatchString(k) || k == "config" {
			return "", fmt.Errorf("provider %s: secret key %q can't be a credential's name (letters, digits, . _ -; not config)", p.Name, k)
		}
		w("LoadCredential=%s:%s/%s", k, SecretDir(p.Name), k)
	}
	caps := strings.Join(n.Capabilities, " ")
	w("NoNewPrivileges=yes")
	w("CapabilityBoundingSet=%s", caps)
	if n.Root {
		w("AmbientCapabilities=")
	} else {
		w("AmbientCapabilities=%s", caps)
	}
	if len(n.Devices) > 0 || n.HostMounts {
		w("DevicePolicy=closed")
		for _, d := range n.Devices {
			w("DeviceAllow=%s rw", d)
		}
	}
	if !n.HostMounts { // everything that needs a mount namespace of its own
		for _, l := range []string{"ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
			"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
			"ProtectHostname=yes", "ProtectProc=invisible"} {
			w("%s", l)
		}
		if !n.Mounts() {
			// A side that mounts runs a file-system daemon (juicefs), which reads /proc/sys
			// (kernel.osrelease, fs limits) and panics without it.
			w("ProcSubset=pid")
		}
		if len(n.Devices) == 0 {
			w("PrivateDevices=yes")
		}
		if len(n.WritePaths) > 0 {
			// systemd can't make a namespace with a writable folder that isn't there (the unit
			// fails with 226/NAMESPACE): it makes the ones in its own places itself, every start;
			// the supervisor makes the others before it starts the unit.
			for _, d := range n.WritePaths {
				if kind, rel, ok := systemdDir(d); ok {
					w("%sDirectory=%s", kind, rel)
					w("%sDirectoryMode=0700", kind)
				}
			}
			w("ReadWritePaths=%s", strings.Join(n.WritePaths, " "))
		}
	}
	filter := []string{"SystemCallFilter=@system-service", "SystemCallFilter=~@privileged"}
	if n.Mounts() {
		filter = []string{"SystemCallFilter=@system-service @mount"}
	}
	umask := "0077"
	if n.HostMounts {
		umask = "0022" // the folders it mounts on are entered by others (containers, virtiofsd)
	}
	for _, l := range append([]string{
		"ProtectClock=yes", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "RestrictNamespaces=yes", "RestrictRealtime=yes",
		"RestrictSUIDSGID=yes", "LockPersonality=yes", "MemoryDenyWriteExecute=yes", "SystemCallArchitectures=native",
	}, append(filter, "UMask="+umask, "Restart=always", "RestartSec=2")...) {
		w("%s", l)
	}
	if n.HostMounts {
		// The file-system daemons it started serve mounts the host's silos use: a restart of the
		// side must not kill them (it finds its mounts again in the host's mount table).
		w("KillMode=process")
	}
	w("")
	w("[Install]")
	w("WantedBy=multi-user.target")
	return b.String(), nil
}

// systemdDir says which of systemd's own folders (StateDirectory= and the like) p is in, if any,
// and its name there.
func systemdDir(p string) (kind, rel string, ok bool) {
	for base, k := range map[string]string{"/var/lib/": "State", "/var/cache/": "Cache", "/var/log/": "Logs"} {
		if r, found := strings.CutPrefix(p, base); found && r != "" {
			return k, r, true
		}
	}
	return "", "", false
}
