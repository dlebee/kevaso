package cloudhypervisor

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"

	"kevaso.com/core/sdk/kri"
)

// Paths and names on the host. The VMM's user can reach only its own silo's directory; the control
// plane's data (/var/lib/kevaso) is inaccessible to it.
const (
	SilosDir  = "/var/lib/kevaso-silos"
	ImagesDir = "/var/lib/kevaso-images"
	BinDir    = "/opt/kevaso/cloud-hypervisor"
	VMMUser   = "kevaso-vmm"
	// ImgUser converts a silo's disk image. It has no login and is not in kvm or disk. A conversion
	// shows it only that image and the target.
	ImgUser  = "kevaso-img"
	VG       = "kevaso"
	ThinPool = "silos"
	Bridge   = "kvbr0"
	// ExecUser is who Exec logs in as: root, with the host's exec key only (no password, no
	// other key). Not a user with sudo: sudo would log every command line to the guest's
	// journal and hand it to the command as SUDO_COMMAND.
	ExecUser   = "root"
	unitPrefix = "kevaso-silo-"
)

// Network is the silos' private network on this host: the mesh gives each host its own /24
// (10.64.<index>.0/24); a host without the mesh uses 10.64.0.0/24. Set it with SetNetwork before
// Install.
var Network = netip.MustParsePrefix("10.64.0.0/24")

// Gateway is the host's address on the bridge: the subnet's first address.
var Gateway = netip.MustParseAddr("10.64.0.1")

// SetNetwork sets this host's silo subnet (one Cloud Hypervisor runtime per kevasod).
func SetNetwork(p netip.Prefix) {
	Network = p.Masked()
	Gateway = Network.Addr().Next()
}

// SiloNet6 is the IPv6 address and default route of the silo whose IPv4 address is ip (the IPv6
// effort), from a spec's Subnet6 and Gateway6: Subnet6 (an IPv6 /64) with ip's host part in
// Network (10.64.3.17 in 10.64.3.0/24 is …:3::11, the rule of mesh.SiloIPv6), via Gateway6 (an
// address of Subnet6). ok false, and the silo has IPv4 only, when they are empty or not that, or
// ip isn't a silo address of Network.
func SiloNet6(subnet6, gateway6 string, ip netip.Addr) (ip6, gw6 netip.Addr, ok bool) {
	p, err := netip.ParsePrefix(subnet6)
	g, gerr := netip.ParseAddr(gateway6)
	if err != nil || gerr != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 64 || g.Zone() != "" ||
		!p.Contains(g) || g == p.Masked().Addr() || !ip.Is4() || !Network.Contains(ip) || ip == Gateway {
		return netip.Addr{}, netip.Addr{}, false
	}
	v4 := ip.As4()
	host := binary.BigEndian.Uint32(v4[:]) & (1<<(32-Network.Bits()) - 1)
	b := p.Masked().Addr().As16()
	binary.BigEndian.PutUint32(b[12:16], host)
	ip6 = netip.AddrFrom16(b)
	if ip6 == g {
		return netip.Addr{}, netip.Addr{}, false
	}
	return ip6, g, true
}

// short is a stable 10-hex-digit name for a silo: device names (TAP: 15 chars max), LVs, units.
func short(id kri.ID) string {
	h := sha256.Sum256([]byte(id.Namespace + "/" + id.Name + "/" + id.UID))
	return hex.EncodeToString(h[:5])
}

// Names are everything a silo owns on the host.
type Names struct {
	Short  string
	Dir    string // its directory (state, seed, serial log)
	Tap    string
	LV     string // logical volume name in VG
	Unit   string // systemd unit
	Socket string // VMM API socket
}

// NamesFor returns a silo's names.
func NamesFor(id kri.ID) Names {
	s := short(id)
	return Names{
		Short:  s,
		Dir:    SilosDir + "/" + s,
		Tap:    "kvt" + s,
		LV:     "kv-" + s,
		Unit:   unitPrefix + s + ".service",
		Socket: "/run/" + unitPrefix + s + "/ch.sock",
	}
}

// MAC is a locally administered address derived from the silo.
func MAC(id kri.ID) string {
	h := sha256.Sum256([]byte("mac/" + id.Namespace + "/" + id.Name + "/" + id.UID))
	return fmt.Sprintf("52:4b:%02x:%02x:%02x:%02x", h[0], h[1], h[2], h[3])
}

// AllocateIP picks the lowest free address in Network (skipping the network, gateway and broadcast).
func AllocateIP(used []string) (netip.Addr, error) {
	taken := map[netip.Addr]bool{Gateway: true}
	for _, u := range used {
		if a, err := netip.ParseAddr(u); err == nil {
			taken[a] = true
		}
	}
	last := lastAddr(Network)
	for a := Network.Addr().Next(); a.Compare(last) < 0; a = a.Next() {
		if !taken[a] {
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("no free silo address on this host")
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	bits := p.Bits()
	for i := 0; i < 4; i++ {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 1 << (7 - j)
			}
		}
	}
	return netip.AddrFrom4(b)
}

// UserData is the cloud-init config: no users of its own and no passwords; root's only key is the
// host's exec key (what Exec logs in with), and SSH host keys we generated (so Exec can pin them).
//
// Root logs in directly (key only, sshd's prohibit-password) rather than through a sudo user, so a
// kvo exec command line isn't logged by sudo (the guest's journal) nor put in SUDO_COMMAND. What
// still sees it, inside the guest: the command's own argv in /proc (ps) while it runs; sshd at
// LogLevel DEBUG; an audit daemon recording execve, if the image has one. On the host and in the
// control plane it is in no log (it travels in the exec stream's header and the SSH channel).
func UserData(execPub, hostPriv, hostPub string) string {
	indent := func(s string) string {
		return "      " + strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n      ")
	}
	// An empty private key means the guest already has hostPub (a disk that travelled).
	// A new instance must not replace those keys.
	keys := `ssh_deletekeys: false
ssh_genkeytypes: []
`
	if strings.TrimSpace(hostPriv) != "" {
		keys = `ssh_deletekeys: true
ssh_genkeytypes: []
ssh_keys:
  ed25519_private: |
` + indent(hostPriv) + `
  ed25519_public: ` + strings.TrimSpace(hostPub) + `
`
	}
	return `#cloud-config
users: []
disable_root: false
ssh_pwauth: false
` + keys + `growpart: { mode: auto, devices: ["/"] }
# A disk that moved here holds the last host's exec key: replace it at every boot, before ssh lets
# anyone in, instead of only in the final stage (write_files below, deferred).
bootcmd:
  - [sh, -c, ` + yamlQuote(BootKeysScript(execPub)) + `]
  # Memory a host plugs in later (dynamic memory) goes to ZONE_MOVABLE, so it can be taken back
  # whole: onlined as the kernel's default, its kernel allocations pin it (E071).
  - [sh, -c, "echo online_movable > /sys/devices/system/memory/auto_online_blocks || true"]
write_files:
  # Root logs in with a key only, never a password.
  - path: /etc/ssh/sshd_config.d/10-kevaso.conf
    content: "PermitRootLogin prohibit-password\n"
    permissions: "0644"
  # Only this host's exec key, also on a disk that moved here (written last, so nothing adds to it).
  - path: /root/.ssh/authorized_keys
    content: "` + strings.TrimSpace(execPub) + `\n"
    owner: root:root
    permissions: "0600"
    defer: true
`
}

// BootKeysScript leaves only execPub in root's authorized_keys.
func BootKeysScript(execPub string) string {
	f := "/root/.ssh/authorized_keys"
	return "install -d -m 0700 /root/.ssh && printf '%s\\n' " + shellQuote([]string{strings.TrimSpace(execPub)}) +
		" > " + f + ".new && chmod 0600 " + f + ".new && mv -f " + f + ".new " + f
}

// yamlQuote is s as a double-quoted YAML string.
func yamlQuote(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b) // JSON strings are YAML double-quoted strings
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSpace(b.String())
}

// MetaData is cloud-init's instance identity. Each new seed (a create, a reset, a create on
// another host for a disk that moved) is a new instance, so cloud-init applies this host's keys,
// address and host key to a disk that has booted before. hostName is this machine's own name.
// The bridge gateway is 10.64.0.1 on every host that is not on the mesh, so it cannot tell two
// hosts apart; the name can. A reboot keeps the name, and the id with it.
func MetaData(id kri.ID, hostPub, hostName string) string {
	h := sha256.Sum256([]byte(hostPub + "\n" + hostName)) // this host's name, not only the guest key
	return "instance-id: " + id.UID + "-" + hex.EncodeToString(h[:4]) + "\nlocal-hostname: " + id.Name + "\n"
}

// NetworkConfig gives the guest its static address on the bridge, and the host's DNS on the
// gateway, which answers private names (NAME.NAMESPACE.kevaso, or NAME in the same namespace).
// A valid ip6 and gw6 (SiloNet6) add the silo's IPv6 address (in its /64) and a default IPv6
// route via gw6, static: router advertisements are not accepted, so nothing else configures it.
// DNS stays on IPv4.
func NetworkConfig(mac string, ip, ip6, gw6 netip.Addr, namespace string) string {
	addrs := fmt.Sprintf("%s/%d", ip, Network.Bits())
	routes := fmt.Sprintf("{ to: default, via: %s }", Gateway)
	extra := ""
	if ip6.IsValid() && gw6.IsValid() {
		addrs += fmt.Sprintf(`, "%s/64"`, ip6)
		routes += fmt.Sprintf(`, { to: "::/0", via: "%s" }`, gw6)
		extra = "    accept-ra: false\n"
	}
	return fmt.Sprintf(`version: 2
ethernets:
  nic0:
    match: { macaddress: "%s" }
    set-name: eth0
    addresses: [%s]
    routes: [%s]
%s    nameservers: { addresses: [%s], search: [%s.kevaso, kevaso] }
`, mac, addrs, routes, extra, Gateway, namespace)
}

// serialLogMax is how large the guest's serial log may grow before it is kept as the previous
// file and started again. One older file is kept, so a silo holds about twice this.
const serialLogMax = 10 << 20

// systemdCommand is a command as a unit file must write it. systemd expands % specifiers
// and $ variables before the program runs, quotes included, so a literal % is %% and a
// literal $ is $$.
func systemdCommand(s string) string {
	return strings.NewReplacer("%", "%%", "$", "$$").Replace(s)
}

// chownPre makes the disk the VMM's without following a link to somewhere else. An LVM
// volume's path is a symlink to its device node (/dev/dm-N); that node is the one the VMM
// opens, and it is the only link target that is changed. Any other link is refused.
func chownPre(path string) string {
	const script = `p=$1; u=$2; if [ -L "$p" ]; then t=$(readlink -f -- "$p") || exit 1; ok=0; case "$t" in /dev/dm-*) r=${t#/dev/dm-}; case "$r" in *[!0-9]*) ;; *) ok=1; p=$t;; esac;; esac; if [ "$ok" -ne 1 ]; then echo "not chowning $1: a link to $t" >&2; exit 1; fi; fi; chown -h "$u" "$p"`
	return "ExecStartPre=+/bin/sh -c '" + systemdCommand(script) + "' sh " + systemdCommand(path) + " " + VMMUser
}

// vmmStart is the unit's ExecStart: the VMM under its lock, with the guest's serial log capped.
// The logger keeps running when a write fails, and the VMM drops its own descriptor on the fifo
// before it starts, so a dead logger is a lost line and not a guest that blocks on the fifo.
func vmmStart(n Names, args []string) string {
	fifo := n.Dir + "/serial.fifo"
	logf := n.Dir + "/serial.log"
	prev := logf + ".1"
	script := "set -e; rm -f " + fifo + "; mkfifo -m 0600 " + fifo + "; exec 3<>" + fifo +
		"; (while true; do dd bs=65536 count=16 status=none <&3 >>" + logf + " || true; sz=$(stat -c %s " + logf +
		" 2>/dev/null || echo 0); if [ \"$sz\" -ge " + strconv.Itoa(serialLogMax) + " ]; then mv -f " + logf + " " + prev +
		" || true; : > " + logf + " || true; fi; done) & exec 3>&-; exec /usr/bin/flock --no-fork -w 5 -E " + strconv.Itoa(lockConflict) + " " +
		LockFile(n) + " " + BinDir + "/cloud-hypervisor " + strings.Join(args, " ")
	return "ExecStart=/bin/sh -c '" + systemdCommand(script) + "'"
}

// Unit is the VMM's systemd unit for a silo with no volumes and its disk on a thin LV.
func Unit(n Names, cpus int, memMiB int64, firmware, mac string) string {
	return UnitFor(n, cpus, memMiB, 0, firmware, mac, Layout{})
}

// UnitFor is the VMM's systemd unit: Cloud Hypervisor as an unprivileged user, with the lockdown
// research E010 proved (no capabilities, NoNewPrivileges, system-call filter, only /dev/kvm,
// /dev/net/tun and its own disks, nothing of the control plane reachable). Its volumes (ADR 0006)
// add their LVs (and nothing else of the host's devices) and their virtiofsd sockets, which sit in
// its own directory; a root disk on a mount class's folder adds that one folder.
//
// maxMiB above memMiB is a VM that may grow to it (VMMArgs).
func UnitFor(n Names, cpus int, memMiB, maxMiB int64, firmware, mac string, l Layout) string {
	disk := l.RootDisk(n)
	var b strings.Builder
	w := func(s string) { b.WriteString(s + "\n") }
	w("[Unit]")
	w("Description=Kevaso silo " + n.Short + " (Cloud Hypervisor)")
	w("After=network-online.target")
	w("")
	w("[Service]")
	w("User=" + VMMUser)
	w("Group=" + VMMUser)
	w("SupplementaryGroups=kvm")
	w("RuntimeDirectory=" + strings.TrimSuffix(n.Unit, ".service"))
	w("RuntimeDirectoryMode=0700")
	w(chownPre(disk))
	for _, d := range l.Disks {
		w(chownPre(d.Device()))
	}
	args := []string{"--api-socket", n.Socket, "--firmware", firmware, "--cpus", "boot=" + fmt.Sprint(cpus)}
	args = append(args, VMMArgs(n, l, memMiB, maxMiB)...)
	args = append(args, "--net", "tap="+n.Tap+",mac="+mac, "--serial", "file="+n.Dir+"/serial.fifo", "--console", "off")
	// Under the silo's lock for its whole life (flock --no-fork: the VMM itself holds it): a second
	// VMM of this silo never starts while one runs, whatever systemd or a probe believes (waiting a
	// few seconds for it: a probe takes it for an instant). The guest's serial log is capped
	// beside that: the VMM writes a fifo, and the line keeps at most serialLogMax of it plus one
	// older file, so one silo cannot fill the host's disk.
	w(vmmStart(n, args))
	w("Restart=no")
	w("NoNewPrivileges=yes")
	w("CapabilityBoundingSet=")
	w("AmbientCapabilities=")
	w("ProtectSystem=strict")
	w("ProtectHome=yes")
	w("PrivateTmp=yes")
	w("# Only its own silo directory: another silo's broker socket can't even be seen (connecting to a")
	w("# unix socket works on a read-only mount, so hiding them is what keeps a VMM from posing as another).")
	w("TemporaryFileSystem=" + SilosDir)
	w("BindPaths=" + n.Dir)
	// Only its own API socket. Every VMM is the same user, and another silo's socket in /run
	// would let this one talk to that silo's VMM. The runtime directory is bind-mounted back
	// so this silo's own socket still exists.
	w("TemporaryFileSystem=/run")
	w("BindPaths=/run/" + strings.TrimSuffix(n.Unit, ".service"))
	if l.RootFile != "" {
		// Of kevasod's folder only the root disk's (a mount class's volume): the rest stays empty.
		w("TemporaryFileSystem=/var/lib/kevaso:ro")
		w("BindPaths=" + path.Dir(l.RootFile))
		w("InaccessiblePaths=/root -" + ImagesDir)
	} else {
		w("InaccessiblePaths=/var/lib/kevaso /root -" + ImagesDir)
	}
	w("DevicePolicy=closed")
	w("DeviceAllow=/dev/kvm rw")
	w("DeviceAllow=/dev/net/tun rw")
	if l.RootFile == "" {
		w("DeviceAllow=" + disk + " rw")
	}
	for _, d := range l.Disks {
		w("DeviceAllow=" + d.Device() + " rw")
	}
	for _, line := range []string{"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
		"ProtectClock=yes", "ProtectHostname=yes", "ProtectProc=invisible", "ProcSubset=pid", "RestrictSUIDSGID=yes", "RestrictRealtime=yes",
		"LockPersonality=yes", "RestrictNamespaces=yes", "RestrictAddressFamilies=AF_UNIX AF_NETLINK", "UMask=0077"} {
		w(line)
	}
	return b.String()
}

// shellQuote quotes argv for the guest's shell (Exec runs `env KEVASO_EXEC=… argv` as root).
func shellQuote(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

// ContainersDir is where the container runtimes (docker, podman) keep their silos: they share the
// bridge, so its addresses, with the VMs.
const ContainersDir = "/var/lib/kevaso-containers"

// IPMu serializes address allocation among the runtimes of one host (hold it from AllocateIP until
// the new silo's state, with its address, is saved).
var IPMu sync.Mutex

// UsedIPs reads the addresses every silo on this host holds, VMs and containers. A state file
// that can't be read or parsed holds an address nobody can tell, of a silo that may still run
// (K-105): no address is given out on this host until it is readable, and the error names it
// (the Host's KeptSilos names it too).
func UsedIPs(h Host) ([]string, error) {
	var out []string
	for _, pattern := range []string{SilosDir + "/*/silo.json", ContainersDir + "/*/state.json"} {
		paths, err := h.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("the silos' addresses: %w", err)
		}
		for _, p := range paths {
			b, err := h.ReadFile(p)
			if errors.Is(err, os.ErrNotExist) {
				continue // gone meanwhile
			}
			var s struct {
				IP string `json:"ip"`
			}
			if err == nil {
				err = json.Unmarshal(b, &s)
			}
			if err != nil {
				return nil, fmt.Errorf("%s can't be read (%v): the address it holds is unknown, so none is given out on this host until it is restored or removed", p, err)
			}
			if s.IP != "" {
				out = append(out, s.IP)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}
