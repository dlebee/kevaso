package cloudhypervisor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"kevaso.com/core/sdk/kri"
)

// fileID is one file in the fake, as stat would report it. A new file gets a new
// inode; a rename keeps the source's.
type fileID struct {
	ino   uint64
	btime int64
	ctime int64
}

// fakeHost records commands and keeps files in memory.
type fakeHost struct {
	mu      sync.Mutex
	cmds    []string
	files   map[string][]byte
	meta    map[string]fileID
	nextIno uint64
	answer  func(cmd string) (string, error) // scripted outputs
	lvs     map[string]bool                  // logical volumes in VG, as lvcreate and lvremove leave them
	lvSizes map[string]int64                 // their sizes, as lvcreate -V and lvextend -L leave them
}

func newFakeHost() *fakeHost {
	h := &fakeHost{files: map[string][]byte{}, meta: map[string]fileID{}, lvs: map[string]bool{}}
	// A raw image, so a create's convert has a disk it can accept.
	raw := []byte("raw-disk-bytes-for-tests\n")
	h.files[path.Join(ImagesDir, "ubuntu-24.04-x86_64.img")] = raw
	h.files[path.Join(ImagesDir, "ubuntu-24.04-aarch64.img")] = raw
	return h
}

// bigPool is a thin pool of 1 TiB with nothing promised (lvs, as PoolSize asks).
const bigPool = "  silos 1099511627776 \n"

func (h *fakeHost) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cmd := strings.TrimSpace(name + " " + strings.Join(args, " "))
	h.cmds = append(h.cmds, cmd)
	// A pool command is recorded as systemd-run runs it, and answered as the LVM command it runs.
	name, args = unwrapHost(name, args)
	cmd = strings.TrimSpace(name + " " + strings.Join(args, " "))
	h.noteMoved(name, args)
	if name == "stat" {
		return h.statLine(args)
	}
	pool := strings.HasPrefix(cmd, "lvs --noheadings --units b") && strings.Contains(cmd, "pool_lv")
	if h.answer != nil {
		out, err := h.answer(cmd)
		if pool && out == "" && err == nil {
			out = bigPool // tests that don't say: a pool with room
		}
		return []byte(out), err
	}
	if pool {
		return []byte(bigPool), nil
	}
	if strings.HasPrefix(cmd, "systemctl is-active") {
		return []byte("inactive"), errors.New("exit 3")
	}
	return h.lv(name, args)
}

// lv answers lvcreate, lvremove and lvs from the volumes made so far (lvs of one that isn't there
// fails, as lvs does).
func (h *fakeHost) lv(name string, args []string) ([]byte, error) {
	switch name {
	case "lvcreate":
		size := ""
		for i, a := range args {
			if a == "-V" && i+1 < len(args) {
				size = args[i+1]
			}
			if a == "-n" && i+1 < len(args) {
				h.lvs[args[i+1]] = true
				h.setLVSize(args[i+1], size)
			}
		}
	case "lvextend":
		for i, a := range args {
			if a == "-L" && i+1 < len(args) {
				h.setLVSize(strings.TrimPrefix(args[len(args)-1], VG+"/"), args[i+1])
			}
		}
	case "lvremove":
		delete(h.lvs, strings.TrimPrefix(args[len(args)-1], VG+"/"))
	case "lvs":
		last := args[len(args)-1]
		if lv, ok := strings.CutPrefix(last, VG+"/"); ok {
			if !h.lvs[lv] {
				return nil, errors.New("Failed to find logical volume " + last)
			}
			if slices.Contains(args, "lv_size") {
				return []byte(fmt.Sprintf("  %d\n", h.lvSizes[lv])), nil
			}
			return []byte("  " + lv + " " + VG + " Vwi-a-tz--"), nil
		}
		var out []string
		for lv := range h.lvs {
			out = append(out, "  "+lv)
		}
		return []byte(strings.Join(out, "\n")), nil
	}
	return nil, nil
}

// setLVSize records an LV's size from lvcreate -V or lvextend -L (NNNm).
func (h *fakeHost) setLVSize(lv, size string) {
	if h.lvSizes == nil {
		h.lvSizes = map[string]int64{}
	}
	mib, err := strconv.ParseInt(strings.TrimSuffix(size, "m"), 10, 64)
	if err == nil {
		h.lvSizes[lv] = mib << 20
	}
}

func (h *fakeHost) WriteFile(p string, data []byte, _ os.FileMode) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.files[p] = bytes.Clone(data)
	h.meta[p] = h.freshFile() // renamed into place, as Local.WriteFile does, so the inode changes
	return nil
}

// noteMoved applies mv. A root disk is replaced by renaming a new file over it,
// and the destination keeps the new file's inode.
func (h *fakeHost) noteMoved(name string, args []string) {
	if name != "mv" {
		return
	}
	var pos []string
	for _, a := range args {
		if a == "--" || strings.HasPrefix(a, "-") {
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) != 2 {
		return
	}
	src, dst := pos[0], pos[1]
	data, ok := h.files[src]
	id, idOK := h.meta[src]
	if ok {
		data = append([]byte(nil), data...)
		delete(h.files, src)
		delete(h.meta, src)
	} else {
		data = []byte("image")
	}
	if !idOK {
		id = h.freshFile()
	}
	h.files[dst] = data
	h.meta[dst] = id
}

func (h *fakeHost) freshFile() fileID {
	if h.meta == nil {
		h.meta = map[string]fileID{}
	}
	h.nextIno++
	n := h.nextIno
	return fileID{ino: n, btime: int64(n), ctime: int64(n)}
}

// statLine answers GNU stat -c '%i %W %Z'.
func (h *fakeHost) statLine(args []string) ([]byte, error) {
	if len(args) == 0 {
		return nil, errors.New("exit 1")
	}
	p := args[len(args)-1]
	if _, ok := h.files[p]; !ok {
		return []byte("stat: cannot stat '" + p + "': No such file or directory"), errors.New("exit 1")
	}
	m, ok := h.meta[p]
	if !ok {
		m = h.freshFile()
		h.meta[p] = m
	}
	return []byte(fmt.Sprintf("%d %d %d\n", m.ino, m.btime, m.ctime)), nil
}
func (h *fakeHost) ReadFile(p string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, ok := h.files[p]
	if !ok {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(b), nil
}
func (h *fakeHost) RemoveAll(p string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k := range h.files {
		if k == p || strings.HasPrefix(k, p+"/") {
			delete(h.files, k)
			delete(h.meta, k)
		}
	}
	return nil
}
func (h *fakeHost) Glob(pattern string) ([]string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for k := range h.files {
		if ok, _ := path.Match(pattern, k); ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}
func (h *fakeHost) commands() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.cmds...)
}

func newRuntime(t *testing.T, h Host) *Runtime {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(sk)
	return &Runtime{Host: h, Arch: "aarch64", ExecKey: signer, ExecPub: string(ssh.MarshalAuthorizedKey(signer.PublicKey())), Version: Version}
}

func id(name string) kri.ID { return kri.ID{Namespace: "dev", Name: name, UID: "uid-" + name} }

func spec(name string) kri.Spec {
	return kri.Spec{ID: id(name), Image: "ubuntu-24.04", CPUMilli: 2000, Memory: 4 << 30, DiskBytes: 20 << 30}
}

// unwrapHost is the LVM command a restart-surviving wrapper runs, or the command itself.
func unwrapHost(name string, args []string) (string, []string) {
	if name != "systemd-run" {
		return name, args
	}
	for i, a := range args {
		if a == "--" && i+1 < len(args) {
			return args[i+1], args[i+2:]
		}
	}
	return name, args
}

// hostCmd is the program a recorded line runs. A pool command is "systemd-run ... -- lvcreate ...".
func hostCmd(line string) string {
	if strings.HasPrefix(line, "systemd-run ") {
		if _, after, ok := strings.Cut(line, " -- "); ok {
			return after
		}
	}
	return line
}

func indexOf(cmds []string, prefix string) int {
	for i, c := range cmds {
		if strings.HasPrefix(c, prefix) || strings.HasPrefix(hostCmd(c), prefix) {
			return i
		}
	}
	return -1
}

func TestNames(t *testing.T) {
	a, b := NamesFor(id("web")), NamesFor(kri.ID{Namespace: "dev", Name: "web", UID: "other"})
	if len(a.Tap) > 15 {
		t.Fatalf("tap name %q longer than the kernel's 15", a.Tap)
	}
	if a == b {
		t.Fatal("a re-created silo (new UID) reuses the old one's names")
	}
	mac := MAC(id("web"))
	if NamesFor(id("web")) != a || MAC(kri.ID{Namespace: "dev", Name: "web", UID: "uid-web"}) != mac {
		t.Fatal("names aren't stable")
	}
	if !strings.HasPrefix(MAC(id("web")), "52:4b:") {
		t.Fatalf("MAC %s isn't locally administered", MAC(id("web")))
	}
}

func TestAllocateIP(t *testing.T) {
	ip, err := AllocateIP(nil)
	if err != nil || ip.String() != "10.64.0.2" {
		t.Fatalf("first: %v %v", ip, err)
	}
	ip, _ = AllocateIP([]string{"10.64.0.2", "10.64.0.4"})
	if ip.String() != "10.64.0.3" {
		t.Fatalf("gap: %v", ip)
	}
	var all []string
	for i := 2; i < 255; i++ {
		all = append(all, fmt.Sprintf("10.64.0.%d", i))
	}
	if _, err := AllocateIP(all); err == nil {
		t.Fatal("a full /24 still allocated (broadcast?)")
	}
}

func TestRenderedFiles(t *testing.T) {
	ud := UserData("ssh-ed25519 AAAA exec", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", "ssh-ed25519 BBBB host")
	for _, want := range []string{"users: []\n", "path: /root/.ssh/authorized_keys\n    content: \"ssh-ed25519 AAAA exec\\n\"", "ssh_pwauth: false",
		"PermitRootLogin prohibit-password", "disable_root: false", "      abc", "ed25519_public: ssh-ed25519 BBBB host"} {
		if !strings.Contains(ud, want) {
			t.Errorf("user-data missing %q:\n%s", want, ud)
		}
	}
	// A disk that moved here kept the old host's exec key until cloud-init's final stage (seen on
	// Lima: two keys in authorized_keys once the silo was Running on the new host). bootcmd
	// replaces them first, at every boot, before ssh.
	if b := strings.Index(ud, "bootcmd:"); b < 0 {
		t.Errorf("no bootcmd replacing the exec key:\n%s", ud)
	} else if !strings.Contains(ud[b:], `printf '%s\\n' 'ssh-ed25519 AAAA exec' > /root/.ssh/authorized_keys.new`) {
		t.Errorf("bootcmd:\n%s", ud[b:])
	}
	var parsed struct {
		Bootcmd [][]string `yaml:"bootcmd"`
	}
	// Then plugged memory is onlined movable, so dynamic memory can take it back whole (E071).
	if err := yaml.Unmarshal([]byte(ud), &parsed); err != nil || len(parsed.Bootcmd) != 2 ||
		!slices.Equal(parsed.Bootcmd[0], []string{"sh", "-c", BootKeysScript("ssh-ed25519 AAAA exec")}) ||
		!slices.Equal(parsed.Bootcmd[1], []string{"sh", "-c", "echo online_movable > /sys/devices/system/memory/auto_online_blocks || true"}) {
		t.Errorf("user-data's bootcmd: %v %q", err, parsed.Bootcmd)
	}
	if !strings.Contains(BootKeysScript("k"), "mv -f /root/.ssh/authorized_keys.new /root/.ssh/authorized_keys") {
		t.Error(BootKeysScript("k"))
	}
	// No user with sudo: exec command lines must not reach sudo's log or SUDO_COMMAND.
	if strings.Contains(ud, "sudo") || strings.Contains(ud, "NOPASSWD") {
		t.Errorf("user-data gives someone sudo:\n%s", ud)
	}
	n := NamesFor(id("web"))
	u := Unit(n, 2, 4096, BinDir+"/CLOUDHV_EFI.fd", MAC(id("web")))
	for _, want := range []string{
		"User=kevaso-vmm", "NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "DevicePolicy=closed",
		"DeviceAllow=/dev/kvm rw", "DeviceAllow=/dev/kevaso/" + n.LV + " rw", "InaccessiblePaths=/var/lib/kevaso ",
		"--memory size=4096M", "image_type=raw", "tap=" + n.Tap, "TemporaryFileSystem=" + SilosDir + "\n", "BindPaths=" + n.Dir + "\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit missing %q", want)
		}
	}
	if strings.Contains(u, "--vsock") {
		t.Error("a VM has no vsock device: nothing in it talks to the host that way (ADR 0009)")
	}
	nc := NetworkConfig("52:4b:00:00:00:01", AllocateIPMust(t), netip.Addr{}, netip.Addr{}, "web3")
	if !strings.Contains(nc, "nameservers: { addresses: [10.64.0.1], search: [web3.kevaso, kevaso] }") {
		t.Errorf("dns: %s", nc)
	}
	if !strings.Contains(nc, "10.64.0.2/24") || !strings.Contains(nc, "via: 10.64.0.1") {
		t.Errorf("network-config:\n%s", nc)
	}
}

func AllocateIPMust(t *testing.T) netip.Addr {
	a, err := AllocateIP(nil)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCreateDoesItInOrderAndOnce(t *testing.T) {
	h := newFakeHost()
	r := newRuntime(t, h)
	ctx := context.Background()
	if err := r.Create(ctx, spec("web")); err != nil {
		t.Fatal(err)
	}
	cmds := h.commands()
	order := []string{"install -d", "lvcreate -q -T kevaso/silos -V 20480m", "qemu-img convert -f raw -n --target-is-zero -O raw /var/lib/kevaso-images/ubuntu-24.04-aarch64.img",
		"cloud-localds", "rm -f", "chown kevaso-vmm", "ip tuntap add", "ip link set", "systemctl daemon-reload"}
	last := -1
	for _, step := range order {
		i := indexOf(cmds, step)
		if i <= last {
			t.Fatalf("%q missing or out of order in:\n%s", step, strings.Join(cmds, "\n"))
		}
		last = i
	}
	n := NamesFor(id("web"))
	if _, ok := h.files[n.Dir+"/user-data"]; !ok {
		// written then removed: the fake keeps writes, rm is a command; check the rm targets it
		t.Log("user-data written through WriteFile")
	}
	if !strings.Contains(cmds[indexOf(cmds, "rm -f")], n.Dir+"/user-data") {
		t.Fatal("user-data (with the guest's private host key) isn't removed after building the seed")
	}
	if _, ok := h.files["/etc/systemd/system/"+n.Unit]; !ok {
		t.Fatal("unit not written")
	}
	st, ok := r.state(id("web"))
	if !ok || st.IP != "10.64.0.2" || st.HostKey == "" || st.Started {
		t.Fatalf("state %+v", st)
	}
	// A second silo gets the next address; creating the first again does nothing.
	_ = r.Create(ctx, spec("db"))
	if st2, _ := r.state(id("db")); st2.IP != "10.64.0.3" {
		t.Fatalf("second silo IP %s", st2.IP)
	}
	before := len(h.commands())
	_ = r.Create(ctx, spec("web"))
	if len(h.commands()) != before {
		t.Fatal("creating an existing silo ran commands again")
	}
}

func TestCreateFailureCleansUp(t *testing.T) {
	h := newFakeHost()
	h.answer = func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "qemu-img") {
			return "no space left", errors.New("exit 1")
		}
		if strings.HasPrefix(cmd, "systemctl is-active") {
			return "inactive", errors.New("exit 3")
		}
		if f := strings.Fields(cmd); f[0] == "lvs" || f[0] == "lvcreate" || f[0] == "lvremove" {
			out, err := h.lv(f[0], f[1:]) // the disk this Create made
			return string(out), err
		}
		return "", nil
	}
	r := newRuntime(t, h)
	err := r.Create(context.Background(), spec("web"))
	if err == nil || !strings.Contains(err.Error(), "no space left") {
		t.Fatalf("create error %v", err)
	}
	if _, ok := r.state(id("web")); ok {
		t.Fatal("a failed create left its state behind")
	}
	if indexOf(h.commands(), "lvremove -q -y kevaso/"+NamesFor(id("web")).LV) < 0 {
		t.Fatal("a failed create left its disk behind")
	}
}

func TestStatusAndDelete(t *testing.T) {
	h := newFakeHost()
	r := newRuntime(t, h)
	ctx := context.Background()
	if s, _ := r.Status(ctx, id("web")); s.State != kri.Absent {
		t.Fatalf("absent: %+v", s)
	}
	_ = r.Create(ctx, spec("web"))
	if s, _ := r.Status(ctx, id("web")); s.State != kri.Created {
		t.Fatalf("created: %+v", s)
	}
	_ = r.Start(ctx, id("web"))
	h.answer = func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "systemctl is-active") {
			return "active", nil
		}
		return "", nil
	}
	if s, _ := r.Status(ctx, id("web")); s.State != kri.Running || s.Address != "10.64.0.2" {
		t.Fatalf("running: %+v", s)
	}
	h.answer = func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "systemctl is-active") {
			return "inactive", errors.New("exit 3")
		}
		return "", nil
	}
	if s, _ := r.Status(ctx, id("web")); s.State != kri.Stopped {
		t.Fatalf("stopped after a start: %+v", s)
	}
	if err := r.Delete(ctx, id("web")); err != nil {
		t.Fatal(err)
	}
	cmds := h.commands()
	n := NamesFor(id("web"))
	for _, want := range []string{"systemctl stop " + n.Unit, "ip link del " + n.Tap} {
		if indexOf(cmds, want) < 0 {
			t.Errorf("delete didn't run %q", want)
		}
	}
	if s, _ := r.Status(ctx, id("web")); s.State != kri.Absent {
		t.Fatalf("after delete: %+v", s)
	}
	if err := r.Delete(ctx, id("web")); err != nil {
		t.Fatalf("delete is idempotent: %v", err)
	}
	if err := r.Start(ctx, id("web")); !errors.Is(err, kri.ErrNotFound) {
		t.Fatalf("start on absent: %v", err)
	}
}

func TestDigestFromSums(t *testing.T) {
	sums := "abc123 *noble-server-cloudimg-arm64.img\ndef456 *noble-server-cloudimg-amd64.img\n"
	if digestFromSums([]byte(sums), "noble-server-cloudimg-amd64.img") != "def456" {
		t.Fatal("wrong digest")
	}
	if digestFromSums([]byte(sums), "other.img") != "" {
		t.Fatal("found a file that isn't listed")
	}
}

// ── Exec against an in-process SSH server standing in for the guest ─────────

type guest struct {
	addr    string
	hostKey ssh.Signer
	allowed ssh.PublicKey
	mu      sync.Mutex
	ran     []string
	reqs    []string // every channel request, with sizes for terminals
}

func describeReq(r *ssh.Request) string {
	switch r.Type {
	case "pty-req":
		var p struct {
			Term          string
			Cols, Rows    uint32
			Width, Height uint32
			Modes         string
		}
		_ = ssh.Unmarshal(r.Payload, &p)
		return fmt.Sprintf("pty-req %s %dx%d", p.Term, p.Cols, p.Rows)
	case "window-change":
		var p struct{ Cols, Rows, Width, Height uint32 }
		_ = ssh.Unmarshal(r.Payload, &p)
		return fmt.Sprintf("window-change %dx%d", p.Cols, p.Rows)
	case "signal":
		var p struct{ Signal string }
		_ = ssh.Unmarshal(r.Payload, &p)
		return "signal " + p.Signal
	}
	return r.Type
}

func startGuest(t *testing.T, allowed ssh.PublicKey) *guest {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewSignerFromKey(sk)
	g := &guest{hostKey: hk, allowed: allowed}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	g.addr = l.Addr().String()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() == ExecUser && bytes.Equal(k.Marshal(), g.allowed.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(hk)
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, creqs, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						killed := make(chan struct{})
						var once sync.Once
						for req := range creqs {
							g.mu.Lock()
							g.reqs = append(g.reqs, describeReq(req))
							g.mu.Unlock()
							switch req.Type {
							case "pty-req", "window-change", "signal":
								if req.Type == "signal" {
									once.Do(func() { close(killed) })
								}
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								continue
							case "exec":
							default:
								_ = req.Reply(false, nil)
								continue
							}
							cmd := string(req.Payload[4:])
							_ = req.Reply(true, nil)
							g.mu.Lock()
							g.ran = append(g.ran, cmd)
							g.mu.Unlock()
							go func() {
								code := 0
								switch {
								case strings.Contains(cmd, "'sleep'"): // runs until signalled or its channel goes
									gone := make(chan struct{})
									go func() { _, _ = io.Copy(io.Discard, ch); close(gone) }()
									select {
									case <-killed:
									case <-gone:
									}
									return
								case strings.Contains(cmd, "exit 4"):
									_, _ = io.ReadAll(ch)
									code = 4
								case strings.Contains(cmd, "'probe'"): // a line on stdout; stderr ends a little later, empty
									_, _ = io.ReadAll(ch)
									_, _ = ch.Write([]byte("running\n"))
									time.Sleep(20 * time.Millisecond)
									_ = ch.CloseWrite()
								default:
									_, _ = io.ReadAll(ch)
									_, _ = ch.Write([]byte("hi\n"))
								}
								st := make([]byte, 4)
								binary.BigEndian.PutUint32(st, uint32(code))
								_, _ = ch.SendRequest("exit-status", false, st)
								_ = ch.Close()
							}()
						}
					}()
				}
			}()
		}
	}()
	return g
}

func runningRuntime(t *testing.T, hostKey ssh.PublicKey) (*Runtime, *fakeHost) {
	h := newFakeHost()
	r := newRuntime(t, h)
	_ = r.Create(context.Background(), spec("web"))
	st, _ := r.state(id("web"))
	st.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKey)))
	_ = r.saveState(st)
	h.answer = func(cmd string) (string, error) {
		if strings.HasPrefix(cmd, "systemctl is-active") {
			return "active", nil
		}
		return "", nil
	}
	return r, h
}

func TestExecPinsTheGuestKeyAndRunsWithSudo(t *testing.T) {
	r, _ := runningRuntime(t, ed25519Pub(t)) // placeholder, replaced below
	g := startGuest(t, r.ExecKey.PublicKey())
	r2, _ := runningRuntime(t, g.hostKey.PublicKey())
	r2.ExecKey, r2.ExecPub = r.ExecKey, r.ExecPub
	r2.DialSSH = func(ctx context.Context, _ string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
		return dialSSH(ctx, g.addr, cfg) // the guest's IP isn't routable in a unit test
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out bytes.Buffer
	code, err := r2.Exec(ctx, id("web"), kri.ExecRequest{Command: []string{"echo", "it's"}, Stdout: &out})
	if err != nil || code != 0 || out.String() != "hi\n" {
		t.Fatalf("exec: %d %q %v", code, out.String(), err)
	}
	g.mu.Lock()
	ran := g.ran[0]
	g.mu.Unlock()
	if !strings.HasPrefix(ran, "exec env KEVASO_EXEC=") || strings.Contains(ran, "sudo") || !strings.HasSuffix(ran, ` 'echo' 'it'\''s'`) {
		t.Fatalf("guest ran %q", ran)
	}
	code, err = r2.Exec(ctx, id("web"), kri.ExecRequest{Command: []string{"sh", "-c", "exit 4"}})
	if err != nil || code != 4 {
		t.Fatalf("exit code: %d %v", code, err)
	}
}

// One buffer for stdout and stderr (what the agent passes for probes, readiness and the guest
// helper): nothing the command printed is lost. The SSH session copies the two streams in two
// goroutines, and a bytes.Buffer's ReadFrom on stderr, waiting with the length it started at,
// cut stdout's line off when stderr ended: a probe came back empty.
func TestExecIntoOneBufferKeepsStdout(t *testing.T) {
	r, _ := runningRuntime(t, ed25519Pub(t))
	g := startGuest(t, r.ExecKey.PublicKey())
	r2, _ := runningRuntime(t, g.hostKey.PublicKey())
	r2.ExecKey, r2.ExecPub = r.ExecKey, r.ExecPub
	r2.DialSSH = func(ctx context.Context, _ string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
		return dialSSH(ctx, g.addr, cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for i := 0; i < 10; i++ {
		var out bytes.Buffer
		code, err := r2.Exec(ctx, id("web"), kri.ExecRequest{Command: []string{"probe"}, Stdout: &out, Stderr: &out})
		if err != nil || code != 0 || out.String() != "running\n" {
			t.Fatalf("run %d: %d %q %v", i, code, out.String(), err)
		}
	}
}

func TestExecRefusesAGuestWithAnotherHostKey(t *testing.T) {
	r, _ := runningRuntime(t, ed25519Pub(t)) // pinned key ≠ the server's
	g := startGuest(t, r.ExecKey.PublicKey())
	r.DialSSH = func(ctx context.Context, _ string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
		return dialSSH(ctx, g.addr, cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := r.Exec(ctx, id("web"), kri.ExecRequest{Command: []string{"true"}}); err == nil {
		t.Fatal("exec succeeded against a guest whose host key isn't the pinned one")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.ran) != 0 {
		t.Fatalf("a command reached the impostor: %v", g.ran)
	}
}

func ed25519Pub(t *testing.T) ssh.PublicKey {
	pk, _, _ := ed25519.GenerateKey(rand.Reader)
	p, err := ssh.NewPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSetNetworkAndFirewall(t *testing.T) {
	saved, savedGW := Network, Gateway
	defer func() { Network, Gateway = saved, savedGW }()
	SetNetwork(netip.MustParsePrefix("10.64.7.0/24"))
	if Gateway.String() != "10.64.7.1" {
		t.Fatalf("gateway %s", Gateway)
	}
	if ip, _ := AllocateIP(nil); ip.String() != "10.64.7.2" {
		t.Fatalf("first silo %s", ip)
	}
	nft := NFT()
	for _, want := range []string{
		"ip saddr 10.64.7.0/24 ip daddr != { 10.64.0.0/16, 10.62.0.0/16, 10.63.0.0/16 }", // NAT only to the internet
		`iifname "kvbr0" ip daddr { 10.62.0.0/16, 10.63.0.0/16 } drop`,                   // no mesh hosts
		`oifname "kvbr0" drop`,               // nothing reaches a silo unless opened
		`iifname "kvt*" oifname "kvt*" drop`, // no silo-to-silo on the bridge
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("firewall missing %q:\n%s", want, nft)
		}
	}
}
