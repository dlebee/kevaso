package cloudhypervisor

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAptCandidate(t *testing.T) {
	for policy, want := range map[string]bool{
		"virtiofsd:\n  Installed: (none)\n  Candidate: 1.10.0-1ubuntu1\n  Version table:\n": true,
		"virtiofsd:\n  Installed: (none)\n  Candidate: (none)\n":                            false,
		"": false, // Debian 12: apt has never heard of it
	} {
		if got := AptCandidate(policy); got != want {
			t.Errorf("AptCandidate(%q) = %v, want %v", policy, got, want)
		}
	}
}

// Only the Rust virtiofsd, 1.10 or later, takes VirtiofsdArgs. QEMU's old C daemon (Debian 12's
// /usr/lib/qemu/virtiofsd) is refused, whatever it prints.
func TestVirtiofsdUsable(t *testing.T) {
	for _, ok := range []string{"virtiofsd 1.10.0\n", "virtiofsd 1.13.3", "virtiofsd v1.15.0", "virtiofsd 2.0.0"} {
		if err := VirtiofsdUsable("/x", ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, no := range []string{"virtiofsd version 7.2.19 (Debian 1:7.2+dfsg-7+deb12u18)\nusing FUSE kernel interface version 7.31\n", "virtiofsd 1.9.0", "", "fuse: unknown option `--version'"} {
		if err := VirtiofsdUsable("/x", no); err == nil {
			t.Errorf("%q accepted", no)
		}
	}
}

// installHost answers what installPackages and installVirtiofsd ask: dpkg's database (installed),
// apt-cache policy for virtiofsd (policy) and the daemon's --version.
func installHost(installed []string, policy string) *fakeHost {
	h := newFakeHost()
	h.answer = func(cmd string) (string, error) {
		if p, ok := strings.CutPrefix(cmd, "dpkg-query -W -f=${Status} "); ok {
			if slices.Contains(installed, p) {
				return "install ok installed", nil
			}
			return "", errors.New("exit 1")
		}
		switch cmd {
		case "apt-cache policy virtiofsd":
			return policy, nil
		case VirtiofsdBin + " --version":
			return "virtiofsd 1.10.0\n", nil
		}
		return "", nil
	}
	return h
}

func aptInstalls(h *fakeHost) []string {
	for _, c := range h.commands() {
		if strings.Contains(c, "apt-get") && strings.Contains(c, " install ") {
			return strings.Fields(c[strings.Index(c, " sh ")+4:])
		}
	}
	return nil
}

// Ubuntu: virtiofsd is the package (apt has it), and the units run the package's.
func TestUbuntuTakesTheAptVirtiofsd(t *testing.T) {
	ctx := context.Background()
	h := installHost(nil, "virtiofsd:\n  Installed: (none)\n  Candidate: 1.10.0-1ubuntu1\n")
	r := &Runtime{Host: h, Arch: "x86_64"}
	if err := r.installPackages(ctx); err != nil {
		t.Fatal(err)
	}
	if got := aptInstalls(h); !slices.Contains(got, VirtiofsdPackage) {
		t.Fatalf("apt installs %v: no virtiofsd", got)
	}
	// Once it's installed: no fetch, the package's daemon checked, and the units run it.
	h = installHost(append(slices.Clone(Packages), VirtiofsdPackage), "")
	h.files[VirtiofsdFetched] = []byte("left from before")
	r = &Runtime{Host: h, Arch: "x86_64"}
	if err := r.installPackages(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.installVirtiofsd(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(h.commands(), VirtiofsdBin+" --version") {
		t.Errorf("the package's virtiofsd wasn't checked: %v", h.commands())
	}
	if got := r.VirtiofsdPath(); got != VirtiofsdBin {
		t.Fatalf("units run %s, want the package's %s", got, VirtiofsdBin)
	}
	n := NamesFor(id("web"))
	s := LayoutFor(n, vmVolumes(), "").Shares[0]
	if u := VirtiofsdUnit(n, s, r.VirtiofsdPath()); !strings.Contains(u, "ExecStart="+VirtiofsdBin+" --fd=3 ") {
		t.Fatalf("unit:\n%s", u)
	}
}

// Debian 12: apt has no virtiofsd, so it isn't asked for (apt-get would fail with "Unable to
// locate package virtiofsd" and take every other package with it); the fetched build runs.
func TestDebian12HasNoVirtiofsdPackage(t *testing.T) {
	h := installHost(nil, "")
	r := &Runtime{Host: h, Arch: "x86_64"}
	if err := r.installPackages(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := aptInstalls(h)
	if slices.Contains(got, VirtiofsdPackage) || !slices.Contains(got, "lvm2") {
		t.Fatalf("apt installs %v", got)
	}
	h.files[VirtiofsdFetched] = []byte("fetched")
	if p := r.VirtiofsdPath(); p != VirtiofsdFetched {
		t.Fatalf("units run %s, want %s", p, VirtiofsdFetched)
	}
	// Once fetched, a start doesn't ask apt again.
	h2 := installHost(Packages, "")
	h2.files[VirtiofsdFetched] = []byte("fetched")
	if err := (&Runtime{Host: h2, Arch: "x86_64"}).installPackages(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range h2.commands() {
		if strings.Contains(c, "apt") {
			t.Fatalf("apt asked again: %s", c)
		}
	}
}

func TestVirtiofsdBuildsArePinned(t *testing.T) {
	a, ok := VirtiofsdBuilds["x86_64"]
	if !ok || len(a.SHA256) != 64 || len(a.MemberSHA256) != 64 || a.Member == "" || !strings.Contains(a.URL, VirtiofsdVersion) {
		t.Fatalf("x86_64 build not pinned: %+v", a)
	}
}

func zipOf(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, err := w.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func hexSum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// The zip is checked, then the one file in it, and only that file is kept.
func TestFetchKeepsOneCheckedFileFromAZip(t *testing.T) {
	bin := []byte("\x7fELF virtiofsd")
	z := zipOf(t, "target/release/virtiofsd", bin)
	base, _ := publicDisk(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(z) }))
	dir := t.TempDir()
	dst := filepath.Join(dir, "virtiofsd")
	a := Asset{URL: base + "/v.zip", SHA256: hexSum(z), Member: "target/release/virtiofsd", MemberSHA256: hexSum(bin)}
	if err := Fetch(context.Background(), Local{}, a, dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, bin) {
		t.Fatalf("kept %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 1 {
		t.Fatalf("left %v", left)
	}
	for _, bad := range []Asset{
		{URL: a.URL, SHA256: hexSum([]byte("x")), Member: a.Member, MemberSHA256: a.MemberSHA256},
		{URL: a.URL, SHA256: a.SHA256, Member: a.Member, MemberSHA256: hexSum([]byte("x"))},
		{URL: a.URL, SHA256: a.SHA256, Member: "other", MemberSHA256: a.MemberSHA256},
	} {
		d := filepath.Join(t.TempDir(), "virtiofsd")
		if err := Fetch(context.Background(), Local{}, bad, d, 0o755); err == nil {
			t.Errorf("%+v fetched", bad)
		}
		if left, _ := filepath.Glob(filepath.Join(filepath.Dir(d), "*")); len(left) != 0 {
			t.Errorf("left %v", left)
		}
	}
}
