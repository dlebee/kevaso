package hostreset

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// aptWorld is a fake dpkg, dpkg-query, apt-get and apt-cache over a state file, enough for the
// purge step: packages installed (state), what depends on what (deps: "pkg dep" lines), and what
// apt installs instead when a dependency goes while its dependent stays (alts: "dep alt" lines),
// the way ubuntu-virt's dependencies were satisfied with alternatives in the middle of a split
// purge on the OVH hosts. EXTRA (env) is a package a misbehaving purge installs anyway, once.
type aptWorld struct {
	t                            *testing.T
	dir, state, rec, note, calls string
}

func newAptWorld(t *testing.T, installed, deps, alts, record []string) *aptWorld {
	t.Helper()
	w := &aptWorld{t: t, dir: t.TempDir()}
	w.state, w.rec, w.note, w.calls = filepath.Join(w.dir, "state"), filepath.Join(w.dir, "installed"), filepath.Join(w.dir, "note"), filepath.Join(w.dir, "calls")
	lines := func(l []string) []byte {
		if len(l) == 0 {
			return nil
		}
		return []byte(strings.Join(l, "\n") + "\n")
	}
	for f, l := range map[string][]string{w.state: installed, w.rec: record, filepath.Join(w.dir, "deps"): deps, filepath.Join(w.dir, "alts"): alts, filepath.Join(w.dir, "providers"): nil} {
		if err := os.WriteFile(f, lines(l), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(w.dir, name), []byte("#!/bin/sh\nD="+w.dir+"\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("dpkg", "exit 0\n")
	write("dpkg-query", `last=""; for a in "$@"; do last=$a; done
case "$*" in *'${Package}'*) while read p; do [ -n "$p" ] && echo "ii $p"; done < $D/state; exit 0 ;; esac
grep -qx "$last" $D/state && { printf ii; exit 0; }
exit 1
`)
	// apt-cache rdepends --installed … X: the installed packages that depend on X, and, as the real
	// one does, the alternatives that provide X whether installed or not (providers: "pkg X" lines).
	write("apt-cache", `last=""; for a in "$@"; do last=$a; done
echo "$last"; echo "Reverse Depends:"
while read p d; do [ "$d" = "$last" ] && grep -qx "$p" $D/state && echo "  $p"; done < $D/deps
while read p d; do [ "$d" = "$last" ] && echo " |$p"; done < $D/providers
exit 0
`)
	// apt-get: -s purge prints what a purge of the arguments would do; purge does it. A dependent
	// that stays while its dependency goes gets the alternative installed (Inst), or is removed
	// with it when there is none.
	write("apt-get", `echo "apt-get $*" >> $D/calls
sim=""; args=""; seen=""
for a in "$@"; do
  case "$a" in -s) sim=1 ;; purge) seen=1 ;; -*|*=*) ;; *) [ -n "$seen" ] && args="$args $a" ;; esac
done
gone=" $args "
inst=""
while read p d; do
  case "$gone" in *" $d "*) ;; *) continue ;; esac
  case "$gone" in *" $p "*) continue ;; esac
  grep -qx "$p" $D/state || continue
  alt=$(awk -v d="$d" '$1 == d {print $2}' $D/alts)
  if [ -n "$alt" ]; then inst="$inst $alt"; else gone="$gone$p "; fi
done < $D/deps
if [ -n "$sim" ]; then
  for x in $gone; do echo "Purg $x"; done
  for x in $inst; do echo "Inst $x"; done
  exit 0
fi
for x in $gone; do grep -vx "$x" $D/state > $D/state.n || true; mv $D/state.n $D/state; done
for x in $inst; do echo "$x" >> $D/state; done
if [ -n "$EXTRA" ] && [ ! -e $D/extra-done ]; then echo "$EXTRA" >> $D/state; : > $D/extra-done; fi
LC_ALL=C sort -u $D/state -o $D/state
`)
	return w
}

// run runs the plan's note and purge steps, as the reset does, on the fake.
func (w *aptWorld) run(in PlanInput, env ...string) string {
	w.t.Helper()
	steps := Plan(in)
	var out []byte
	for _, name := range []string{"note the packages installed now", "purge"} {
		script := steps[stepIndex(w.t, steps, name)].Script
		script = strings.NewReplacer("/var/lib/kevaso-install/installed", w.rec, ResetPackagesFile, w.note).Replace(script)
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = append(append(os.Environ(), "PATH="+w.dir+":/usr/bin:/bin"), env...)
		o, err := cmd.CombinedOutput()
		if err != nil {
			w.t.Fatalf("%s: %v\n%s", name, err, o)
		}
		out = append(out, o...)
	}
	return string(out)
}

func (w *aptWorld) installed() []string {
	b, _ := os.ReadFile(w.state)
	return strings.Fields(string(b))
}

// The OVH hosts: the record names qemu-utils and virtiofsd (watched) and ubuntu-virt (a
// dependency apt brought, which depends on both). Purging the watched ones first, apart, made apt
// install libasound2t64 and qemu-system-common for ubuntu-virt in the middle of the reset, and no
// record named them. In one transaction nothing is installed, and the host's own pollinate stays.
func TestTheResetPurgeInstallsNothing(t *testing.T) {
	w := newAptWorld(t,
		[]string{"adduser", "pollinate", "qemu-utils", "ubuntu-virt", "virtiofsd"},
		[]string{"ubuntu-virt qemu-utils", "ubuntu-virt virtiofsd"},
		[]string{"qemu-utils qemu-system-common", "virtiofsd libasound2t64"},
		[]string{"qemu-utils", "ubuntu-virt", "virtiofsd"})
	out := w.run(PlanInput{Purge: []string{"qemu-utils"}, PurgeRecorded: true})
	got := w.installed()
	if !slices.Equal(got, []string{"adduser", "pollinate"}) {
		t.Fatalf("installed after the reset: %v, want the host's own adduser and pollinate only\n%s", got, out)
	}
	calls, _ := os.ReadFile(w.calls)
	if n := strings.Count(string(calls), "purge -y -qq"); n != 1 || strings.Contains(out, "installed during the reset") {
		t.Errorf("%d purges (want one transaction), safety net: %q\n%s", n, out, calls)
	}
	// What the old split purge did on this host, for contrast: alternatives installed.
	w2 := newAptWorld(t,
		[]string{"qemu-utils", "ubuntu-virt", "virtiofsd"},
		[]string{"ubuntu-virt qemu-utils", "ubuntu-virt virtiofsd"},
		[]string{"qemu-utils qemu-system-common", "virtiofsd libasound2t64"}, nil)
	cmd := exec.Command(filepath.Join(w2.dir, "apt-get"), "purge", "-y", "qemu-utils", "virtiofsd")
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	if got := w2.installed(); !slices.Contains(got, "libasound2t64") {
		t.Fatalf("the fake doesn't install alternatives on a split purge: %v", got)
	}
}

// A recorded dependency that a package outside the record (the owner's, installed after Kevaso)
// still needs is kept, and so is the owner's package; the rest of the record goes.
func TestTheResetPurgeKeepsWhatTheOwnersPackageNeeds(t *testing.T) {
	w := newAptWorld(t,
		[]string{"docker.io", "libfoo", "myapp", "qemu-utils"},
		[]string{"myapp libfoo"},
		nil,
		[]string{"docker.io", "libfoo", "qemu-utils"})
	out := w.run(PlanInput{Purge: []string{"docker.io"}, PurgeRecorded: true})
	if got := w.installed(); !slices.Equal(got, []string{"libfoo", "myapp"}) {
		t.Fatalf("installed after the reset: %v, want the owner's myapp and the libfoo it needs\n%s", got, out)
	}
	if !strings.Contains(out, "kept, a package outside Kevaso's install record needs them: libfoo") {
		t.Errorf("the kept package isn't said: %q", out)
	}
}

// The safety net: whatever the purge installed anyway (a package apt pulled in that no rule here
// foresaw) is found against the list noted before the first apt step, purged by name, and said.
func TestTheResetPurgesWhatItInstalled(t *testing.T) {
	w := newAptWorld(t, []string{"pollinate", "qemu-utils"}, nil, nil, []string{"qemu-utils"})
	out := w.run(PlanInput{Purge: []string{"qemu-utils"}, PurgeRecorded: true}, "EXTRA=libbrlapi0.8")
	if got := w.installed(); !slices.Equal(got, []string{"pollinate"}) {
		t.Fatalf("installed after the reset: %v\n%s", got, out)
	}
	if !strings.Contains(out, "installed during the reset, purged: libbrlapi0.8") {
		t.Errorf("the safety net didn't say what it purged: %q", out)
	}
	if _, err := os.Stat(w.note); !os.IsNotExist(err) {
		t.Errorf("the noted package list stayed: %v", err)
	}
}

// apt-cache rdepends --installed still lists an alternative that provides a package and isn't
// installed (dnsmasq-base-lua for dnsmasq-base, on the OVH hosts): it needs nothing, so the
// recorded package goes. Counting it kept dnsmasq-base, and through it docker.io, containerd, runc,
// qemu-utils and ubuntu-virt.
func TestTheResetPurgeIgnoresAProviderThatIsntInstalled(t *testing.T) {
	w := newAptWorld(t,
		[]string{"dnsmasq-base", "docker.io", "pollinate"},
		[]string{"docker.io dnsmasq-base"},
		nil,
		[]string{"dnsmasq-base", "docker.io"})
	if err := os.WriteFile(filepath.Join(w.dir, "providers"), []byte("dnsmasq-base-lua dnsmasq-base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := w.run(PlanInput{Purge: []string{"docker.io"}, PurgeRecorded: true})
	if got := w.installed(); !slices.Equal(got, []string{"pollinate"}) {
		t.Fatalf("installed after the reset: %v, want pollinate only\n%s", got, out)
	}
	if strings.Contains(out, "kept") {
		t.Errorf("a provider that isn't installed kept a package: %q", out)
	}
}
