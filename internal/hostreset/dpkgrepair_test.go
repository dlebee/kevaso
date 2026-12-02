package hostreset

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Seen on a pair lab: kevasod was installing a runtime's packages when the reset killed it, dpkg
// was left half done, and the purge failed ("dpkg was interrupted, you must manually run 'dpkg
// --configure -a'"), the host not clean. The reset finishes it first: after the kill, before the
// purge.
func TestTheResetFinishesAnInterruptedInstallBeforeThePurge(t *testing.T) {
	steps := Plan(PlanInput{Purge: []string{"docker.io"}})
	at := map[string]int{}
	for i, s := range steps {
		switch {
		case s.Name == "kill what is left":
			at["kill"] = i
		case s.Name == "finish an interrupted package install":
			at["repair"] = i
			if s.Script != DpkgRepairScript {
				t.Fatalf("its script: %q", s.Script)
			}
		case strings.HasPrefix(s.Name, "purge "):
			at["purge"] = i
		}
	}
	if len(at) != 3 || at["kill"] >= at["repair"] || at["repair"] >= at["purge"] {
		t.Fatalf("steps kill %d, repair %d, purge %d (want them in that order)", at["kill"], at["repair"], at["purge"])
	}
}

// The script runs dpkg --configure -a only when dpkg --audit names something.
func TestDpkgRepairScript(t *testing.T) {
	for _, c := range []struct {
		audit string
		want  bool
	}{{"", false}, {"The following packages are only half configured:\n qemu-block-extra", true}} {
		dir := t.TempDir()
		log := filepath.Join(dir, "calls")
		fake := "#!/bin/sh\necho \"$*\" >> " + log + "\ncase \"$1\" in --audit) printf '%s' '" + c.audit + "' ;; esac\nexit 0\n"
		if err := os.WriteFile(filepath.Join(dir, "dpkg"), []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", DpkgRepairScript)
		cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("audit %q: %v %s", c.audit, err, out)
		}
		calls, _ := os.ReadFile(log)
		if got := strings.Contains(string(calls), "--configure -a"); got != c.want {
			t.Errorf("audit %q: configure ran %v, want %v (calls %q)", c.audit, got, c.want, calls)
		}
	}
}

// fakeTools puts dpkg, dpkg-query and apt-get in a folder: dpkg-query lists installed (ii) and
// answers one package's status; apt-get records its arguments.
func fakeTools(t *testing.T, installed []string) (dir, calls string) {
	t.Helper()
	dir = t.TempDir()
	calls = filepath.Join(dir, "calls")
	list := strings.Join(installed, " ")
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("dpkg", "exit 0\n") // --audit: nothing interrupted
	write("dpkg-query", `last=""; for a in "$@"; do last=$a; done
case "$*" in *'${Package}'*) for p in `+list+`; do echo "ii $p"; done; exit 0 ;; esac
for p in `+list+`; do [ "$p" = "$last" ] && { printf ii; exit 0; }; done
exit 1
`)
	// apt-get records its arguments; its dry-run autoremove lists $ORPHANS (what apt would remove).
	write("apt-get", `echo "apt-get $*" >> `+calls+`
case "$*" in *"-s autoremove"*) for x in $ORPHANS; do echo "Remv $x [1.0]"; done ;; esac
`)
	return dir, calls
}

// Seen on the pair lab with the repair in: the install the stop cut off was finished by it, but
// the purge list had been read before (the packages weren't installed then), so they stayed. The
// repair step records what the cut-off install put there (hostpkg.Recording's snapshot), and the
// purge step takes, when it runs, the watched packages the record names that are installed.
func TestACutOffInstallIsRecordedAndPurged(t *testing.T) {
	dir, calls := fakeTools(t, []string{"adduser", "docker.io", "qemu-utils", "virtiofsd", "somepkg"})
	rec := filepath.Join(dir, "installed")
	if err := os.WriteFile(rec+".before-123", []byte("adduser\ndocker.io\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rec, []byte("docker.io\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// apt would autoremove somepkg (a dependency Kevaso's install brought, in the record) and
	// pollinate (the host's own orphan, from before Kevaso: not in the record).
	env := append(os.Environ(), "PATH="+dir+":/usr/bin:/bin", "ORPHANS=somepkg pollinate")
	run := func(script string) string {
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(script, "/var/lib/kevaso-install/installed", rec))
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v %s", err, out)
		}
		return string(out)
	}
	run(DpkgRepairScript)
	got, _ := os.ReadFile(rec)
	if want := "docker.io\nqemu-utils\nsomepkg\nvirtiofsd\n"; string(got) != want {
		t.Fatalf("the record after the repair: %q, want %q", got, want)
	}
	if _, err := os.Stat(rec + ".before-123"); !os.IsNotExist(err) {
		t.Errorf("the snapshot stayed: %v", err)
	}
	// A line the record shouldn't have: not watched, or not a package name. Neither is purged.
	if err := os.WriteFile(rec, append(got, []byte("bad;reboot\n$(reboot)\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	steps := Plan(PlanInput{Purge: []string{"docker.io"}, PurgeRecorded: true})
	run(steps[stepIndex(t, steps, "purge docker.io")].Script)
	c, _ := os.ReadFile(calls)
	if !strings.Contains(string(c), "apt-get -o "+"DPkg::Lock::Timeout=300 purge -y -qq docker.io qemu-utils virtiofsd\n") {
		t.Fatalf("apt-get was asked: %q (want docker.io and the recorded watched ones, not somepkg)", c)
	}
	// What the purge left orphaned goes only when the record names it: somepkg, not the host's
	// pollinate. Never a blanket autoremove.
	if !strings.Contains(string(c), "apt-get -o "+"DPkg::Lock::Timeout=300 purge -y -qq somepkg\n") {
		t.Errorf("the recorded orphan wasn't purged: %q", c)
	}
	if strings.Contains(string(c), "pollinate") || strings.Contains(string(c), "autoremove --purge") {
		t.Errorf("an orphan Kevaso didn't install was purged, or a blanket autoremove ran: %q", c)
	}
	// With nothing planned and nothing recorded, nothing is purged.
	if err := os.WriteFile(rec, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(calls)
	steps = Plan(PlanInput{PurgeRecorded: true})
	run(steps[stepIndex(t, steps, "purge what Kevaso's install record names")].Script)
	if c, err := os.ReadFile(calls); err == nil {
		t.Errorf("apt-get ran with nothing to purge: %q", c)
	}
}
