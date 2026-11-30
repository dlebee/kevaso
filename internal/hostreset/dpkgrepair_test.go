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
	if len(at) != 3 || !(at["kill"] < at["repair"] && at["repair"] < at["purge"]) {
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
