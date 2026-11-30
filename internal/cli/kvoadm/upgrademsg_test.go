package kvoadm

import (
	"strings"
	"testing"
)

// kvoadm upgrade with a kevasod built without a version said "--version is refused" when no
// --version was given.
func TestUpgradeTargetNamesVersionOnlyWhenGiven(t *testing.T) {
	if _, err := UpgradeTarget("", ""); err == nil || strings.Contains(err.Error(), "--version") || !strings.Contains(err.Error(), "-X ") {
		t.Errorf("no version, no flag: %v", err)
	}
	if _, err := UpgradeTarget("", "v0.2.0"); err == nil || !strings.Contains(err.Error(), "--version v0.2.0 is refused") {
		t.Errorf("no version, --version v0.2.0: %v", err)
	}
}
