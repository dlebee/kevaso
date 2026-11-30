package kvoadm

import (
	"context"
	"strings"
	"testing"
)

type fakePinConn struct {
	installed bool
	ran       []string
	pinned    bool
}

func (f *fakePinConn) Run(_ context.Context, cmd string, _ []byte) ([]byte, error) {
	f.ran = append(f.ran, cmd)
	if f.installed {
		return []byte("yes\n"), nil
	}
	return []byte("no\n"), nil
}

func (f *fakePinConn) PinSigningKey(context.Context, []byte) error { f.pinned = true; return nil }

// On the lab, kvoadm init --from after a restore wrote /etc/kevaso/release.pub on w1 and w2, which
// had been reset (and w1 confirmed off): a file on machines the reset had left clean. The key goes
// only where kevasod is installed.
func TestInitFromPinsOnlyWhereKevasoIsInstalled(t *testing.T) {
	for _, installed := range []bool{true, false} {
		c := &fakePinConn{installed: installed}
		ok, err := pinIfInstalled(context.Background(), c, []byte("pub"))
		if err != nil {
			t.Fatal(err)
		}
		if ok != installed || c.pinned != installed {
			t.Errorf("installed=%v: pinned %v (reported %v)", installed, c.pinned, ok)
		}
		if len(c.ran) != 1 || !strings.Contains(c.ran[0], "/usr/local/bin/kevasod") || !strings.Contains(c.ran[0], MacLabel+".plist") {
			t.Errorf("the check: %q", c.ran)
		}
	}
}
