package supervisor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "kevaso.com/core/api/v1"
)

// A side that isn't root runs as a dynamic user (DynamicUser=yes), which must exec its binary: the
// binary isn't under kevasod's data folder (root's alone, 0700), and every folder on its path that
// the supervisor makes is traversable, even when it was there already without that.
func TestASideThatIsntRootCanReachItsBinary(t *testing.T) {
	if strings.HasPrefix(BinDir, "/var/lib/kevaso/") {
		t.Fatalf("BinDir %s is in kevasod's data folder, which a dynamic user can't enter", BinDir)
	}
	// Nor can it enter /run/kevaso (the agent's secrets, the admin socket) to listen on its socket.
	if s := Socket("p", v1.SideNode); strings.HasPrefix(s, "/run/kevaso/") {
		t.Fatalf("a side's socket %s is in /run/kevaso, which a dynamic user can't enter", s)
	}
	p := juicefs()
	p.Spec.NodeSide.Needs = v1.ProviderNeeds{} // the hardened default
	s, _, _ := supervisor(t, "w1", p, worker("w1"))
	if err := os.MkdirAll(s.path(filepath.Join(BinDir, p.Name)), 0o700); err != nil { // made before, root's alone
		t.Fatal(err)
	}
	if st := s.ensure(context.Background(), p, v1.SideNode); st.Status.State != v1.HostDaemonStarting {
		t.Fatalf("node side: %+v", st)
	}
	bin := s.path(Binary(p.Name, v1.SideNode, sum(bin)))
	for d := bin; d != s.path(filepath.Dir(BinDir)); d = filepath.Dir(d) {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o001 == 0 {
			t.Errorf("%s is %v: a dynamic user can't reach the binary", strings.TrimPrefix(d, s.Root), fi.Mode().Perm())
		}
	}
	u, err := os.ReadFile(s.path(filepath.Join(UnitDir, UnitName(p.Name, v1.SideNode))))
	if err == nil && !strings.Contains(string(u), "DynamicUser=yes") {
		t.Errorf("the node side isn't a dynamic user:\n%s", u)
	}
}
