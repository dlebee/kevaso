package plugins

import "testing"

// ServedFrom says which copy the registry uses: a worker's through its tunnel, or its own socket.
func TestServedFrom(t *testing.T) {
	r := &Registry{plugins: map[string]*Plugin{"linode": {}, "juicefs": {}, "builtin": {}},
		keys: map[string]string{"relay:w2/linode": "linode", "/run/kevaso-providers/juicefs/controller.sock": "juicefs"}}
	if h, remote, ok := r.ServedFrom("linode"); h != "w2" || !remote || !ok {
		t.Errorf("linode: %q %v %v, want w2 through its tunnel", h, remote, ok)
	}
	if h, remote, ok := r.ServedFrom("juicefs"); h != "" || remote || !ok {
		t.Errorf("juicefs: %q %v %v, want this host's socket", h, remote, ok)
	}
	for _, n := range []string{"builtin", "none"} {
		if _, _, ok := r.ServedFrom(n); ok {
			t.Errorf("%s: served from somewhere", n)
		}
	}
}
