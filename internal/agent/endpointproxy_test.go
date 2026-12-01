package agent

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"kevaso.com/core/sdk/kri"
)

// The endpoint's own egress proxy (a Mac): a known guest's request in each of the three forms
// reaches ProxyAs for the host it names, with the path it asked for; CONNECT, an https:// URL and
// an address no silo has are refused.
func TestEndpointProxyOnTheMac(t *testing.T) {
	e := &Endpoint{}
	id := kri.ID{Namespace: "dev", Name: "mac", UID: "u"}
	e.Register(netip.MustParseAddr("192.168.97.122"), id)
	var gotID kri.ID
	var gotHost, gotPath string
	e.Proxy = func(w http.ResponseWriter, r *http.Request, id kri.ID, host string) {
		gotID, gotHost, gotPath = id, host, r.URL.Path
	}
	do := func(from, method, target, host string) int {
		r := httptest.NewRequest(method, target, nil)
		r.RemoteAddr = from + ":50000"
		if host != "" {
			r.Host = host
		}
		w := httptest.NewRecorder()
		e.serveProxy(w, r)
		return w.Code
	}
	for _, c := range []struct{ target, host string }{
		{"http://api.example.com/v1/models", ""},
		{"/v1/models", "API.example.com:80"},
		{"/proxy/api.example.com/v1/models", "169.254.42.1:3128"},
	} {
		gotHost, gotPath = "", ""
		if code := do("192.168.97.122", http.MethodGet, c.target, c.host); code != 200 || gotID != id || gotHost != "api.example.com" || gotPath != "/v1/models" {
			t.Errorf("%s (Host %s): %d %v %q %q", c.target, c.host, code, gotID, gotHost, gotPath)
		}
	}
	if code := do("192.168.97.122", http.MethodConnect, "api.example.com:443", "api.example.com:443"); code != http.StatusMethodNotAllowed {
		t.Errorf("CONNECT: %d", code)
	}
	if code := do("192.168.97.122", http.MethodGet, "https://api.example.com/", ""); code != http.StatusBadRequest {
		t.Errorf("https: %d", code)
	}
	if code := do("192.168.97.130", http.MethodGet, "http://api.example.com/", ""); code != http.StatusForbidden {
		t.Errorf("an address no silo has: %d", code)
	}
}
