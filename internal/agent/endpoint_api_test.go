package agent_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/sdk/kri"
)

// A silo that runs as a service account reaches the cluster API through its endpoint, with its own
// token and nothing of the host's; any other silo, a request without a token, and the API's other
// routes are refused.
func TestEndpointPassesASilosOwnRequestsToTheAPI(t *testing.T) {
	var mu sync.Mutex
	var seen []*http.Request
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Clone(r.Context()))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "no=1")
		_, _ = w.Write([]byte(`{"kind":"SiloList","items":[]}`))
	}))
	defer api.Close()
	r := newEndpoint(t)
	runsAs := true
	r.ep.API = client.New(api.URL).Anonymous()
	r.ep.APIFor = func(id kri.ID) bool { return runsAs && id == nodeID }

	resp, body := r.do(t, "GET", "/api/apis/kevaso/v1/namespaces/web3/silos?watch=true", nil, func(q *http.Request) {
		q.Header.Set("Authorization", "Bearer silo-token")
		q.Header.Set("Cookie", "host=secret")
		q.Header.Set("X-Forwarded-For", "10.0.0.1")
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "SiloList") || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("passed on: %d %q %v", resp.StatusCode, body, resp.Header)
	}
	mu.Lock()
	got := seen[len(seen)-1]
	mu.Unlock()
	if got.URL.Path != "/apis/kevaso/v1/namespaces/web3/silos" || got.URL.RawQuery != "watch=true" ||
		got.Header.Get("Authorization") != "Bearer silo-token" || got.Header.Get("Cookie") != "" || got.Header.Get("X-Forwarded-For") != "" || got.Header.Get("Kevaso-Local") != "" {
		t.Fatalf("what the API got: %s %s %v", got.URL.Path, got.URL.RawQuery, got.Header)
	}
	if got.TLS != nil && len(got.TLS.PeerCertificates) > 0 {
		t.Fatal("the host's certificate went with it")
	}
	if resp, _ := r.do(t, "GET", "/api/auth/whoami", nil, func(q *http.Request) { q.Header.Set("Authorization", "Bearer silo-token") }); resp.StatusCode != http.StatusOK {
		t.Fatalf("whoami: %d", resp.StatusCode)
	}

	for name, tc := range map[string]struct {
		path   string
		token  bool
		runsAs bool
		want   int
	}{
		"no token":               {"/api/apis/kevaso/v1/silos", false, true, http.StatusUnauthorized},
		"not a service account":  {"/api/apis/kevaso/v1/silos", true, false, http.StatusForbidden},
		"the admin routes":       {"/api/admin/certs", true, true, http.StatusNotFound},
		"a host's routes":        {"/api/agent/broker", true, true, http.StatusNotFound},
		"enroll":                 {"/api/enroll", true, true, http.StatusNotFound},
		"a prefix that isn't it": {"/apiz/apis/kevaso/v1/silos", true, true, http.StatusNotFound},
	} {
		runsAs = tc.runsAs
		n := len(seen)
		resp, body := r.do(t, "GET", tc.path, nil, func(q *http.Request) {
			if tc.token {
				q.Header.Set("Authorization", "Bearer silo-token")
			}
		})
		if resp.StatusCode != tc.want {
			t.Errorf("%s: %d %q, want %d", name, resp.StatusCode, body, tc.want)
		}
		mu.Lock()
		if len(seen) != n {
			t.Errorf("%s: it reached the API", name)
		}
		mu.Unlock()
	}

	r.ep.API = nil
	runsAs = true
	if resp, _ := r.do(t, "GET", "/api/apis/kevaso/v1/silos", nil, func(q *http.Request) { q.Header.Set("Authorization", "Bearer t") }); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no API client: %d", resp.StatusCode)
	}
}
