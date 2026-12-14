package gate

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// A silo no policy selects, with an intercept entry, has its 443 redirected to the gate. Where it
// dialled is passed through, but never to this host's own address or loopback: the gate dials
// from the host, so that would reach what only the host may. An ordinary address still passes.
func TestAnUnrestrictedSiloIsNotPassedToThisHost(t *testing.T) {
	svc, err := net.Listen("tcp", "127.0.0.1:0") // stands in for whatever answers
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()
	go func() {
		for {
			c, err := svc.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("reached\n"))
			_ = c.Close()
		}
	}()
	s := &v1.Silo{ObjectMeta: meta.ObjectMeta{Namespace: "dev", Name: "x", UID: "u1"},
		Spec: v1.SiloSpec{Secrets: []v1.SiloSecret{{Name: "tok", Key: "k", Deliver: v1.DeliverIntercept, To: &v1.InjectTarget{Host: "api.example.com"}}}}}
	pol := PolicyFor(s, nil)
	if pol.Restricted {
		t.Fatal("no policy selects the silo")
	}
	own := netip.MustParseAddr("198.51.100.10")
	for _, tc := range []struct {
		dst  string
		pass bool
	}{
		{"198.51.100.10:443", false}, // this host's own address
		{"127.0.0.1:443", false},
		{"[::1]:443", false},
		{"203.0.113.7:443", true}, // an ordinary address
		{"192.168.1.5:443", true}, // a private one: the other side's to accept
	} {
		var mu sync.Mutex
		var dialled []string
		g := &Gate{
			Silo:    func(netip.Addr) (Policy, bool) { return pol, true },
			OrigDst: func(net.Conn) (netip.AddrPort, error) { return netip.MustParseAddrPort(tc.dst), nil },
			Own:     func() []netip.Addr { return []netip.Addr{own} },
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				mu.Lock()
				dialled = append(dialled, addr)
				mu.Unlock()
				var d net.Dialer
				return d.DialContext(ctx, network, svc.Addr().String())
			},
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = g.Serve(context.Background(), l) }()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("GET / HTTP/1.0\r\n\r\n")) // not TLS: no SNI
		_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
		b, _ := io.ReadAll(c)
		_ = c.Close()
		_ = l.Close()
		mu.Lock()
		got := strings.TrimSpace(string(b)) == "reached"
		if got != tc.pass {
			t.Errorf("%s: passed %v (dialled %v), want %v", tc.dst, got, dialled, tc.pass)
		}
		mu.Unlock()
	}
}
