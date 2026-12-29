package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"time"
)

// A proxied connection (ADR 0016): another program on this machine is signed in to the cluster and
// answers on a Unix socket only this user can open. The client sends it plain HTTP/1.1 with no
// credential, the cluster's name in front of the API's own path: /clusters/NAME/apis/….
//
// What the proxy itself has to say is an API error with one of these reasons, and a message for the
// person. Everything else it answers is the cluster's.
const (
	ReasonProxyNotRunning     = "ProxyNotRunning"     // nothing answers on the socket (the client's own), or not for this cluster now
	ReasonProxyLocked         = "ProxyLocked"         // 503: the proxy's sign-ins are locked: unlock them there
	ReasonProxyOff            = "ProxyOff"            // 403: its owner has switched this use off
	ReasonProxySignedOut      = "ProxySignedOut"      // 401: its sign-in to the cluster has ended
	ReasonProxyRefused        = "ProxyRefused"        // 403: it does not pass this request on
	ReasonProxyUnknownCluster = "ProxyUnknownCluster" // 404: it has no such cluster
	ReasonProxyUnreachable    = "ProxyUnreachable"    // 502: it could not reach the cluster, or use its answer
)

// ProxyReason is the reason when err is what a proxy said for itself, else "".
func ProxyReason(err error) string {
	switch r := reasonOf(err); r {
	case ReasonProxyNotRunning, ReasonProxyLocked, ReasonProxyOff, ReasonProxySignedOut, ReasonProxyRefused,
		ReasonProxyUnknownCluster, ReasonProxyUnreachable:
		return r
	}
	return ""
}

// errNoProxy is a socket nothing answers on.
type errNoProxy struct{ error }

// NewProxied returns a client for the cluster a local proxy on the Unix socket calls name.
func NewProxied(socket, name string) *Client {
	c := New("http://kevaso-proxy/clusters/" + url.PathEscape(name))
	c.HTTP = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: DialTimeout}
			conn, err := d.DialContext(ctx, "unix", socket)
			if err != nil {
				return nil, errNoProxy{fmt.Errorf("the proxy for this context does not answer (%w): is the program that runs it open?", err)}
			}
			if runtime.GOOS == "windows" {
				conn = wakingConn{conn}
			}
			return conn, nil
		},
	}}
	return c
}

// proxyDown makes a socket nothing answers on an API error like the proxy's own.
func proxyDown(err error) error {
	var down errNoProxy
	if errors.As(err, &down) {
		return &Error{Code: http.StatusServiceUnavailable, Reason: ReasonProxyNotRunning, Message: down.Error()}
	}
	return err
}

// wakingConn asks again every second while a read waits: Windows sometimes doesn't wake a read on
// a Unix socket when the other end closes, and a new read finds the end at once. Nobody else sets
// a read deadline on these connections.
type wakingConn struct{ net.Conn }

func (c wakingConn) Read(p []byte) (int, error) {
	for {
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return 0, err
		}
		n, err := c.Conn.Read(p)
		var ne net.Error
		if n > 0 || !errors.As(err, &ne) || !ne.Timeout() {
			return n, err
		}
	}
}
