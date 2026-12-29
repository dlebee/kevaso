package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// A proxied connection (ADR 0016): another program on this machine is signed in to the cluster and
// answers on a Unix socket only this user can open. The client sends it plain HTTP/1.1 with no
// credential, the cluster's name in front of the API's own path: /clusters/NAME/apis/….
//
// What the proxy itself has to say is an API error with one of these reasons, and a message for the
// person, with the header HeaderProxyAnswer set to the reason. Everything else it answers is the
// cluster's, and the proxy takes that header off the cluster's answers: a reason counts as the
// proxy's only with it.
const HeaderProxyAnswer = "Kevaso-Proxy-Answer"

const (
	ReasonProxyNotRunning     = "ProxyNotRunning"     // nothing answers on the socket (the client's own), or not for this cluster now
	ReasonProxyLocked         = "ProxyLocked"         // 503: the proxy's sign-ins are locked: unlock them there
	ReasonProxyOff            = "ProxyOff"            // 403: its owner has switched this use off
	ReasonProxySignedOut      = "ProxySignedOut"      // 401: its sign-in to the cluster has ended
	ReasonProxyRefused        = "ProxyRefused"        // 403: it does not pass this request on
	ReasonProxyUnknownCluster = "ProxyUnknownCluster" // 404: it has no such cluster
	ReasonProxyUnreachable    = "ProxyUnreachable"    // 502: it could not reach the cluster, or use its answer
)

// ProxyReason is the reason when err is what a proxy said for itself, else "". It may be one this
// client doesn't know: the message is for the person either way.
func ProxyReason(err error) string {
	var e *Error
	if errors.As(err, &e) && e.proxy {
		return e.Reason
	}
	return ""
}

// markProxy marks e as the proxy's own answer when the client is proxied and the header names the
// same reason as the body (a body with no reason of its own takes the header's). Anything else is
// the cluster's answer, shown with its code and reason.
func (c *Client) markProxy(resp *http.Response, e *Error) {
	h := resp.Header.Get(HeaderProxyAnswer)
	if !c.proxied || h == "" {
		return
	}
	if e.Reason == "" || e.Reason == http.StatusText(resp.StatusCode) {
		e.Reason = h
	}
	e.proxy = e.Reason == h
}

// cleanText is text from another program made safe to print: no control characters (terminal
// escapes), no invalid UTF-8.
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || r == 0x2028 || r == 0x2029 ||
			unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

// errNoProxy is a socket nothing answers on.
type errNoProxy struct{ error }

// NewProxied returns a client for the cluster a local proxy on the Unix socket calls name.
func NewProxied(socket, name string) *Client {
	c := New("http://kevaso-proxy/clusters/" + url.PathEscape(name))
	c.proxied = true
	c.HTTP = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: DialTimeout}
			conn, err := d.DialContext(ctx, "unix", socket)
			if err != nil {
				return nil, errNoProxy{fmt.Errorf("the proxy for this context does not answer (%w): is the program that runs it open?", err)}
			}
			if uc, ok := conn.(*net.UnixConn); ok { // only this user's own program may answer for the cluster
				uid, known, err := peerUID(uc)
				if err == nil && known && uid != os.Getuid() {
					err = fmt.Errorf("the program on %s runs as another account (uid %d): not a proxy of this user's", socket, uid)
				}
				if err != nil {
					_ = conn.Close()
					return nil, err
				}
			}
			if runtime.GOOS == "windows" {
				conn = wakingConn{conn}
			}
			return conn, nil
		},
	}}
	// A redirect from the proxy is never followed: on the same socket it could name another
	// cluster, which the proxy would sign in to. It is the error it says.
	c.HTTP.CheckRedirect = noRedirects
	return c
}

func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// proxyDown makes a socket nothing answers on an API error like the proxy's own.
func proxyDown(err error) error {
	var down errNoProxy
	if errors.As(err, &down) {
		return &Error{Code: http.StatusServiceUnavailable, Reason: ReasonProxyNotRunning, Message: down.Error(), proxy: true}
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
