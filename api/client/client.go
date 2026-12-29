// Package client talks to the Kevaso API: get, list, create, update (spec or status), delete and
// watch, for any kind. `kvo`, controllers and plugins all use it.
package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// Client is an API client. The zero HTTP uses http.DefaultClient.
type Client struct {
	BaseURL string // e.g. http://127.0.0.1:6443
	proxied bool   // NewProxied: an error with the HeaderProxyAnswer header is the proxy's own
	HTTP    *http.Client
	// Token, if set, gives the bearer token for each request (kvo login's access token, refreshed
	// as needed).
	Token func(ctx context.Context) (string, error)

	// Warnings, if set, gets each warning the server sends with an answer (an HTTP Warning header:
	// what it accepted but the user should know).
	Warnings func(string)

	// ControlPlane, if set, judges what each answer says about the control plane that gave it
	// (cluster, history, epoch, store revision; controlplane.go), for answers that carry it:
	// before the answer is read, so a worker can judge (JudgeAnswer) before acting on it, and
	// with what the judge said when its request was sent (answers aren't ordered, K-071).
	ControlPlane ControlPlaneJudge

	kindsMu sync.Mutex
	kinds   []v1.APIResource // what the server serves, once asked (kinds.go)

	certs *rotatingCert // the client certificate, when this client presents one; rotated in place
}

// send adds credentials and sends a request.
func (c *Client) send(hc *http.Client, req *http.Request) (*http.Response, error) {
	if c.Token != nil {
		tok, err := c.Token(req.Context())
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for attempt := 1; ; attempt++ {
		var sent int64
		if c.ControlPlane != nil {
			sent = c.ControlPlane.Sending()
		}
		resp, err := hc.Do(req)
		if err != nil {
			return resp, proxyDown(err)
		}
		if c.ControlPlane == nil {
			return resp, nil
		}
		s, stamped := ParseControlPlane(resp.Header)
		if resp.StatusCode == http.StatusSwitchingProtocols {
			return c.judgeUpgrade(resp, sent, s, stamped)
		}
		v := Accept
		if vj, ok := c.ControlPlane.(ControlPlaneVerdicts); ok {
			v = vj.Judged(sent, s, stamped)
		} else if stamped {
			c.ControlPlane.Answer(sent, s)
		} else {
			v = NotYet // a judge that can't say: an answer it can't judge is never handed over
		}
		f, failsOver := hc.Transport.(*failover)
		if failsOver && (v == NotYet || v == Hold) && resp.Request != nil {
			f.passOver(resp.Request.URL.Host) // later requests start at the next system node
		}
		if v != NotYet {
			return resp, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		// A read goes to the next system node; a write, which that node may have applied, is
		// never sent twice.
		if !failsOver || attempt >= len(f.urls()) || (req.Method != http.MethodGet && req.Method != http.MethodHead) {
			return nil, &Error{Code: http.StatusServiceUnavailable, Reason: "NotYet",
				Message: fmt.Sprintf("%s %s: the control plane's answer can't be acted on yet (no usable stamp, or a system node behind a restore already accepted)", req.Method, req.URL.Path)}
		}
	}
}

// New returns a client for the server at baseURL.
func New(baseURL string) *Client { return &Client{BaseURL: strings.TrimRight(baseURL, "/")} }

// Error is an API error.
// ReasonHostRemoved is the reason of the 401 for a host whose certificate a removal refused.
const ReasonHostRemoved = "HostRemoved"

// ReasonUserCertReplaced is the reason of the 401 for a user certificate a newer one replaced
// (kvoadm init --from, kvoadm users resign --revoke-older).
const ReasonUserCertReplaced = "UserCertReplaced"

type Error struct {
	Code    int    `json:"code"`
	Reason  string `json:"reason"`
	Message string `json:"message"`

	proxy bool // the proxy's own answer, not the cluster's (proxied.go)
}

func (e *Error) Error() string {
	if e.proxy { // written for the person, by the proxy between them and the cluster
		return cleanText(e.Message)
	}
	return fmt.Sprintf("%s (%d): %s", e.Reason, e.Code, e.Message)
}

func reasonOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

// IsNotFound reports a 404.
func IsNotFound(err error) bool { return reasonOf(err) == "NotFound" }

// HostWasRemoved reports the 401 a control plane sends when this host's certificate was
// issued before the host was removed. It is final: the machine joins again, and nothing
// else about the error is a reason to drop a disk.
func HostWasRemoved(err error) bool { // matched by its reason, never by message text
	var e *Error
	return errors.As(err, &e) && e.Code == http.StatusUnauthorized && e.Reason == ReasonHostRemoved
}

// IgnoreNotFound is nil for a NotFound error, err otherwise.
func IgnoreNotFound(err error) error {
	if IsNotFound(err) {
		return nil
	}
	return err
}

// IsConflict reports a stale resourceVersion: re-read and try again.
func IsConflict(err error) bool { return reasonOf(err) == "Conflict" }

// IsAlreadyExists reports a create on an existing name.
func IsAlreadyExists(err error) bool { return reasonOf(err) == "AlreadyExists" }

// IsInvalid reports a refused object (schema or validation rules).
func IsInvalid(err error) bool { return reasonOf(err) == "Invalid" }

// Path returns the API path for a kind, namespace and optional name.
func Path(kind, namespace, name string) (string, error) {
	k, ok := v1.Lookup(kind)
	if !ok {
		return "", fmt.Errorf("unknown kind %q", kind)
	}
	p := "/apis/kevaso/v1/"
	if k.Scope == v1.Namespaced && namespace != "" {
		p += "namespaces/" + url.PathEscape(namespace) + "/"
	}
	p += k.Plural
	if name != "" {
		p += "/" + url.PathEscape(name)
	}
	return p, nil
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) do(ctx context.Context, method, path string, in any, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.send(c.http(), req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if c.Warnings != nil {
		for _, h := range resp.Header.Values("Warning") {
			if t, ok := WarningText(h); ok {
				c.Warnings(t)
			}
		}
	}
	if resp.StatusCode >= 300 {
		e := &Error{Code: resp.StatusCode}
		if json.Unmarshal(data, e) != nil || e.Reason == "" {
			e.Reason, e.Message = http.StatusText(resp.StatusCode), strings.TrimSpace(string(data))
		}
		c.markProxy(resp, e)
		return e
	}
	if out != nil {
		return decodeFresh(data, out)
	}
	return nil
}

// decodeFresh merges a reply into out (a pointer) as json.Unmarshal does (what the reply leaves
// out keeps its value), but writes only new memory: it decodes into a copy of out and then puts
// the copy in out. Decoding straight into out would write into the arrays of the slices it already
// holds, and a caller's object often shares those with something else: an informer's cached
// object, or what it just handed a driver. Those writes race with every other reader.
func decodeFresh(data []byte, out any) error {
	p := reflect.ValueOf(out)
	if p.Kind() != reflect.Pointer || p.IsNil() {
		return json.Unmarshal(data, out) // json says what's wrong with it
	}
	cur, err := json.Marshal(out)
	if err != nil {
		return json.Unmarshal(data, out) // nothing to copy it by: as before
	}
	fresh := reflect.New(p.Type().Elem())
	if err := json.Unmarshal(cur, fresh.Interface()); err != nil {
		return json.Unmarshal(data, out)
	}
	if err := json.Unmarshal(data, fresh.Interface()); err != nil {
		return err
	}
	p.Elem().Set(fresh.Elem())
	return nil
}

// WarningText is a Warning header's text (299 - "TEXT"). Pure.
func WarningText(h string) (string, bool) {
	rest, ok := strings.CutPrefix(h, `299 - "`)
	if !ok || !strings.HasSuffix(rest, `"`) {
		return "", false
	}
	rest = rest[:len(rest)-1]
	var b strings.Builder
	for i := 0; i < len(rest); i++ {
		if rest[i] == '\\' && i+1 < len(rest) {
			i++
		}
		b.WriteByte(rest[i])
	}
	return b.String(), true
}

// Raw sends a request without a body and returns the answer's body as it is (a pane's bundle:
// never decoded).
func (c *Client) Raw(ctx context.Context, method, path string) ([]byte, error) {
	b, _, err := c.Fetch(ctx, method, path)
	return b, err
}

// Fetch is Raw with the response headers.
func (c *Client) Fetch(ctx context.Context, method, path string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.send(c.http(), req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode >= 300 {
		e := &Error{Code: resp.StatusCode}
		if json.Unmarshal(data, e) != nil || e.Reason == "" {
			e.Reason, e.Message = http.StatusText(resp.StatusCode), strings.TrimSpace(string(data))
		}
		c.markProxy(resp, e)
		return nil, nil, e
	}
	return data, resp.Header, nil
}

// Get reads one object into out (a pointer to the kind's type).
func (c *Client) Get(ctx context.Context, kind, namespace, name string, out meta.Object) error {
	p, err := c.pathFor(ctx, kind, namespace, name)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodGet, p, nil, out)
}

// List is a list response: raw items (decode with v1.Decode) and the revision to watch from.
type List struct {
	Items    []json.RawMessage `json:"items"`
	Metadata struct {
		ResourceVersion string `json:"resourceVersion"`
	} `json:"metadata"`
}

// List lists a kind, in one namespace or (namespace "") in all of them.
func (c *Client) List(ctx context.Context, kind, namespace string) (*List, error) {
	p, err := c.pathFor(ctx, kind, namespace, "")
	if err != nil {
		return nil, err
	}
	var l List
	return &l, c.do(ctx, http.MethodGet, p, nil, &l)
}

// Create creates obj and updates it in place with what the server stored.
func (c *Client) Create(ctx context.Context, obj meta.Object) error {
	p, err := c.objPathFor(ctx, obj, "", false)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, p, obj, obj)
}

// Update replaces obj's spec and metadata; obj must carry the resourceVersion it was read at.
func (c *Client) Update(ctx context.Context, obj meta.Object) error {
	p, err := c.objPathFor(ctx, obj, obj.GetObjectMeta().Name, false)
	if err != nil {
		return err
	}
	if obj.GetObjectMeta().ResourceVersion != "" {
		ctx = conditional(ctx) // a second send (after a node that didn't answer) conflicts
	}
	return c.do(ctx, http.MethodPut, p, obj, obj)
}

// UpdateStatus replaces only obj's status (what controllers write).
func (c *Client) UpdateStatus(ctx context.Context, obj meta.Object) error {
	p, err := c.objPathFor(ctx, obj, obj.GetObjectMeta().Name, true)
	if err != nil {
		return err
	}
	if obj.GetObjectMeta().ResourceVersion != "" {
		ctx = conditional(ctx)
	}
	return c.do(ctx, http.MethodPut, p, obj, obj)
}

// Precondition says which object a delete is for: the one with this UID and, when set, at this
// resourceVersion. Anything else under the name is not deleted (a Conflict error). ConfirmOff
// is the confirmation a Host delete needs when silos are still placed on it or moving from it.
type Precondition struct {
	UID             string
	ResourceVersion string
	ConfirmOff      bool
}

// Seen is the precondition "exactly what I read": obj's UID and version.
func Seen(obj meta.Object) Precondition {
	m := obj.GetObjectMeta()
	return Precondition{UID: m.UID, ResourceVersion: m.ResourceVersion}
}

// SameObject is the precondition "this object, whatever changed since": obj's UID only.
func SameObject(obj meta.Object) Precondition {
	return Precondition{UID: obj.GetObjectMeta().UID}
}

// Delete deletes an object (or starts deleting it, while it has finalizers). With a precondition,
// only the object the caller decided on; without one, whatever has the name.
func (c *Client) Delete(ctx context.Context, kind, namespace, name string, pre ...Precondition) error {
	p, err := c.pathFor(ctx, kind, namespace, name)
	if err != nil {
		return err
	}
	q := url.Values{}
	for _, x := range pre {
		if x.UID != "" {
			q.Set("uid", x.UID)
		}
		if x.ResourceVersion != "" {
			q.Set("resourceVersion", x.ResourceVersion)
		}
		if x.ConfirmOff {
			q.Set("confirmOff", "true")
		}
	}
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	return c.do(ctx, http.MethodDelete, p, nil, nil)
}

// Event is one watch event; decode Object with v1.Decode.
type Event struct {
	Type   string          `json:"type"`
	Object json.RawMessage `json:"object"`
}

// Watch streams events for a kind after resourceVersion (from a List). The channel closes when ctx
// ends or the server ends the stream; a 410 error means re-list.
func (c *Client) Watch(ctx context.Context, kind, namespace, resourceVersion string) (<-chan Event, error) {
	p, err := c.pathFor(ctx, kind, namespace, "")
	if err != nil {
		return nil, err
	}
	q := url.Values{"watch": {"true"}}
	if resourceVersion != "" {
		q.Set("resourceVersion", resourceVersion)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+p+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.send(c.http(), req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer func() { _ = resp.Body.Close() }()
		data, _ := io.ReadAll(resp.Body)
		e := &Error{Code: resp.StatusCode}
		_ = json.Unmarshal(data, e)
		c.markProxy(resp, e)
		return nil, e
	}
	ch := make(chan Event)
	go func() {
		defer close(ch)
		defer func() { _ = resp.Body.Close() }()
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		for sc.Scan() {
			var ev Event
			if json.Unmarshal(sc.Bytes(), &ev) != nil {
				return
			}
			select {
			case ch <- ev:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch, nil
}

// Call sends any JSON request (for endpoints outside the object API: /admin/…, /auth/…).
func (c *Client) Call(ctx context.Context, method, path string, in, out any) error {
	return c.do(ctx, method, path, in, out)
}

// judgeUpgrade judges an upgrade's answer (101: an agent's tunnel, an exec stream). It is a
// transport, not state to apply: unstamped, it is handed over unjudged and nothing kept changes
// (a control plane that loses the stamp on a hijacked answer must not cut every tunnel). Stamped,
// it is judged like any answer, and a worker that is held, or an answer of another cluster,
// opens no stream: no work comes through it until that ends (IsHeld).
func (c *Client) judgeUpgrade(resp *http.Response, sent int64, s ControlPlaneSeen, stamped bool) (*http.Response, error) {
	if !stamped {
		return resp, nil
	}
	v := Accept
	if vj, ok := c.ControlPlane.(ControlPlaneVerdicts); ok {
		v = vj.Judged(sent, s, true)
	} else {
		c.ControlPlane.Answer(sent, s)
	}
	if v == Accept || v == NewHistory {
		return resp, nil
	}
	_ = resp.Body.Close()
	return nil, &Error{Code: http.StatusServiceUnavailable, Reason: "Held",
		Message: fmt.Sprintf("%s %s: the control plane's answer is %s for this worker: no stream is opened through it", resp.Request.Method, resp.Request.URL.Path, v)}
}

// IsHeld reports an upgrade refused because the worker is held, or the answer was another
// cluster's, or not yet usable (judgeUpgrade).
func IsHeld(err error) bool { return reasonOf(err) == "Held" }
