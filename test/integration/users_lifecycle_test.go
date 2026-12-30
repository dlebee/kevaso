package integration

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"

	"kevaso.com/core/api/client"
	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
	"kevaso.com/core/internal/invite"
	"kevaso.com/core/internal/login"
	"kevaso.com/core/internal/tokenstore"
	"kevaso.com/core/internal/users"
)

// signIn runs kvo login for code and returns a client with that session.
func (c *cluster) signIn(t *testing.T, code string) *client.Client {
	t.Helper()
	tok, err := login.Login(c.ctx, c.url, c.ca, login.Options{Open: browser(t, code)})
	if err != nil {
		t.Fatal(err)
	}
	st := tokenstore.File{Dir: t.TempDir()}
	if err := login.Save(st, "it", tok); err != nil {
		t.Fatal(err)
	}
	cl, _ := client.NewTLS(c.url, c.ca, nil, nil)
	cl.Token = login.Tokens(c.url, c.ca, st, "it", t.TempDir())
	return cl
}

// The same person invited again, a lost laptop replaced, and someone who left deleted: users list
// shows who signed in when, so the ones to clean up are on top.
func TestUsersReinviteReplaceDeleteAndLastSeen(t *testing.T) {
	c := newCluster(t)
	if err := c.admin.Create(c.ctx, ns("payments")); err != nil {
		t.Fatal(err)
	}
	if err := c.admin.Create(c.ctx, &v1.RoleBinding{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "RoleBinding"},
		ObjectMeta: meta.ObjectMeta{Name: "bob-viewer", Namespace: "payments"}, RoleRef: v1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
		Subjects: []v1.Subject{{Kind: "User", Name: "bob"}}}); err != nil {
		t.Fatal(err)
	}
	laptop := c.signIn(t, c.invite(t, "bob"))
	c.invite(t, "ghost") // invited, never signed in

	var out bytes.Buffer
	if err := users.List(c.ctx, c.admin, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "LAST SEEN") ||
		!strings.HasPrefix(lines[1], "ghost") || !strings.HasSuffix(lines[1], "never") ||
		!strings.HasPrefix(lines[2], "bob") || strings.HasSuffix(lines[2], "never") {
		t.Fatalf("users list:\n%s", out.String())
	}

	// Inviting bob again just gives a second code: the laptop keeps working.
	phone := c.signIn(t, c.invite(t, "bob"))
	for name, cl := range map[string]*client.Client{"laptop": laptop, "phone": phone} {
		if err := cl.Call(c.ctx, http.MethodGet, "/auth/whoami", nil, &struct{}{}); err != nil {
			t.Fatalf("%s after a plain re-invite: %v", name, err)
		}
	}

	// --replace: the laptop is lost. Every session ends; only the new code signs in.
	out.Reset()
	if err := invite.Create(c.ctx, c.admin, c.url, invite.Request{User: "bob", Replace: true}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "only way in") {
		t.Errorf("invite --replace says:\n%s", out.String())
	}
	var ce *client.Error
	for name, cl := range map[string]*client.Client{"laptop": laptop, "phone": phone} {
		if err := cl.Call(c.ctx, http.MethodGet, "/auth/whoami", nil, &struct{}{}); !errors.As(err, &ce) || ce.Code != http.StatusUnauthorized {
			t.Errorf("%s after --replace: %v", name, err)
		}
	}
	code := between(out.String(), "invite code: ", "\n")
	fresh := c.signIn(t, code)
	if err := fresh.Call(c.ctx, http.MethodGet, "/auth/whoami", nil, &struct{}{}); err != nil {
		t.Fatalf("the new code after --replace: %v", err)
	}

	// Only someone allowed to delete users does: bob can't.
	if err := fresh.Call(c.ctx, http.MethodDelete, "/admin/users/ghost", nil, nil); !errors.As(err, &ce) || ce.Code != http.StatusForbidden {
		t.Errorf("bob deleting ghost: %v", err)
	}

	// Deleting bob ends his session, and names the binding that still mentions him.
	out.Reset()
	if err := users.Delete(c.ctx, c.admin, "bob", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "rolebinding payments/bob-viewer") {
		t.Errorf("users delete says:\n%s", out.String())
	}
	if err := fresh.Call(c.ctx, http.MethodGet, "/auth/whoami", nil, &struct{}{}); !errors.As(err, &ce) || ce.Code != http.StatusUnauthorized {
		t.Errorf("bob after delete: %v", err)
	}
	if err := users.Delete(c.ctx, c.admin, "bob", &out); !client.IsNotFound(err) {
		t.Errorf("deleting bob twice: %v", err)
	}
	out.Reset()
	if err := users.List(c.ctx, c.admin, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "bob") || !strings.Contains(out.String(), "ghost") {
		t.Errorf("users list after delete:\n%s", out.String())
	}
}

func between(s, from, to string) string {
	i := strings.Index(s, from)
	if i < 0 {
		return ""
	}
	s = s[i+len(from):]
	if j := strings.Index(s, to); j >= 0 {
		return s[:j]
	}
	return s
}
