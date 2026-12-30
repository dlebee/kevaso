package issuer

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"kevaso.com/core/internal/store"
)

func (e *env) userNamed(t *testing.T, name string) User {
	t.Helper()
	us, err := e.iss.Users(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range us {
		if u.Name == name {
			return u
		}
	}
	t.Fatalf("no user %s in %+v", name, us)
	return User{}
}

func TestLastSeen(t *testing.T) {
	e := setup(t)
	code, _, _ := e.iss.Invite(e.ctx, "bob", nil, 0)
	if u := e.userNamed(t, "bob"); !u.LastSeen.IsZero() {
		t.Fatalf("invited, never signed in, but seen at %v", u.LastSeen)
	}
	start := e.clk.Now()
	tok := e.login(t, e.config(oauth2.AuthStyleInParams), code)
	if u := e.userNamed(t, "bob"); !u.LastSeen.Equal(start) {
		t.Fatalf("after sign-in, seen at %v, want %v", u.LastSeen, start)
	}
	// A refresh inside the hour doesn't write the user again.
	e.clk.Step(20 * time.Minute)
	tok, err := e.refresh(tok.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	var stored User
	if _, err := getJSON(e.ctx, e.iss.Store, store.Key{Kind: KindUser, Name: "bob"}, &stored); err != nil || !stored.LastSeen.Equal(start) {
		t.Fatalf("refresh inside the hour wrote LastSeen %v (%v)", stored.LastSeen, err)
	}
	if u := e.userNamed(t, "bob"); !u.LastSeen.Equal(e.clk.Now()) {
		t.Fatalf("users shows %v, want the session's refresh %v", u.LastSeen, e.clk.Now())
	}
	// Past the hour it does.
	e.clk.Step(50 * time.Minute)
	if _, err := e.refresh(tok.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if u := e.userNamed(t, "bob"); !u.LastSeen.Equal(e.clk.Now()) {
		t.Fatalf("refresh past the hour: seen at %v, want %v", u.LastSeen, e.clk.Now())
	}
	// Re-inviting keeps it: a new code isn't a sign-in.
	seen := e.userNamed(t, "bob").LastSeen
	if _, _, err := e.iss.Invite(e.ctx, "bob", nil, 0); err != nil {
		t.Fatal(err)
	}
	if u := e.userNamed(t, "bob"); !u.LastSeen.Equal(seen) || u.Disabled {
		t.Fatalf("re-invite: %+v", u)
	}
}

func TestEndSignInsReplacesEverything(t *testing.T) {
	e := setup(t)
	code, _, _ := e.iss.Invite(e.ctx, "bob", []string{"team"}, 0)
	tok := e.login(t, e.config(oauth2.AuthStyleInParams), code)
	spare, _, _ := e.iss.Invite(e.ctx, "bob", nil, 0)
	if err := e.iss.EndSignIns(e.ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	fresh, _, err := e.iss.Invite(e.ctx, "bob", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.iss.Verify(e.ctx, tok.AccessToken); err == nil {
		t.Error("old access token works after replace")
	}
	if _, err := e.refresh(tok.RefreshToken); err == nil {
		t.Error("old session refreshes after replace")
	}
	cfg := e.config(oauth2.AuthStyleInParams)
	if resp, _ := e.browse(t, cfg.AuthCodeURL("s", oauth2.S256ChallengeOption(oauth2.GenerateVerifier())), spare); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("older invite after replace: %d", resp.StatusCode)
	}
	tok = e.login(t, cfg, fresh)
	c, err := e.iss.Verify(e.ctx, tok.AccessToken)
	if err != nil || c.User != "bob" || len(c.Groups) != 1 {
		t.Fatalf("new code after replace: %+v, %v", c, err)
	}
}

func TestDeleteRemovesTheUser(t *testing.T) {
	e := setup(t)
	code, _, _ := e.iss.Invite(e.ctx, "bob", nil, 0)
	tok := e.login(t, e.config(oauth2.AuthStyleInParams), code)
	spare, _, _ := e.iss.Invite(e.ctx, "bob", nil, 0)
	_, _, _ = e.iss.Invite(e.ctx, "alice", nil, 0)
	if err := e.iss.Delete(e.ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.iss.Verify(e.ctx, tok.AccessToken); err == nil {
		t.Error("access token works after delete")
	}
	if _, err := e.refresh(tok.RefreshToken); err == nil {
		t.Error("session refreshes after delete")
	}
	cfg := e.config(oauth2.AuthStyleInParams)
	if resp, _ := e.browse(t, cfg.AuthCodeURL("s", oauth2.S256ChallengeOption(oauth2.GenerateVerifier())), spare); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("invite after delete: %d", resp.StatusCode)
	}
	us, _ := e.iss.Users(e.ctx)
	if len(us) != 1 || us[0].Name != "alice" {
		t.Fatalf("users after delete: %+v", us)
	}
	if err := e.iss.Delete(e.ctx, "bob"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleting again: %v", err)
	}
	// The name can be invited again, as a new user.
	code, _, _ = e.iss.Invite(e.ctx, "bob", nil, 0)
	e.login(t, cfg, code)
	if u := e.userNamed(t, "bob"); !u.Created.Equal(e.clk.Now()) {
		t.Fatalf("re-created bob: %+v", u)
	}
}

// Users signed in before LastSeen was kept: their sessions say when they were last there.
func TestLastSeenFromOlderSessions(t *testing.T) {
	e := setup(t)
	code, _, _ := e.iss.Invite(e.ctx, "bob", nil, 0)
	tok := e.login(t, e.config(oauth2.AuthStyleInParams), code)
	e.clk.Step(3 * time.Hour)
	if _, err := e.refresh(tok.RefreshToken); err != nil {
		t.Fatal(err)
	}
	refreshed := e.clk.Now()
	// Forget LastSeen, as a user record from an older kevasod has none.
	key := store.Key{Kind: KindUser, Name: "bob"}
	var u User
	rev, _ := getJSON(e.ctx, e.iss.Store, key, &u)
	u.LastSeen = time.Time{}
	data, _ := json.Marshal(u)
	if _, err := e.iss.Store.Update(e.ctx, key, data, rev); err != nil {
		t.Fatal(err)
	}
	e.clk.Step(time.Hour)
	if got := e.userNamed(t, "bob").LastSeen; !got.Equal(refreshed) {
		t.Fatalf("seen at %v, want the session's last refresh %v", got, refreshed)
	}
}
