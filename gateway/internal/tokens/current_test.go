package tokens_test

import (
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// Current refuses a principal for each reason a request with its token would be refused for once its family changed, and
// never answers a scope the token was not issued with.
func TestCurrentFollowsTheFamily(t *testing.T) {
	e := setup(t)
	u, dk := e.addUser("ann", "member"), tokenstest.NewES256()
	dev := e.login(u, dk, "ops:read events:read")
	p := e.mustVerify(dev.AccessToken, dk)
	narrow := p
	narrow.Scopes = []string{"events:read"}
	if now, err := e.svc.Current(e.ctx, narrow); err != nil || !slices.Equal(now.Scopes, narrow.Scopes) || now.ID != p.ID {
		t.Fatalf("live: %+v %v", now, err)
	}
	sess := e.mustVerify(e.withSession(dev, dk).AccessToken, dk)
	if now, err := e.svc.Current(e.ctx, sess); err != nil || now.Session != sess.Session || now.Session == "" {
		t.Fatalf("with a work session: %+v %v", now, err)
	}
	tx := func(fn func(q *store.Queries) error) {
		t.Helper()
		if err := e.st.WithWorkspace(e.ctx, e.wsp, fn); err != nil {
			t.Fatal(err)
		}
	}
	status := func(s string) {
		t.Helper()
		tx(func(q *store.Queries) error {
			_, err := q.TeamSetUserStatus(e.ctx, s, e.clock.Now(), string(e.wsp), string(u))
			return err
		})
	}
	status("disabled")
	if _, err := e.svc.Current(e.ctx, p); code(err) != problem.UserDisabled {
		t.Fatalf("disabled user: %v", err)
	}
	bearer := p
	bearer.DPoP = false
	if _, err := e.svc.Current(e.ctx, bearer); code(err) != problem.Unauthenticated {
		t.Fatalf("disabled user, told to a bearer: %v", err)
	}
	status("active")
	tx(func(q *store.Queries) error {
		now := e.clock.Now()
		_, err := q.CloseWorkSession(e.ctx, &now, string(e.wsp), string(sess.Session))
		return err
	})
	if _, err := e.svc.Current(e.ctx, sess); code(err) != problem.Unauthenticated {
		t.Fatalf("closed work session: %v", err)
	}
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, p.Family, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Current(e.ctx, p); code(err) != problem.Unauthenticated {
		t.Fatalf("revoked: %v", err)
	}
	p.Family = ""
	if _, err := e.svc.Current(e.ctx, p); code(err) != problem.Unauthenticated {
		t.Fatalf("no family: %v", err)
	}
}
