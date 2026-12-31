package tokens_test

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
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
	fresh := e.mustVerify(e.login(u, dk, "ops:read events:read").AccessToken, dk)
	if !fresh.TokenExpiresAt.After(e.clock.Now()) {
		t.Fatalf("the token's expiry: %v", fresh.TokenExpiresAt)
	}
	e.clock.Advance(fresh.TokenExpiresAt.Sub(e.clock.Now()) - time.Second)
	if now, err := e.svc.Current(e.ctx, fresh); err != nil || !now.TokenExpiresAt.Equal(fresh.TokenExpiresAt) {
		t.Fatalf("a second before the token expires: %+v %v", now, err)
	}
	e.clock.Advance(time.Second) // the login behind it is good for weeks
	if _, err := e.svc.Current(e.ctx, fresh); code(err) != problem.Unauthenticated {
		t.Fatalf("expired token: %v", err)
	}
	fresh.TokenExpiresAt = time.Time{}
	if _, err := e.svc.Current(e.ctx, fresh); code(err) != problem.Unauthenticated {
		t.Fatalf("a token without an expiry: %v", err)
	}
	p.Family = ""
	if _, err := e.svc.Current(e.ctx, p); code(err) != problem.Unauthenticated {
		t.Fatalf("no family: %v", err)
	}
}

// A principal names the access it came from: the root family, for the holder's token for another resource, for an agent it
// lent and for what is checked later alike. Another sign-in of the same person is another access.
func TestPrincipalNamesItsAccess(t *testing.T) {
	e := setup(t)
	u, dk := e.addUser("ann", "member"), tokenstest.NewES256()
	dev := e.login(u, dk, "ops:read events:read")
	p := e.mustVerify(dev.AccessToken, dk)
	if p.Access == "" || p.Access != p.Family {
		t.Fatalf("a sign-in: access %q, family %q", p.Access, p.Family)
	}
	r, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	mcp, err := e.verify(r.AccessToken, dk, "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	a, ak := e.agent(p, "helper")
	lent := e.mustVerify(e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"}).AccessToken, ak)
	now, err := e.svc.Current(e.ctx, lent)
	if err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]core.Principal{"for /mcp": mcp, "lent": lent, "checked again": now} {
		if q.Access != p.Access || q.Family == p.Family {
			t.Errorf("%s: access %q, family %q, want access %q", name, q.Access, q.Family, p.Access)
		}
	}
	k2 := tokenstest.NewES256()
	if q := e.mustVerify(e.login(u, k2, "ops:read").AccessToken, k2); q.Access == p.Access {
		t.Error("another sign-in has the same access")
	}
}
