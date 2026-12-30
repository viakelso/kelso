package apps_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

func (e *env) family(id core.FamilyID) store.TokenFamily {
	e.t.Helper()
	var f store.TokenFamily
	e.q(func(q *store.Queries) (err error) {
		f, err = q.GetTokenFamily(e.ctx, string(e.wsp), string(id))
		return err
	})
	return f
}

// exchanged connects an app and exchanges its token for /mcp. It returns both families too.
func (c *client) exchanged() (tok, mcp core.TokenResult, first, second core.FamilyID) {
	c.e.t.Helper()
	tok = c.connect(c.e.owner, "ops:read agents:mint", nil)
	mcp, err := c.other(tok.AccessToken, "")
	if err != nil {
		c.e.t.Fatal(err)
	}
	p, err := c.e.verifyAt(mcp.AccessToken, "/mcp", "/mcp")
	if err != nil {
		c.e.t.Fatal(err)
	}
	return tok, mcp, c.e.mustVerify(tok.AccessToken).Family, p.Family
}

func (e *env) minting() *client {
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
	return e.register(&reg)
}

// An app that only renews the token it exchanged for another resource is in use, and stays connected past the 30 days of its
// first family. The first refresh token, unused for so long, is not kept alive by that.
func TestExchangedTokenKeepsTheAppConnected(t *testing.T) {
	e := setup(t)
	c := e.minting()
	tok, mcp, _, _ := c.exchanged()
	for range 10 {
		e.clock.Advance(5 * 24 * time.Hour)
		mcp = c.mustRefresh(mcp.RefreshToken)
		if _, err := e.verifyAt(mcp.AccessToken, "/mcp", "/mcp"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.refresh(tok.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Fatalf("a refresh token unused for 50 days: %v", err)
	}
	e.clock.Advance(31 * 24 * time.Hour)
	if _, err := c.refresh(mcp.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Fatalf("31 days without a renewal: %v", err)
	}
}

// What was ended on purpose stays ended: a renewal below a revoked family is refused and moves nothing.
func TestRenewalRevivesNoRevokedFamily(t *testing.T) {
	e := setup(t)
	c := e.minting()
	_, mcp, first, _ := c.exchanged()
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, first, "test"); err != nil {
		t.Fatal(err)
	}
	before := e.family(first)
	e.clock.Advance(time.Hour)
	if _, err := c.refresh(mcp.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Fatalf("below a revoked family: %v", err)
	}
	if f := e.family(first); f.RevokedAt == nil || !f.ExpiresAt.Equal(before.ExpiresAt) {
		t.Fatalf("the revoked family changed: %+v", f)
	}
}

// A renewal while another transaction holds the first family counts like any other.
func TestRenewalDuringAHeldParent(t *testing.T) {
	e := setup(t)
	c := e.minting()
	_, mcp, first, _ := c.exchanged()
	e.clock.Advance(29 * 24 * time.Hour)
	e.during(func(q *store.Queries) error {
		return q.LockReaderSession(e.ctx, string(e.wsp), string(first))
	}, func() { mcp = c.mustRefresh(mcp.RefreshToken) })
	e.clock.Advance(2 * 24 * time.Hour)
	mcp = c.mustRefresh(mcp.RefreshToken)
	if _, err := e.verifyAt(mcp.AccessToken, "/mcp", "/mcp"); err != nil {
		t.Fatalf("on day 31: %v", err)
	}
}

// An exchange from the first family holds their work session and then needs that family, for its foreign key. A renewal that
// starts the next session waits for the session, so it must not hold the first family by then.
func TestRenewalAndExchangeDontDeadlock(t *testing.T) {
	e := setup(t)
	c := e.minting()
	tok, mcp, first, _ := c.exchanged()
	session := e.mustVerify(tok.AccessToken).Session
	e.clock.Advance(idle + time.Minute)
	e.overlapping(func(q *store.Queries) error {
		_, err := q.LockWorkSession(e.ctx, string(e.wsp), string(session))
		return err
	}, func(q *store.Queries) error {
		return q.LockReaderSession(e.ctx, string(e.wsp), string(first))
	}, func() { mcp = c.mustRefresh(mcp.RefreshToken) })
	if mcp.Session == session {
		t.Fatal("the renewal didn't start another session")
	}
}

// exchangeFor exchanges the app's token for another resource.
func (c *client) exchangeFor(at, resource, scope string) (core.TokenResult, error) {
	r := c.tokenReq(core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: at,
		SubjectTokenType: tokens.TokenTypeAccess, Resource: issuer + resource, Scope: scope}, false)
	r.DPoP = c.dpop.Proof(r.Method, r.URL, tokenstest.ProofOpts{AccessToken: at, IAT: c.e.clock.Now()})
	res, err := c.e.svc.Token(c.e.ctx, c.e.wsp, r)
	if err == nil {
		c.e.keyOf[res.AccessToken] = c.dpop
	}
	return res, err
}

// month renews rt twice within 32 days, so that every other family runs out.
func (c *client) month(rt string) (r core.TokenResult) {
	c.e.t.Helper()
	for range 2 {
		c.e.clock.Advance(16 * 24 * time.Hour)
		r = c.mustRefresh(rt)
		rt = r.RefreshToken
	}
	return r
}

// An app that let its first refresh token run out goes on with what the exchanged one has. The scopes that only the first
// one had don't come back without the person.
func TestExchangedTokenDoesntGetLostScopesBack(t *testing.T) {
	e := setup(t)
	c := e.minting()
	_, mcp, _, _ := c.exchanged()
	mcp = c.month(mcp.RefreshToken)
	if _, err := c.exchangeFor(mcp.AccessToken, "/v1", "ops:read agents:mint"); oauthCode(err) != "invalid_scope" {
		t.Fatalf("a scope the exchanged token doesn't have: %v", err)
	}
	r, err := c.exchangeFor(mcp.AccessToken, "/v1", "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Scope != "ops:read" {
		t.Fatalf("scopes %q", r.Scope)
	}
	e.mustVerify(r.AccessToken)
}

// An app that exchanges the surviving token again and again reaches the depth limit. The exchange is refused then, with no
// token that doesn't work, and the last one it has goes on.
func TestRepeatedExchangeEndsAtTheDepthLimit(t *testing.T) {
	e := setup(t)
	c := e.minting()
	_, cur, _, _ := c.exchanged()
	at, other := "/mcp", "/v1"
	families := 2
	for ; families < 2*tokens.MaxChainLen; families++ {
		cur = c.month(cur.RefreshToken)
		next, err := c.exchangeFor(cur.AccessToken, other, "")
		if err != nil {
			break
		}
		at, other, cur = other, at, next
		if _, err := e.verifyAt(cur.AccessToken, at, at); err != nil {
			t.Fatalf("family %d was issued and doesn't work: %v", families+1, err)
		}
	}
	if families != tokens.MaxChainLen {
		t.Fatalf("the chain ended at %d families, want %d", families, tokens.MaxChainLen)
	}
	cur = c.month(cur.RefreshToken)
	if _, err := e.verifyAt(cur.AccessToken, at, at); err != nil {
		t.Fatalf("the last token: %v", err)
	}
}
