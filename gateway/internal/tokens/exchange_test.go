package tokens_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// device logs in the owner with a device and returns its tokens, key and principal.
func (e *env) device(scope string) (core.TokenResult, *tokenstest.Key, core.Principal) {
	e.t.Helper()
	k := tokenstest.NewEd25519()
	r := e.login(e.owner, k, scope)
	return r, k, e.mustVerify(r.AccessToken, k)
}

const allScope = "ops:read ops:write catalog:read approvals:wait admin:policy"

func TestTokenExchangeMintsAgentFamily(t *testing.T) {
	e := setup(t)
	org := e.connection("github-org")
	dev, _, dp := e.device(allScope)
	a, ak := e.agent(dp, "review-bot")
	r := e.mustExchange(dev.AccessToken, a, ak, exch{
		constraints: `{"connections":["github-org"],"ops":["github.issue.*","github.pull.get"],"ttl":"1h"}`, session: "new",
	})
	if r.IssuedTokenType != tokens.TokenTypeAccess || r.TokenType != "DPoP" || r.RefreshToken == "" || r.Session == "" {
		t.Fatalf("%+v", r)
	}
	p := e.mustVerify(r.AccessToken, ak)
	want := []core.PrincipalID{core.PrincipalID(e.owner), dp.ID, core.PrincipalID(a.ID)}
	if !slices.Equal(p.Chain.IDs, want) || p.Kind != ids.KindAgent || p.Session != r.Session {
		t.Fatalf("principal %+v", p)
	}
	// Admin scopes don't pass to agents; the rest is inherited.
	if strings.Join(p.Scopes, " ") != "approvals:wait catalog:read ops:read ops:write" {
		t.Fatalf("scopes %v", p.Scopes)
	}
	if !slices.Equal(p.Constraints.Connections, []string{org}) || len(p.Constraints.Ops) != 2 ||
		p.Constraints.TTL <= 59*time.Minute || p.Constraints.TTL > time.Hour {
		t.Fatalf("constraints %+v", p.Constraints)
	}
	if !tokens.OpAllowed(p.Constraints, "github.issue.create", 1) || tokens.OpAllowed(p.Constraints, "github.repo.delete", 1) {
		t.Fatal("op constraints")
	}
	// The token can't outlive the 1 h ceiling, refresh or not.
	e.pass(61 * time.Minute)
	if _, err := e.verify(r.AccessToken, ak, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("after ceiling: %v", err)
	}
	if _, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(ak, core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: r.RefreshToken, ClientID: "kelso-cli"})); oauthCode(err) != "invalid_grant" {
		t.Fatalf("refresh after ceiling: %v", err)
	}
	e.noLeaks()
}

// Delegation at creation: a child never asks for more than its parent chain holds; a grandchild is bounded by the whole
// chain, not just its parent.
func TestTokenExchangeRefusesWider(t *testing.T) {
	e := setup(t)
	dev, _, dp := e.device("ops:read catalog:read")
	a, ak := e.agent(dp, "a")
	for name, x := range map[string]exch{
		"scope":       {scope: "ops:read ops:write"},
		"admin":       {scope: "admin:policy"},
		"constraints": {constraints: `{"bogus":1}`},
	} {
		if _, err := e.exchange(dev.AccessToken, a, ak, x); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The refusal names the scopes the caller's login lacks.
	_, err := e.exchange(dev.AccessToken, a, ak, exch{scope: "ops:read events:read events:watch"})
	var oe *core.OAuthError
	if !errors.As(err, &oe) || oe.Code != "invalid_scope" || oe.Description != "your login has no events:read events:watch" {
		t.Errorf("wider scope: %v", err)
	}
	work := e.connection("work")
	e.connection("private")
	child := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read catalog:read", constraints: `{"connections":["work"],"ttl":"2h"}`})
	cp := e.mustVerify(child.AccessToken, ak)
	g, gk := e.agent(cp, "grandchild")
	for name, x := range map[string]exch{
		"connections": {constraints: `{"connections":["work","private"]}`},
		"ttl":         {constraints: `{"ttl":"3h"}`},
		"scope":       {scope: "ops:write"},
	} {
		_, err := e.exchange(child.AccessToken, g, gk, x)
		if err == nil {
			t.Errorf("grandchild %s: accepted", name)
		}
	}
	ok := e.mustExchange(child.AccessToken, g, gk, exch{scope: "ops:read"})
	gp := e.mustVerify(ok.AccessToken, gk)
	if !slices.Equal(gp.Constraints.Connections, []string{work}) || len(gp.Chain.IDs) != 4 || strings.Join(gp.Scopes, " ") != "ops:read" {
		t.Fatalf("grandchild %+v", gp)
	}
}

// 05 Agent identity: the actor token must be signed with the key registered for the agent, and the agent's parent
// must be in the subject's chain.
func TestTokenExchangeActorChecks(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	if _, err := e.exchange(dev.AccessToken, a, ak, exch{actorKey: tokenstest.NewES256()}); oauthCode(err) != "invalid_request" {
		t.Fatalf("actor key not registered: %v", err)
	}
	// An agent registered under another user's device can't be used under this device.
	bob := e.addUser("bob")
	bk := tokenstest.NewEd25519()
	bdev := e.login(bob, bk, "ops:read")
	bp := e.mustVerify(bdev.AccessToken, bk)
	ba, bak := e.agent(bp, "bob-bot")
	if _, err := e.exchange(dev.AccessToken, ba, bak, exch{}); oauthCode(err) != "invalid_request" {
		t.Fatalf("foreign agent: %v", err)
	}
	// A replayed actor token is refused.
	actor := ak.ActorToken(string(a.ID), issuer+"/oauth2/token", e.clock.Now(), 30*time.Second)
	req := func() core.TokenRequest {
		r := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: dev.AccessToken,
			SubjectTokenType: tokens.TokenTypeAccess, ActorToken: actor, ActorTokenType: tokens.TokenTypeJWT, Resource: issuer + "/v1"})
		r.DPoP = e.proof(dk, r.Method, r.URL, tokenstest.ProofOpts{AccessToken: dev.AccessToken})
		return r
	}
	if _, err := e.svc.Token(e.ctx, e.wsp, req()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Token(e.ctx, e.wsp, req()); oauthCode(err) != "invalid_request" {
		t.Fatalf("replayed actor token: %v", err)
	}
	// Long-lived or wrongly addressed actor tokens are refused.
	for _, tok := range []string{
		ak.ActorToken(string(a.ID), issuer+"/oauth2/token", e.clock.Now(), 5*time.Minute),
		ak.ActorToken(string(a.ID), issuer+"/v1", e.clock.Now(), 30*time.Second),
		ak.ActorToken(string(a.ID), issuer+"/oauth2/token", e.clock.Now().Add(-2*time.Minute), 30*time.Second),
	} {
		r := e.tokenReq(ak, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: dev.AccessToken,
			SubjectTokenType: tokens.TokenTypeAccess, ActorToken: tok, ActorTokenType: tokens.TokenTypeJWT, Resource: issuer + "/v1"})
		if _, err := e.svc.Token(e.ctx, e.wsp, r); oauthCode(err) != "invalid_request" {
			t.Fatalf("bad actor token accepted: %v", err)
		}
	}
	// A deleted agent can't mint, and its families die with it.
	child := e.mustExchange(dev.AccessToken, a, ak, exch{})
	if err := e.svc.DeleteAgent(e.ctx, dp, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(child.AccessToken, ak, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("deleted agent's token: %v", err)
	}
	if _, err := e.exchange(dev.AccessToken, a, ak, exch{}); oauthCode(err) != "invalid_request" {
		t.Fatalf("deleted agent mints: %v", err)
	}
}

// Delegation depth is bounded at creation (05 Act chains, rule 2: depth ≤ 8).
func TestDelegationDepthBounded(t *testing.T) {
	e := setup(t)
	tok, key, p := e.device("ops:read")
	// user + device = 2; six more agents fill the chain to 8.
	for i := 0; i < 6; i++ {
		a, ak := e.agent(p, "d"+string(rune('a'+i)))
		r := e.mustExchange(tok.AccessToken, a, ak, exch{})
		tok, key, p = r, ak, e.mustVerify(r.AccessToken, ak)
	}
	if len(p.Chain.IDs) != tokens.MaxChainLen {
		t.Fatalf("chain %d", len(p.Chain.IDs))
	}
	_ = key
	if _, err := e.svc.CreateAgent(e.ctx, p, "too-deep", tokenstest.NewES256().JKT()); code(err) != problem.InvalidInput {
		t.Fatalf("registering under a full chain: %v", err)
	}
}

// A revoked or expired ancestor any number of levels up revokes the leaf.
func TestAncestorRevocationAndExpiry(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	tok, p := dev, dp
	var keysAt []*tokenstest.Key
	var toks []core.TokenResult
	for i := 0; i < 4; i++ {
		a, ak := e.agent(p, "c"+string(rune('a'+i)))
		r := e.mustExchange(tok.AccessToken, a, ak, exch{})
		tok, p = r, e.mustVerify(r.AccessToken, ak)
		keysAt, toks = append(keysAt, ak), append(toks, r)
	}
	leaf, lk := toks[3], keysAt[3]
	e.mustVerify(leaf.AccessToken, lk)
	// Revoke the second agent: it and everything below are gone; the first agent and the device stay.
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, e.mustVerify(toks[1].AccessToken, keysAt[1]).Family, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(leaf.AccessToken, lk, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("leaf after ancestor revocation: %v", err)
	}
	e.mustVerify(toks[0].AccessToken, keysAt[0])
	e.mustVerify(dev.AccessToken, dk)

	// An ancestor's ceiling ends the subtree: a 1 h agent's child dies with it.
	a, ak := e.agent(dp, "short")
	short := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: `{"ttl":"1h"}`})
	sp := e.mustVerify(short.AccessToken, ak)
	b, bk := e.agent(sp, "below")
	below := e.mustExchange(short.AccessToken, b, bk, exch{})
	e.clock.Advance(50 * time.Minute)
	// Refresh the child: its new token still stops at the ancestor's ceiling.
	r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(bk, core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: below.RefreshToken, ClientID: "kelso-cli"}))
	if err != nil {
		t.Fatal(err)
	}
	if r.ExpiresIn > 10*60 {
		t.Fatalf("refreshed past the ancestor's ceiling: %d", r.ExpiresIn)
	}
	e.clock.Advance(11 * time.Minute)
	if _, err := e.verify(r.AccessToken, bk, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("below an expired ancestor: %v", err)
	}
}

// A DPoP-bound subject token is exchanged only with a proof by its own key, bound to it (ath). A stolen device token
// plus a valid agent key gets nothing: otherwise an agent that saw its device's token could mint itself a family
// narrowed only from the device's rights, escaping its own.
func TestExchangeNeedsTheSubjectKey(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	// The agent's own, narrower family.
	work := e.connection("work")
	own := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: `{"connections":["work"]}`})
	b, bk := e.agent(dp, "b")
	for name, x := range map[string]exch{
		"proof by the agent's key":  {proofKey: ak},
		"proof by the actor's key":  {proofKey: bk},
		"proof by an unrelated key": {proofKey: tokenstest.NewEd25519()},
	} {
		if _, err := e.exchange(dev.AccessToken, b, bk, x); oauthCode(err) != "invalid_dpop_proof" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The subject key's proof must name the subject token (ath), the token endpoint and POST.
	try := func(o tokenstest.ProofOpts, method, url string) error {
		r := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: dev.AccessToken,
			SubjectTokenType: tokens.TokenTypeAccess, ActorTokenType: tokens.TokenTypeJWT, Resource: issuer + "/v1",
			ActorToken: bk.ActorToken(string(b.ID), issuer+"/oauth2/token", e.clock.Now(), 30*time.Second)})
		if method != "" {
			r.DPoP = e.proof(dk, method, url, o)
		}
		_, err := e.svc.Token(e.ctx, e.wsp, r)
		return err
	}
	for name, err := range map[string]error{
		"no ath":       try(tokenstest.ProofOpts{}, "POST", issuer+"/oauth2/token"),
		"ath of other": try(tokenstest.ProofOpts{AccessToken: own.AccessToken}, "POST", issuer+"/oauth2/token"),
		"htu":          try(tokenstest.ProofOpts{AccessToken: dev.AccessToken}, "POST", issuer+"/v1/x"),
		"no proof":     try(tokenstest.ProofOpts{}, "", ""),
	} {
		if oauthCode(err) != "invalid_dpop_proof" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := try(tokenstest.ProofOpts{AccessToken: dev.AccessToken}, "POST", issuer+"/oauth2/token"); err != nil {
		t.Fatalf("the subject key's proof: %v", err)
	}
	// The new family is bound to the actor's key, not the subject's.
	r := e.mustExchange(dev.AccessToken, b, bk, exch{})
	e.mustVerify(r.AccessToken, bk)
	if _, err := e.verify(r.AccessToken, dk, "/v1"); code(err) != problem.InvalidDPoP {
		t.Fatalf("bound to the subject key: %v", err)
	}
	// Chaining from the agent's own token needs the agent's key; the device key doesn't do.
	g, gk := e.agent(e.mustVerify(own.AccessToken, ak), "g")
	if _, err := e.exchange(own.AccessToken, g, gk, exch{proofKey: dk}); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("device key for the agent's token: %v", err)
	}
	gp := e.mustVerify(e.mustExchange(own.AccessToken, g, gk, exch{}).AccessToken, gk)
	if !slices.Equal(gp.Constraints.Connections, []string{work}) {
		t.Fatalf("grandchild escaped its parent's constraints: %v", gp.Constraints.Connections)
	}
}

// Delegation at verification: narrowing the parent later narrows the child at once.
func TestLaterNarrowing(t *testing.T) {
	e := setup(t)
	dev, _, dp := e.device("ops:read catalog:read")
	a, ak := e.agent(dp, "c")
	only := e.connection("agents-only")
	e.connection("work")
	child := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: `{"connections":["agents-only","work"]}`})
	// A family can only narrow.
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, dp.Family, tokens.ConstraintRequest{}, []string{"ops:read", "ops:write"}); code(err) != problem.InsufficientScope {
		t.Fatalf("widening scopes: %v", err)
	}
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, dp.Family, tokens.ConstraintRequest{Connections: []string{"agents-only"}}, []string{"ops:read"}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, dp.Family, tokens.ConstraintRequest{Connections: []string{"agents-only", "work"}}, nil); code(err) != problem.InvalidInput {
		t.Fatalf("widening connections: %v", err)
	}
	p := e.mustVerify(child.AccessToken, ak)
	if !slices.Equal(p.Constraints.Connections, []string{only}) || strings.Join(p.Scopes, " ") != "ops:read" {
		t.Fatalf("after narrowing: %+v %v", p.Constraints, p.Scopes)
	}
	// Narrowing a family to nothing along its chain is refused (revoke instead).
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, p.Family, tokens.ConstraintRequest{Connections: []string{"work"}}, nil); code(err) != problem.InvalidInput {
		t.Fatalf("narrowing to nothing: %v", err)
	}
	// An ancestor narrowed away from a descendant's constraints leaves the descendant nothing: it is refused at
	// verification and at execution, so an empty set never reaches a principal.
	opsChild := e.mustExchange(dev.AccessToken, a, ak, exch{constraints: `{"ops":["github.*"]}`})
	ocp := e.mustVerify(opsChild.AccessToken, ak)
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, dp.Family, tokens.ConstraintRequest{Ops: []string{"slack.*"}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(opsChild.AccessToken, ak, "/v1"); code(err) != problem.Unauthenticated {
		t.Fatalf("empty lineage at verification: %v", err)
	}
	d := core.Descriptor{Connection: core.ConnectionRef{ID: "con_x", Label: "agents-only"}, Op: &core.OpRef{ID: "github.issue.get", Version: 1, Kind: "read"}}
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, ocp.Family, d); code(err) != problem.Unauthenticated {
		t.Fatalf("empty lineage at execution: %v", err)
	}
	// A child that asks for something disjoint from what is left is refused at issuance.
	if _, err := e.exchange(dev.AccessToken, a, ak, exch{constraints: `{"ops":["github.*"]}`}); oauthCode(err) != "invalid_request" {
		t.Fatalf("disjoint child: %v", err)
	}
	e.mustVerify(dev.AccessToken, e.keyOf[dev.AccessToken])
}

// 05 Access levels: top can't be minted for an agent, and a top token never delegates.
func TestTopNeverReachesAnAgent(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	top := e.topToken(k)
	tp := e.mustVerify(top.AccessToken, k)
	if tp.Level != core.LevelTop {
		t.Fatalf("level %s", tp.Level)
	}
	a, ak := e.agent(e.web(e.owner), "would-be-top")
	if _, err := e.exchange(top.AccessToken, a, ak, exch{}); oauthCode(err) != "invalid_grant" {
		t.Fatalf("exchange from top: %v", err)
	}
	// Whatever an agent family asks, it is standard.
	dev, _, dp := e.device("ops:read")
	b, bk := e.agent(dp, "b")
	r := e.mustExchange(dev.AccessToken, b, bk, exch{})
	if p := e.mustVerify(r.AccessToken, bk); p.Level != core.LevelStandard {
		t.Fatalf("agent level %s", p.Level)
	}
}

// 05 Work sessions: users and devices create sessions; agents inherit; joining is allowed only inside the lineage;
// taint never decreases.
func TestWorkSessionRules(t *testing.T) {
	e := setup(t)
	dev, _, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	parent := e.mustExchange(dev.AccessToken, a, ak, exch{session: "new", taint: "base"})
	pp := e.mustVerify(parent.AccessToken, ak)
	ws, err := e.svc.GetSession(e.ctx, pp, pp.Session)
	if err != nil || ws.Taint != core.TaintBase {
		t.Fatalf("session %+v %v", ws, err)
	}
	b, bk := e.agent(pp, "b")
	// An agent subject can't start a clean session.
	if _, err := e.exchange(parent.AccessToken, b, bk, exch{session: "new"}); oauthCode(err) != "invalid_request" || oauthDesc(err) != "session_inherit_required" {
		t.Fatalf("agent new session: %v", err)
	}
	if _, err := e.svc.CreateSession(e.ctx, pp, core.SessionRequest{}); code(err) != problem.SessionInheritRequired {
		t.Fatalf("agent POST /v1/sessions: %v", err)
	}
	// It inherits by default, and may raise the taint, never lower it.
	child := e.mustExchange(parent.AccessToken, b, bk, exch{taint: "high"})
	cp := e.mustVerify(child.AccessToken, bk)
	if cp.Session != pp.Session {
		t.Fatalf("not inherited: %s vs %s", cp.Session, pp.Session)
	}
	if ws, _ := e.svc.GetSession(e.ctx, cp, cp.Session); ws.Taint != core.TaintHigh {
		t.Fatalf("taint %s", ws.Taint)
	}
	c, ck := e.agent(cp, "c")
	e.mustExchange(child.AccessToken, c, ck, exch{taint: "none"})
	if ws, _ := e.svc.GetSession(e.ctx, cp, cp.Session); ws.Taint != core.TaintHigh {
		t.Fatalf("taint lowered to %s", ws.Taint)
	}

	// Another lineage: a second device of the same user with its own session.
	dev2, _, dp2 := e.device("ops:read")
	x, xk := e.agent(dp2, "x")
	other := e.mustExchange(dev2.AccessToken, x, xk, exch{session: "new"})
	op := e.mustVerify(other.AccessToken, xk)
	// The first device can't join the second lineage's session (a join outside the lineage is refused).
	d, dk := e.agent(dp, "d")
	if _, err := e.exchange(dev.AccessToken, d, dk, exch{session: string(op.Session)}); oauthCode(err) != "invalid_request" {
		t.Fatalf("join outside lineage: %v", err)
	}
	// An agent may not even name another session of its own lineage: it must inherit.
	s2, err := e.svc.CreateSession(e.ctx, dp, core.SessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.exchange(parent.AccessToken, c, ck, exch{session: string(s2.ID)}); oauthCode(err) != "invalid_request" {
		t.Fatalf("agent joins a sibling session: %v", err)
	}
	// The device may join a session its own family created.
	j := e.mustExchange(dev.AccessToken, d, dk, exch{session: string(s2.ID)})
	if jp := e.mustVerify(j.AccessToken, dk); jp.Session != s2.ID {
		t.Fatalf("join in lineage: %s", jp.Session)
	}
	// A session the user created in the web UI is in every lineage rooted at the user.
	ws3, err := e.svc.CreateSession(e.ctx, e.web(e.owner), core.SessionRequest{Taint: core.TaintBase, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	y, yk := e.agent(dp2, "y")
	if r, err := e.exchange(dev2.AccessToken, y, yk, exch{session: string(ws3.ID)}); err != nil || r.Session != ws3.ID {
		t.Fatalf("web session join: %v", err)
	}
	// Another user's lineage can't join it.
	bob := e.addUser("bob")
	bk2 := tokenstest.NewEd25519()
	bdev := e.login(bob, bk2, "ops:read")
	bz, bzk := e.agent(e.mustVerify(bdev.AccessToken, bk2), "z")
	if _, err := e.exchange(bdev.AccessToken, bz, bzk, exch{session: string(ws3.ID)}); oauthCode(err) != "invalid_request" {
		t.Fatalf("other user joins: %v", err)
	}
	// Closing the session ends its tokens' use; revoking the creating family closes the sessions it created.
	if err := e.svc.CloseSession(e.ctx, e.web(e.owner), ws3.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, pp.Family, "test"); err != nil {
		t.Fatal(err)
	}
	if ws, err := e.svc.GetSession(e.ctx, e.web(e.owner), pp.Session); err != nil || ws.ClosedAt == nil {
		t.Fatalf("session after creator revocation: %+v %v", ws, err)
	}
}

// Taint without a session to carry it is refused rather than silently dropped.
func TestTaintNeedsSession(t *testing.T) {
	e := setup(t)
	dev, _, dp := e.device("ops:read")
	a, ak := e.agent(dp, "a")
	if _, err := e.exchange(dev.AccessToken, a, ak, exch{taint: "high"}); oauthCode(err) != "invalid_request" {
		t.Fatalf("%v", err)
	}
	if _, err := e.exchange(dev.AccessToken, a, ak, exch{session: "new", taint: "purple"}); oauthCode(err) != "invalid_request" {
		t.Fatalf("%v", err)
	}
}

// resourceExchange exchanges subject for a token for resource without an actor, as `kelso mcp` does: the proof by
// pk with ath over the subject.
func (e *env) resourceExchange(subject string, pk *tokenstest.Key, ath, resource, scope string) (core.TokenResult, error) {
	req := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: subject,
		SubjectTokenType: tokens.TokenTypeAccess, Resource: resource, Scope: scope, ClientID: "kelso-cli"})
	req.DPoP = e.proof(pk, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: ath})
	r, err := e.svc.Token(e.ctx, e.wsp, req)
	if err == nil {
		e.keep(r)
	}
	return r, err
}

// TestResourceExchange (05 Act chains, Resource exchange): a device's /v1 login gets a /mcp token by token exchange
// without an actor. It is the same principal, bound to the same key, a child of the login (revoked with it), and
// holds only the scopes /mcp serves.
func TestResourceExchange(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device(allScope)
	mcp := issuer + "/mcp"
	for name, err := range map[string]error{
		"proof by another key": func() error {
			_, err := e.resourceExchange(dev.AccessToken, tokenstest.NewEd25519(), dev.AccessToken, mcp, "")
			return err
		}(),
		"no ath": func() error { _, err := e.resourceExchange(dev.AccessToken, dk, "", mcp, ""); return err }(),
	} {
		if oauthCode(err) != "invalid_dpop_proof" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, "", ""); oauthCode(err) != "invalid_target" {
		t.Fatalf("no resource: %v", err)
	}
	if _, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/admin", ""); oauthCode(err) != "invalid_target" {
		t.Fatalf("unknown resource: %v", err)
	}
	if _, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, mcp, "admin:policy"); oauthCode(err) != "invalid_scope" {
		t.Fatalf("a scope /mcp doesn't serve: %v", err)
	}
	r, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, mcp, "")
	if err != nil {
		t.Fatal(err)
	}
	if r.TokenType != "DPoP" || r.RefreshToken == "" {
		t.Fatalf("%+v", r)
	}
	p, err := e.verify(r.AccessToken, dk, "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != dp.ID || !slices.Equal(p.Chain.IDs, dp.Chain.IDs) || p.Family == dp.Family ||
		strings.Join(p.Scopes, " ") != "approvals:wait catalog:read ops:read ops:write" {
		t.Fatalf("principal %+v (device %+v)", p, dp)
	}
	if _, err := e.verify(r.AccessToken, dk, "/v1"); err == nil {
		t.Fatal("the /mcp token works at /v1")
	}
	if _, err := e.verify(r.AccessToken, tokenstest.NewEd25519(), "/mcp"); err == nil {
		t.Fatal("bound to no key")
	}
	// It refreshes for /mcp, never for another resource.
	ref := func(resource string) (core.TokenResult, error) {
		return e.svc.Token(e.ctx, e.wsp, e.tokenReq(dk, core.TokenRequest{GrantType: tokens.GrantRefreshToken,
			RefreshToken: r.RefreshToken, ClientID: "kelso-cli", Resource: resource}))
	}
	if _, err := ref(issuer + "/v1"); oauthCode(err) != "invalid_target" {
		t.Fatalf("refresh for /v1: %v", err)
	}
	r2, err := ref(mcp)
	if err != nil {
		t.Fatal(err)
	}
	e.keep(r2)
	// A login that holds the raw scopes keeps them at /mcp, where kelso_http and kelso_graphql need them.
	rawDev, rk, _ := e.device("ops:read catalog:read http:raw graphql:raw admin:policy")
	rr, err := e.resourceExchange(rawDev.AccessToken, rk, rawDev.AccessToken, mcp, "")
	if err != nil {
		t.Fatal(err)
	}
	rp, err := e.verify(rr.AccessToken, rk, "/mcp")
	if err != nil || strings.Join(rp.Scopes, " ") != "catalog:read graphql:raw http:raw ops:read" {
		t.Fatalf("raw login at /mcp: %+v %v", rp, err)
	}
	// Revoking the login revokes the /mcp family below it.
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, dp.Family, "logout"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(r2.AccessToken, dk, "/mcp"); code(err) != problem.Unauthenticated {
		t.Fatalf("after the login was revoked: %v", err)
	}
	// An agent's family stays bound to its resource: it can't move itself to the other one, not even with its own
	// key and ath (05 Resource exchange is for a person whose CLI logged in).
	dev2, _, dp2 := e.device(allScope)
	a, ak := e.agent(dp2, "worker")
	at := e.mustExchange(dev2.AccessToken, a, ak, exch{scope: "ops:read"})
	if _, err := e.resourceExchange(at.AccessToken, ak, at.AccessToken, mcp, ""); oauthCode(err) != "invalid_grant" {
		t.Fatalf("an agent's resource exchange: %v", err)
	}
	e.noLeaks()
}

// refreshAt renews a CLI's or an agent's refresh token and returns its answer.
func (e *env) refreshAt(k *tokenstest.Key, rt string) (core.TokenResult, error) {
	r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: "kelso-cli", RefreshToken: rt}))
	if err == nil {
		e.keep(r)
		e.keyOf[r.AccessToken] = k
	}
	return r, err
}

// A person who uses only `kelso mcp` renews only its token, and stays signed in past 30 days with all that the login has:
// listed, not swept, and signed out like any other device.
func TestExchangedTokenKeepsTheLogin(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	r, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	for range 8 {
		e.pass(5 * 24 * time.Hour)
		if r, err = e.refreshAt(dk, r.RefreshToken); err != nil {
			t.Fatal(err)
		}
		e.usedBefore(dp.Family, 0, daySec)
	}
	p, err := e.verify(r.AccessToken, dk, "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	if dev, err = e.refreshAt(dk, dev.RefreshToken); err != nil {
		t.Fatalf("the login's own refresh token after 40 days: %v", err)
	}
	// What was asked with the login's own token, such as an approval that is still open, goes on too.
	d := core.Descriptor{Connection: core.ConnectionRef{ID: "con_x", Label: "work"}, Op: &core.OpRef{ID: "github.issue.get", Version: 1, Kind: "read"}}
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, dp.Family, d); err != nil {
		t.Fatalf("a request of the login on day 40: %v", err)
	}
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, p.Family, d); err != nil {
		t.Fatalf("a request of the exchanged token on day 40: %v", err)
	}
	if n, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err != nil || n != 0 {
		t.Fatalf("swept %d, %v", n, err)
	}
	list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil || len(list) != 1 {
		t.Fatalf("listed %+v, %v", list, err)
	}
	// Revoking the login ends both.
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, dp.Family, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(r.AccessToken, dk, "/mcp"); err == nil {
		t.Fatal("the exchanged token works below a revoked login")
	}
	if _, err := e.refreshAt(dk, r.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Fatalf("a renewal below a revoked login: %v", err)
	}
}

// A family that a device exchanged and then forgot ends alone, though the login is used: its holder exchanges again.
func TestIdleExchangedTokenEnds(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	r, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	e.pass(31 * 24 * time.Hour)
	e.usedBefore(dp.Family, 0, daySec)
	if _, err := e.refreshAt(dk, r.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Fatalf("after 31 days: %v", err)
	}
	if n, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err != nil || n != 0 {
		t.Fatalf("swept %d, %v", n, err)
	}
	if dev, err = e.refreshAt(dk, dev.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", ""); err != nil {
		t.Fatalf("exchanged again: %v", err)
	}
}

// Narrowing a login that nothing renewed for 40 days reaches the exchanged family that is in use.
func TestNarrowingReachesAnIdleLogin(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read ops:write")
	r, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		e.pass(20 * 24 * time.Hour)
		e.usedBefore(dp.Family, 0, daySec)
		if r, err = e.refreshAt(dk, r.RefreshToken); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, dp.Family, tokens.ConstraintRequest{}, []string{"ops:read"}); err != nil {
		t.Fatal(err)
	}
	p, err := e.verify(r.AccessToken, dk, "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	if p.HasScope("ops:write") || !p.HasScope("ops:read") {
		t.Fatalf("scopes %v", p.Scopes)
	}
}

// An agent's renewals are no use of the login that lent it, and end nothing later: it ends with the login, with what it was
// exchanged from, and without a renewal of its own.
func TestAgentKeepsNoLogin(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	a, ak := e.agent(dp, "review-bot")
	agent := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"})
	r, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	e.keyOf[r.AccessToken] = dk
	b, bk := e.agent(dp, "mcp-bot")
	below := e.mustExchange(r.AccessToken, b, bk, exch{scope: "ops:read"})
	step := func(name string, k *tokenstest.Key, r *core.TokenResult, ok bool) {
		t.Helper()
		n, err := e.refreshAt(k, r.RefreshToken)
		if ok && err != nil || !ok && oauthCode(err) != "invalid_grant" {
			t.Fatalf("%s: %v", name, err)
		}
		if ok {
			*r = n
		}
	}
	e.pass(20 * 24 * time.Hour)
	step("the login's agent on day 20", ak, &agent, true)
	step("the exchanged token's agent on day 20", bk, &below, true)
	e.usedBefore(dp.Family, 0, daySec)
	e.pass(20 * 24 * time.Hour)
	step("the login's agent on day 40, the login used on day 20", ak, &agent, true)
	step("the exchanged token's agent, that token not renewed for 40 days", bk, &below, false)
	e.pass(12 * 24 * time.Hour)
	step("the login's agent on day 52", ak, &agent, false)
}
