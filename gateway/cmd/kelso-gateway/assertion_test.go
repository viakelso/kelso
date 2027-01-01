package main

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

type assertedToken struct {
	Access    string         `json:"access_token"`
	Session   core.SessionID `json:"kelso_session"`
	Refresh   string         `json:"refresh_token"`
	WorkState string         `json:"kelso_work_state"`
	History   string         `json:"history"`
}

func assertingProduct(t *testing.T) (*product, string, string) {
	t.Helper()
	home, _, _ := newSides(t)
	p := newProduct(t, home)
	if _, err := p.reg.SetCeiling(t.Context(), p.app.ID, func(c *managed.Ceiling) { c.Scopes = managed.Scopes }); err != nil {
		t.Fatal(err)
	}
	a := p.send(p.token("m1"), http.MethodPost, "/v1/managed-workspaces", `{"external_id":"customer"}`)
	a.is(t, "workspace", http.StatusAccepted, "")
	var w struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(a.body, &w); err != nil {
		t.Fatal(err)
	}
	fix := team.New(t, home.db)
	fix.Exec(`UPDATE `+fix.Ident("managed_workspaces")+` SET state = 'active' WHERE workspace_id = $1`, w.ID)
	path := "/v1/managed-workspaces/" + w.ID + "/users/"
	a = p.send(p.token("m1"), http.MethodPut, path+"u1", "")
	a.is(t, "user", http.StatusCreated, "")
	var u struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(a.body, &u); err != nil {
		t.Fatal(err)
	}
	p.send(p.token("m1"), http.MethodPut, path+"u2", "").is(t, "second user", http.StatusCreated, "")
	return p, w.ID, u.ID
}

func (p *product) assertion(wsp, user, kid string, edit map[string]any) string {
	now := time.Now().Unix()
	claims := map[string]any{"iss": string(p.app.ID), "sub": user, "aud": gwOrigin, "wsp": wsp, "scope": "ops:read agents:mint catalog:read approvals:read approvals:wait", "iat": now, "exp": now + 60, "jti": tokenstest.Random()}
	maps.Copy(claims, edit)
	return p.keys[kid].Sign(map[string]any{"typ": tokens.UserAssertionType, "kid": kid}, claims)
}
func (p *product) assertionForm(auth, assertion string) url.Values {
	return url.Values{"grant_type": {tokens.GrantUserAssertion}, "client_assertion_type": {tokens.ClientAssertionType}, "client_assertion": {auth}, "assertion": {assertion}}
}
func (p *product) asserted(wsp, user string) assertedToken {
	p.t.Helper()
	a := p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("a1", nil), p.assertion(wsp, user, "a1", nil)))
	a.is(p.t, "assertion", http.StatusOK, "")
	var out assertedToken
	if err := json.Unmarshal(a.body, &out); err != nil || out.Access == "" || out.Session == "" || out.Refresh != "" || out.WorkState != "" || out.History == "" {
		p.t.Fatalf("assertion response: %d %s", a.code, a.body)
	}
	return out
}
func (p *product) assertedPrincipal(wsp string, token assertedToken) core.Principal {
	p.t.Helper()
	nonce, err := p.tokens.DPoPNonce(p.t.Context(), core.WorkspaceID(wsp))
	if err != nil {
		p.t.Fatal(err)
	}
	path := gwOrigin + "/v1/me"
	pr, err := p.tokens.VerifyAccess(p.t.Context(), core.AccessRequest{Resource: "/v1", Token: token.Access, Scheme: "DPoP", DPoP: p.dpop.proof(p.t, http.MethodGet, path, nonce, token.Access), Method: http.MethodGet, URL: path})
	if err != nil {
		p.t.Fatal(err)
	}
	return pr
}

// A fresh assertion must keep the user's accumulated state, even across a close, and old tokens must stay ended.
func TestAssertionKeepsUnkeyedWorkAndNamesItsUser(t *testing.T) {
	p, wsp, user := assertingProduct(t)
	first := p.asserted(wsp, "u1")
	pr := p.assertedPrincipal(wsp, first)
	if pr.ID != core.PrincipalID(user) || pr.App != string(p.app.ID) || pr.Derived || len(pr.Chain.IDs) != 1 || pr.ActingUser == nil || pr.ActingUser.ExternalID != "u1" || pr.ActingUser.StatedBy != p.app.ID {
		t.Fatalf("wrong principal: %+v", pr)
	}
	fix := team.New(t, p.db)
	fix.Exec(`UPDATE work_sessions SET taint = 'high', conf_max = 'restricted' WHERE workspace_id = $1 AND id = $2`, wsp, string(first.Session))
	form := p.assertionForm(p.auth("a1", nil), p.assertion(wsp, "u1", "a1", nil))
	form.Set("kelso_work", "ignored even when malformed")
	a := p.form(p.dpop, "/oauth2/token", form)
	a.is(t, "ignored work key", http.StatusOK, "")
	var second assertedToken
	if err := json.Unmarshal(a.body, &second); err != nil || second.Session != first.Session || second.WorkState != "" {
		t.Fatalf("new assertion changed work: %s", a.body)
	}
	other := p.asserted(wsp, "u2")
	if other.Session == first.Session {
		t.Fatal("users share work")
	}
	if err := p.tokens.CloseSession(t.Context(), pr, first.Session); err != nil {
		t.Fatal(err)
	}
	next := p.asserted(wsp, "u1")
	if next.Session == first.Session {
		t.Fatal("the closed session reopened")
	}
	if got := fix.Scalar(`SELECT taint || '/' || conf_max FROM work_sessions WHERE workspace_id = $1 AND id = $2`, wsp, string(next.Session)); got != "high/restricted" {
		t.Fatalf("a new assertion washed off %v", got)
	}
	nonce, err := p.tokens.DPoPNonce(t.Context(), core.WorkspaceID(wsp))
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.tokens.VerifyAccess(t.Context(), core.AccessRequest{Resource: "/v1", Token: first.Access, Scheme: "DPoP", DPoP: p.dpop.proof(t, http.MethodGet, gwOrigin+"/v1/me", nonce, first.Access), Method: http.MethodGet, URL: gwOrigin + "/v1/me"})
	var refusal *kelso.Error
	if !errors.As(err, &refusal) || refusal.Code != problem.Unauthenticated || refusal.Detail != "session ended" {
		t.Fatalf("closed session: %v", err)
	}
}

// The replay record is shared across workspaces and gateway instances; two simultaneous redemptions cannot both win.
func TestAssertionReplayAndRefusalOrder(t *testing.T) {
	p, wsp, _ := assertingProduct(t)
	raw := p.assertion(wsp, "u1", "a1", nil)
	request := func() answer { return p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("a1", nil), raw)) }
	answers := make(chan answer, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { answers <- request() })
	}
	wg.Wait()
	close(answers)
	successes, refused := 0, 0
	for a := range answers {
		if a.code == http.StatusOK {
			successes++
		} else if a.code == http.StatusBadRequest && strings.Contains(string(a.body), `"assertion_invalid"`) && strings.Contains(string(a.body), `"detail":"jti"`) {
			refused++
		} else {
			t.Fatalf("replay: %d %s", a.code, a.body)
		}
	}
	if successes != 1 || refused != 1 {
		t.Fatalf("successes %d, refusals %d", successes, refused)
	}
	for name, edit := range map[string]map[string]any{"foreign workspace": {"wsp": string(p.cfg.Workspace), "sub": "missing"}, "missing user": {"sub": "missing"}, "ceiling": {"scope": "admin:users"}} {
		a := p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("a1", nil), p.assertion(wsp, "u1", "a1", edit)))
		want := map[string]string{"foreign workspace": "workspace_unknown", "missing user": "user_unknown", "ceiling": "ceiling_denied"}[name]
		a.is(t, name, http.StatusBadRequest, want)
	}
	for _, field := range []string{"scope", "kelso_session", "kelso_session_taint", "kelso_taint_from", "kelso_constraints"} {
		form := p.assertionForm(p.auth("a1", nil), p.assertion(wsp, "u1", "a1", nil))
		form.Set(field, "unexpected")
		p.form(p.dpop, "/oauth2/token", form).is(t, field, http.StatusBadRequest, "invalid_input")
	}
	p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("m1", nil), p.assertion(wsp, "u1", "a1", nil))).is(t, "manage key", http.StatusUnauthorized, "invalid_client")
	if _, err := p.reg.Stop(t.Context(), p.app.ID); err != nil {
		t.Fatal(err)
	}
	p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("a1", nil), p.assertion(wsp, "missing", "a1", nil))).is(t, "stop before user", http.StatusBadRequest, "app_stopped")
}

// Each later assertion for an already counted user renews their place; it never gives a second user a free place.
func TestAssertionCountsUsersBeforeIssuing(t *testing.T) {
	p, wsp, _ := assertingProduct(t)
	if _, err := p.reg.SetCeiling(t.Context(), p.app.ID, func(c *managed.Ceiling) { c.UsersPerHour = 1 }); err != nil {
		t.Fatal(err)
	}
	p.asserted(wsp, "u1")
	p.asserted(wsp, "u1")
	p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("a1", nil), p.assertion(wsp, "u2", "a1", nil))).is(t, "second user", http.StatusTooManyRequests, "app_limit_reached")
	token := p.asserted(wsp, "u1")
	p.assertedPrincipal(wsp, token)
	if _, err := p.reg.RetireKey(t.Context(), p.app.ID, "a1"); err != nil {
		t.Fatal(err)
	}
	nonce, err := p.tokens.DPoPNonce(t.Context(), core.WorkspaceID(wsp))
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.tokens.VerifyAccess(t.Context(), core.AccessRequest{Resource: "/v1", Token: token.Access, Scheme: "DPoP", DPoP: p.dpop.proof(t, http.MethodGet, gwOrigin+"/v1/me", nonce, token.Access), Method: http.MethodGet, URL: gwOrigin + "/v1/me"})
	var refusal *kelso.Error
	if !errors.As(err, &refusal) || refusal.Code != problem.Unauthenticated || refusal.Detail != "revoked" {
		t.Fatalf("retired key: %v", err)
	}
}

// Deriving again from a new assertion must use the same agents' work, without tainting the user's reader session.
func TestAssertionDerivedAgentsShareWork(t *testing.T) {
	p, wsp, _ := assertingProduct(t)
	first := p.asserted(wsp, "u1")
	key := tokenstest.NewES256()
	agent, err := p.tokens.CreateAgent(t.Context(), p.assertedPrincipal(wsp, first), "helper", key.JKT())
	if err != nil {
		t.Fatal(err)
	}
	mint := func(parent assertedToken, session, taint string) (core.TokenResult, error) {
		t.Helper()
		nonce, err := p.tokens.DPoPNonce(t.Context(), core.WorkspaceID(wsp))
		if err != nil {
			t.Fatal(err)
		}
		endpoint := gwOrigin + "/oauth2/token"
		out, err := p.tokens.Token(t.Context(), p.cfg.Workspace, core.TokenRequest{GrantType: tokens.GrantTokenExchange, ClientID: string(p.app.ID), ClientAssertionType: tokens.ClientAssertionType, ClientAssertion: p.auth("a1", nil),
			SubjectToken: parent.Access, SubjectTokenType: tokens.TokenTypeAccess, ActorToken: key.ActorToken(string(agent.ID), endpoint, time.Now(), time.Minute), ActorTokenType: tokens.TokenTypeJWT,
			Resource: gwOrigin + "/v1", KelsoSession: session, KelsoSessionTaint: taint, Scope: core.ScopeOpsRead, DPoP: p.dpop.proof(t, http.MethodPost, endpoint, nonce, parent.Access), Method: http.MethodPost, URL: endpoint})
		return out, err
	}
	for _, session := range []string{"new", string(first.Session)} {
		if _, err := mint(first, session, ""); kelso.CodeOf(err) != problem.InsufficientScope {
			t.Fatalf("session selection: %v", err)
		}
	}
	one, err := mint(first, "child", "base")
	if err != nil {
		t.Fatal(err)
	}
	if got := team.New(t, p.db).Scalar(`SELECT taint FROM work_sessions WHERE workspace_id = $1 AND id = $2`, wsp, string(one.Session)); got != "base" {
		t.Fatalf("stated child taint: %v", got)
	}
	nonce, err := p.tokens.DPoPNonce(t.Context(), core.WorkspaceID(wsp))
	if err != nil {
		t.Fatal(err)
	}
	endpoint := gwOrigin + "/oauth2/token"
	refreshed, err := p.tokens.Token(t.Context(), p.cfg.Workspace, core.TokenRequest{GrantType: tokens.GrantRefreshToken, ClientID: string(p.app.ID), RefreshToken: one.RefreshToken,
		DPoP: key.Proof(http.MethodPost, endpoint, tokenstest.ProofOpts{Nonce: nonce}), Method: http.MethodPost, URL: endpoint})
	if err != nil || refreshed.Session != one.Session {
		t.Fatalf("the agent cannot renew in its work: %v", err)
	}
	if one.Session == first.Session {
		t.Fatal("the agent writes in the reader session")
	}
	fix := team.New(t, p.db)
	fix.Exec(`UPDATE work_sessions SET taint = 'high', conf_max = 'private' WHERE workspace_id = $1 AND id = $2`, wsp, string(one.Session))
	two, err := mint(p.asserted(wsp, "u1"), "child", "")
	if err != nil {
		t.Fatal(err)
	}
	if two.Session != one.Session {
		t.Fatal("deriving again started clean work")
	}
	if got := fix.Scalar(`SELECT taint || '/' || conf_max FROM work_sessions WHERE workspace_id = $1 AND id = $2`, wsp, string(two.Session)); got != "high/private" {
		t.Fatalf("the agent lost state: %v", got)
	}
	if got := fix.Scalar(`SELECT taint FROM work_sessions WHERE workspace_id = $1 AND id = $2`, wsp, string(first.Session)); got != "none" {
		t.Fatalf("the agent tainted its reader: %v", got)
	}
	if _, err := p.reg.SetCeiling(t.Context(), p.app.ID, func(c *managed.Ceiling) { c.MintTaintFloor = core.TaintHigh }); err != nil {
		t.Fatal(err)
	}
	fix.Exec(`UPDATE work_sessions SET taint = 'none' WHERE workspace_id = $1 AND id = $2`, wsp, string(one.Session))
	three, err := mint(p.asserted(wsp, "u1"), "child", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := fix.Scalar(`SELECT taint FROM work_sessions WHERE workspace_id = $1 AND id = $2`, wsp, string(three.Session)); got != "high" {
		t.Fatalf("the current floor wasn't enforced: %v", got)
	}
}

// Removal ends old assertions' access. Reusing the external name creates a new user and new work, never the old identity.
func TestAssertionRemovedUserCannotReturnUnderTheSameName(t *testing.T) {
	p, wsp, user := assertingProduct(t)
	old := p.asserted(wsp, "u1")
	path := "/v1/managed-workspaces/" + wsp + "/users/u1"
	p.send(p.token("m1"), http.MethodDelete, path, "").is(t, "remove", http.StatusOK, "")
	p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("a1", nil), p.assertion(wsp, "u1", "a1", nil))).is(t, "removed", http.StatusBadRequest, "user_unknown")
	p.send(p.token("m1"), http.MethodPut, path, "").is(t, "new user", http.StatusCreated, "")
	next := p.asserted(wsp, "u1")
	pr := p.assertedPrincipal(wsp, next)
	if string(pr.ID) == user || next.Session == old.Session {
		t.Fatal("a removed identity or its work came back")
	}
}

// A valid pair using different act keys must spend neither, and must take no hourly user place.
func TestAssertionDifferentKeysSpendNothing(t *testing.T) {
	p, wsp, _ := assertingProduct(t)
	p.keys["a2"] = tokenstest.NewEd25519()
	public := p.keys["a2"].JWK()
	public["kid"] = "a2"
	raw, err := json.Marshal(map[string]any{"keys": []any{public}})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := tokens.ParseClientJWKS(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.reg.AddKey(t.Context(), p.app.ID, managed.SetAct, keys); err != nil {
		t.Fatal(err)
	}
	auth, assertion := p.auth("a1", nil), p.assertion(wsp, "u1", "a2", nil)
	p.form(p.dpop, "/oauth2/token", p.assertionForm(auth, assertion)).is(t, "different keys", http.StatusBadRequest, "keys_differ")
	fix := team.New(t, p.db)
	if n := fix.Count(`SELECT count(*) FROM `+fix.Ident("managing_app_counts")+` WHERE app_id = $1 AND limited = 'users'`, string(p.app.ID)); n != 0 {
		t.Fatal("a mismatched pair took a user place")
	}
	p.form(p.dpop, "/oauth2/token", p.assertionForm(auth, p.assertion(wsp, "u1", "a1", nil))).is(t, "authentication still works", http.StatusOK, "")
	p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("a2", nil), assertion)).is(t, "assertion still works", http.StatusOK, "")
}

// Concurrent new assertions must meet in one work session rather than making clean parallel sessions.
func TestAssertionConcurrentTokensShareWork(t *testing.T) {
	p, wsp, _ := assertingProduct(t)
	ready := make(chan struct{})
	sessions := make(chan core.SessionID, 5)
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() { <-ready; sessions <- p.asserted(wsp, "u1").Session })
	}
	close(ready)
	wg.Wait()
	close(sessions)
	var first core.SessionID
	count := 0
	for session := range sessions {
		count++
		if first == "" {
			first = session
		}
		if session != first {
			t.Fatal("simultaneous assertions made different work")
		}
	}
	if count != 5 {
		t.Fatal("an assertion did not return")
	}
}

// A disabled user is refused before a place is counted; enabling them permits a fresh assertion again.
func TestAssertionDisabledUserDoesNotCount(t *testing.T) {
	p, wsp, user := assertingProduct(t)
	fix := team.New(t, p.db)
	fix.Exec(`UPDATE users SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, wsp, user)
	p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("a1", nil), p.assertion(wsp, "u1", "a1", nil))).is(t, "disabled", http.StatusBadRequest, "user_disabled")
	if n := fix.Count(`SELECT count(*) FROM `+fix.Ident("managing_app_counts")+` WHERE app_id = $1 AND limited = 'users'`, string(p.app.ID)); n != 0 {
		t.Fatal("a disabled user took a place")
	}
	fix.Exec(`UPDATE users SET status = 'active' WHERE workspace_id = $1 AND id = $2`, wsp, user)
	p.asserted(wsp, "u1")
}

// A stop refuses a managed user's token temporarily; starting the app must admit that exact token again.
func TestAssertionTokenWorksAgainAfterStop(t *testing.T) {
	p, wsp, _ := assertingProduct(t)
	token := p.asserted(wsp, "u1")
	get := func() answer {
		nonce, err := p.tokens.DPoPNonce(t.Context(), core.WorkspaceID(wsp))
		if err != nil {
			t.Fatal(err)
		}
		req := p.signed(token.Access, http.MethodGet, "/v1/catalog", "")
		req.Header.Set("DPoP", p.dpop.proof(t, http.MethodGet, gwOrigin+"/v1/catalog", nonce, token.Access))
		return p.serve(req)
	}
	get().is(t, "before stop", http.StatusOK, "")
	if _, err := p.reg.Stop(t.Context(), p.app.ID); err != nil {
		t.Fatal(err)
	}
	get().is(t, "stopped", http.StatusForbidden, "app_stopped")
	if _, err := p.reg.Start(t.Context(), p.app.ID); err != nil {
		t.Fatal(err)
	}
	get().is(t, "started", http.StatusOK, "")
}

// A malformed assertion must tell a product that repeating the same request cannot help.
func TestAssertionRefusalsCannotPassUnchanged(t *testing.T) {
	p, wsp, _ := assertingProduct(t)
	a := p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("a1", nil), p.assertion(wsp, "u1", "a1", map[string]any{"aud": "https://wrong.example"})))
	a.is(t, "wrong audience", http.StatusBadRequest, "assertion_invalid")
	var body struct {
		CanPass *bool `json:"can_pass"`
	}
	if err := json.Unmarshal(a.body, &body); err != nil {
		t.Fatal(err)
	}
	if body.CanPass == nil || *body.CanPass {
		t.Fatal("malformed assertion needs explicit can_pass:false")
	}
}

// Changing the live setting governs both previously issued tokens and new assertions, without updating the client mirror.
func TestAssertionAutomationChangesApplyToExistingTokens(t *testing.T) {
	for _, from := range []core.AppAutomation{core.AutomationInteractive, core.AutomationAutomated} {
		t.Run(string(from), func(t *testing.T) {
			p, wsp, _ := assertingProduct(t)
			if _, err := p.reg.SetCeiling(t.Context(), p.app.ID, func(c *managed.Ceiling) { c.Automation = from }); err != nil {
				t.Fatal(err)
			}
			old := p.asserted(wsp, "u1")
			before := p.assertedPrincipal(wsp, old)
			if before.ManagedAutomation != from {
				t.Fatalf("initial setting: %s", before.ManagedAutomation)
			}
			to := core.AutomationInteractive
			if to == from {
				to = core.AutomationAutomated
			}
			if _, err := p.reg.SetCeiling(t.Context(), p.app.ID, func(c *managed.Ceiling) { c.Automation = to }); err != nil {
				t.Fatal(err)
			}
			fresh := p.asserted(wsp, "u1")
			for _, token := range []assertedToken{old, fresh} {
				got := p.assertedPrincipal(wsp, token)
				if got.ManagedAutomation != to {
					t.Errorf("live setting: %s, want %s", got.ManagedAutomation, to)
				}
				if core.InteractiveApp(t.Context(), got, nil) != (to == core.AutomationInteractive) {
					t.Errorf("session selection did not follow live setting %s", to)
				}
			}
			refreshed, err := p.tokens.Current(t.Context(), before)
			if err != nil {
				t.Fatal(err)
			}
			if refreshed.ManagedAutomation != to {
				t.Errorf("open reader setting: %s, want %s", refreshed.ManagedAutomation, to)
			}
		})
	}
}

// Managed reads must use the authenticated workspace and user, rather than the gateway's home workspace or the
// ordinary app-consent registry. These are HTTP requests with real assertion tokens and live checks.
func TestManagedUserReadsOwnAccountAndIdentity(t *testing.T) {
	p, wsp, user := assertingProduct(t)
	own := storetest.AddConnection(t, p.db, wsp, "own", user)
	other := storetest.AddConnection(t, p.db, wsp, "shared", "")
	home := storetest.AddConnection(t, p.db, string(p.cfg.Workspace), "home", "")
	nonce, err := p.tokens.DPoPNonce(t.Context(), core.WorkspaceID(wsp))
	if err != nil {
		t.Fatal(err)
	}
	send := func(token, method, path, body string) answer {
		r := p.signed(token, method, path, body)
		r.Header.Set("DPoP", p.dpop.proof(t, method, gwOrigin+path, nonce, token))
		return p.serve(r)
	}
	token := p.asserted(wsp, "u1").Access
	a := send(token, http.MethodGet, "/v1/me", "")
	a.is(t, "managed identity", http.StatusOK, "")
	var me struct {
		Principal, Workspace string
		Roles                []string
	}
	if err := json.Unmarshal(a.body, &me); err != nil {
		t.Fatal(err)
	}
	if me.Principal != user || me.Workspace != wsp || len(me.Roles) != 0 {
		t.Errorf("wrong identity: %s", a.body)
	}
	a = send(token, http.MethodGet, "/v1/connections", "")
	a.is(t, "own connections", http.StatusOK, "")
	var list struct{ Items []struct{ ID, Owner string } }
	if err := json.Unmarshal(a.body, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || list.Items[0].ID != own || list.Items[0].Owner != user {
		t.Fatalf("own connections: %s", a.body)
	}
	send(token, http.MethodGet, "/v1/connections/"+own, "").is(t, "own account", http.StatusOK, "")
	for _, id := range []string{other, home} {
		send(token, http.MethodGet, "/v1/connections/"+id, "").is(t, "foreign account", http.StatusNotFound, "not_found")
	}
	second := p.asserted(wsp, "u2").Access
	send(second, http.MethodGet, "/v1/connections/"+own, "").is(t, "another person's account", http.StatusNotFound, "not_found")
	a = p.form(p.dpop, "/oauth2/token", p.assertionForm(p.auth("a1", nil), p.assertion(wsp, "u1", "a1", map[string]any{"scope": "agents:mint"})))
	a.is(t, "narrow assertion", http.StatusOK, "")
	var narrow assertedToken
	if err := json.Unmarshal(a.body, &narrow); err != nil {
		t.Fatal(err)
	}
	send(narrow.Access, http.MethodGet, "/v1/connections", "").is(t, "scope required", http.StatusForbidden, "insufficient_scope")
}
