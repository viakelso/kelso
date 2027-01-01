package main

import (
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	contract "viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// product is a managing app of the home workspace's gateway: two manage keys, one act key.
type product struct {
	*side
	reg  *managed.Registry
	app  managed.App
	keys map[string]*tokenstest.Key
	dpop proofKey
}

func newProduct(t *testing.T, home *side) *product {
	t.Helper()
	reg, err := managed.New(managed.Config{Identity: home.idn, Home: home.cfg.Workspace, Connectors: []string{"github"}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	p := &product{side: home, reg: reg, keys: map[string]*tokenstest.Key{}, dpop: newProofKey(t)}
	set := func(kids ...string) tokens.ClientKeys {
		var all []map[string]string
		for _, kid := range kids {
			p.keys[kid] = tokenstest.NewES256()
			j := p.keys[kid].JWK()
			j["kid"] = kid
			all = append(all, j)
		}
		raw, err := json.Marshal(map[string]any{"keys": all})
		if err != nil {
			t.Fatal(err)
		}
		ks, err := tokens.ParseClientJWKS(raw)
		if err != nil {
			t.Fatal(err)
		}
		return ks
	}
	if p.app, err = reg.Add(t.Context(), "Desk", managed.Ceiling{Automation: core.AutomationInteractive, MintTaintFloor: core.TaintNone,
		Steering: "off", Scopes: []string{core.ScopeOpsRead}, Connectors: []string{"github"}, Operations: []string{"github.issue.*"},
		Loosest:      managed.Loosest{Read: core.OutcomeAllow, Write: core.OutcomeAsk, Outward: core.OutcomeAsk, HighRisk: core.OutcomeAsk},
		UsersPerHour: managed.Unlimited, DestructionsPerHour: managed.Unlimited},
		map[managed.Set]tokens.ClientKeys{managed.SetManage: set("m1", "m2"), managed.SetAct: set("a1")}); err != nil {
		t.Fatal(err)
	}
	return p
}

// auth is a client authentication with the key kid; edit changes its claims.
func (p *product) auth(kid string, edit map[string]any) string {
	now := time.Now().Unix()
	c := map[string]any{"iss": string(p.app.ID), "sub": string(p.app.ID), "aud": gwOrigin, "iat": now, "exp": now + 60, "jti": tokenstest.Random()}
	maps.Copy(c, edit)
	return p.keys[kid].Sign(map[string]any{"typ": "JWT", "kid": kid}, c)
}

func (p *product) request(auth string) url.Values {
	return url.Values{"grant_type": {"client_credentials"}, "scope": {core.ScopeWorkspacesManage},
		"client_assertion_type": {tokens.ClientAssertionType}, "client_assertion": {auth}}
}

func (p *product) token(kid string) string {
	p.t.Helper()
	a := p.form(p.dpop, "/oauth2/token", p.request(p.auth(kid, nil)))
	var tr struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		History      string `json:"history"`
	}
	if err := json.Unmarshal(a.body, &tr); err != nil || a.code != http.StatusOK || tr.TokenType != "DPoP" || tr.ExpiresIn != 300 ||
		tr.RefreshToken != "" || tr.History == "" {
		p.t.Fatalf("token: %d %s", a.code, a.body)
	}
	return tr.AccessToken
}

// call sends a request with token and a proof of pk.
func (s *side) call(pk proofKey, token, method, path string, headers ...string) answer {
	s.t.Helper()
	return s.callWith(s, pk, token, method, path, headers...)
}

// callWith is call with a nonce for of's workspace, whose token it is.
func (s *side) callWith(of *side, pk proofKey, token, method, path string, headers ...string) answer {
	s.t.Helper()
	nonce, err := s.tokens.DPoPNonce(s.t.Context(), of.cfg.Workspace)
	if err != nil {
		s.t.Fatal(err)
	}
	r := httptest.NewRequest(method, gwOrigin+path, nil)
	r.Header.Set("Authorization", "DPoP "+token)
	r.Header.Set("DPoP", pk.proof(s.t, method, gwOrigin+r.URL.EscapedPath(), nonce, token))
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	return s.serve(r)
}

const ownKeys = "/v1/managing-app/keys"

func (a answer) is(t *testing.T, what string, code int, problem string) {
	t.Helper()
	if a.code != code || (problem != "" && !strings.Contains(string(a.body), `"`+problem+`"`)) {
		t.Errorf("%s: %d %s, want %d %s", what, a.code, a.body, code, problem)
	}
}

// A managing app's token opens the management routes and no other, and the tokens and sessions of people open none of them.
func TestManagingTokenAndTheOthersKeepApart(t *testing.T) {
	home, other, _ := newSides(t)
	people := map[string]string{}
	pk := newProofKey(t)
	for name, s := range map[string]*side{"home": home, "managed": other} {
		tr, err := redeemCode(t, s.gateway, pk, cliCode(t, s.gateway, pk, s.owner, "/v1"))
		if err != nil {
			t.Fatal(err)
		}
		people[name] = tr.AccessToken
	}
	other.manage()
	p := newProduct(t, home)
	tok := p.token("m1")

	home.call(p.dpop, tok, http.MethodGet, ownKeys).is(t, "its own route", http.StatusOK, "")
	home.call(p.dpop, tok, http.MethodGet, ownKeys, "Kelso-Workspace", string(home.cfg.Workspace)).is(t, "home named", http.StatusOK, "")
	home.call(p.dpop, tok, http.MethodGet, ownKeys, "Kelso-Workspace", string(other.cfg.Workspace)).is(t, "another workspace named", http.StatusForbidden, "workspace_mismatch")
	for _, path := range []string{"/v1/me", "/v1/connections", "/v1/approvals", "/v1/admin/users", "/v1/audit/entries"} {
		home.call(p.dpop, tok, http.MethodGet, path).is(t, path, http.StatusForbidden, "insufficient_scope")
	}
	home.call(newProofKey(t), tok, http.MethodGet, "/v1/me").is(t, "with another key", http.StatusUnauthorized, "unauthenticated")
	if a := home.call(p.dpop, tok, http.MethodPost, "/mcp"); a.code != http.StatusUnauthorized {
		t.Errorf("/mcp: %d %s", a.code, a.body)
	}
	if a := home.form(p.dpop, "/oauth2/token", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {"kelso-cli"},
		"subject_token": {tok}, "subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"}}); a.code != http.StatusBadRequest {
		t.Errorf("exchanged: %d %s", a.code, a.body)
	}

	for name, person := range people {
		s, code, problem := home, http.StatusForbidden, "insufficient_scope"
		if name == "managed" { // as on every route of home alone
			s, code, problem = other, http.StatusUnauthorized, "unauthenticated"
		}
		home.callWith(s, pk, person, http.MethodGet, ownKeys).is(t, name+": a person's token", code, problem)
		home.callWith(s, pk, person, http.MethodDelete, ownKeys+"/m2").is(t, name+": a person's token", code, problem)
	}
	r := httptest.NewRequest(http.MethodGet, gwOrigin+ownKeys, nil)
	r.Header.Set("Cookie", home.cookie())
	browser(r)
	home.serve(r).is(t, "a web session", http.StatusForbidden, "insufficient_scope")
	home.serve(httptest.NewRequest(http.MethodGet, gwOrigin+ownKeys, nil)).is(t, "nobody", http.StatusUnauthorized, "unauthenticated")
	if a, err := p.reg.Get(t.Context(), p.app.ID); err != nil || a.Keys[1].Retired != nil {
		t.Errorf("a key was retired: %+v %v", a.Keys, err)
	}
}

// What the token request refuses, and that a request refused for its nonce, proof or form doesn't use the client
// authentication up.
func TestManagingTokenRequest(t *testing.T) {
	home, _, _ := newSides(t)
	p := newProduct(t, home)
	doc, err := contract.LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	with := func(f url.Values, k, v string) url.Values {
		f.Set(k, v)
		return f
	}
	now := time.Now().Unix()
	for name, f := range map[string]url.Values{
		"the act key":       p.request(p.auth("a1", nil)),
		"just expired":      p.request(p.auth("m1", map[string]any{"iat": now - 60, "exp": now})),
		"another client_id": with(p.request(p.auth("m1", nil)), "client_id", "app_other"),
		"no authentication": with(p.request(""), "client_id", string(p.app.ID)),
	} {
		a := p.form(p.dpop, "/oauth2/token", f)
		a.is(t, name, http.StatusUnauthorized, "invalid_client")
		if err := doc.Managed("token_refusal", a.body); err != nil {
			t.Errorf("%s: %v: %s", name, err, a.body)
		}
	}

	auth := p.auth("m1", nil)
	p.formWith(p.dpop, "/oauth2/token", p.request(auth), "").is(t, "no nonce", http.StatusBadRequest, "use_dpop_nonce")
	r := httptest.NewRequest(http.MethodPost, gwOrigin+"/oauth2/token", strings.NewReader(p.request(auth).Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	home.serve(r).is(t, "no proof", http.StatusUnauthorized, "invalid_dpop_proof")
	p.form(p.dpop, "/oauth2/token", with(p.request(auth), "scope", "workspaces:manage ops:read")).is(t, "more scope", http.StatusBadRequest, "invalid_scope")
	p.form(p.dpop, "/oauth2/token", with(p.request(auth), "scope", "")).is(t, "no scope", http.StatusBadRequest, "invalid_scope")
	p.form(p.dpop, "/oauth2/token", with(p.request(auth), "resource", gwOrigin+"/mcp")).is(t, "for /mcp", http.StatusBadRequest, "invalid_target")
	p.form(p.dpop, "/oauth2/token", p.request(auth)).is(t, "the same one, now good", http.StatusOK, "")
	p.form(p.dpop, "/oauth2/token", p.request(auth)).is(t, "used twice", http.StatusUnauthorized, "invalid_client")

	if _, err := p.reg.Stop(t.Context(), p.app.ID); err != nil {
		t.Fatal(err)
	}
	a := p.form(p.dpop, "/oauth2/token", p.request(p.auth("m1", nil)))
	a.is(t, "stopped", http.StatusBadRequest, "app_stopped")
	if err := doc.Managed("token_refusal", a.body); err != nil {
		t.Errorf("stopped: %v: %s", err, a.body)
	}
}

// A proof is needed for each request, for this token and once. A stop and a retired key count at the next request.
func TestManagingTokenIsCheckedAtEveryRequest(t *testing.T) {
	home, _, _ := newSides(t)
	p := newProduct(t, home)
	one, two := p.token("m1"), p.token("m2")
	nonce, err := home.tokens.DPoPNonce(t.Context(), home.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	send := func(proof string) answer {
		r := httptest.NewRequest(http.MethodGet, gwOrigin+ownKeys, nil)
		r.Header.Set("Authorization", "DPoP "+one)
		if proof != "" {
			r.Header.Set("DPoP", proof)
		}
		return home.serve(r)
	}
	good := p.dpop.proof(t, http.MethodGet, gwOrigin+ownKeys, nonce, one)
	send(good).is(t, "good", http.StatusOK, "")
	for name, proof := range map[string]string{
		"used twice":      good,
		"none":            "",
		"another key":     newProofKey(t).proof(t, http.MethodGet, gwOrigin+ownKeys, nonce, one),
		"another token":   p.dpop.proof(t, http.MethodGet, gwOrigin+ownKeys, nonce, two),
		"another method":  p.dpop.proof(t, http.MethodDelete, gwOrigin+ownKeys, nonce, one),
		"another address": p.dpop.proof(t, http.MethodGet, gwOrigin+ownKeys+"/m1", nonce, one),
	} {
		send(proof).is(t, name, http.StatusUnauthorized, "unauthenticated")
	}
	if a := send(p.dpop.proof(t, http.MethodGet, gwOrigin+ownKeys, "", one)); a.code != http.StatusUnauthorized || a.header.Get("DPoP-Nonce") == "" {
		t.Errorf("no nonce: %d %v", a.code, a.header)
	}

	if _, err := p.reg.Stop(t.Context(), p.app.ID); err != nil {
		t.Fatal(err)
	}
	home.call(p.dpop, one, http.MethodGet, ownKeys).is(t, "stopped", http.StatusForbidden, "app_stopped")
	if _, err := p.reg.Start(t.Context(), p.app.ID); err != nil {
		t.Fatal(err)
	}
	home.call(p.dpop, one, http.MethodGet, ownKeys).is(t, "started again", http.StatusOK, "")

	// The app retires its keys itself: another set's, one twice, one it doesn't have, and at last the one it calls with.
	for _, kid := range []string{"a1", "a1", "m1"} {
		a := home.call(p.dpop, one, http.MethodDelete, ownKeys+"/"+kid)
		a.is(t, "retire "+kid, http.StatusOK, "retired_at")
		if kid == "a1" {
			home.call(p.dpop, one, http.MethodDelete, ownKeys+"/nope").is(t, "an unknown key", http.StatusNotFound, "not_found")
		}
	}
	home.call(p.dpop, one, http.MethodGet, ownKeys).is(t, "its key is retired", http.StatusUnauthorized, "unauthenticated")
	p.form(p.dpop, "/oauth2/token", p.request(p.auth("m1", nil))).is(t, "a retired key", http.StatusUnauthorized, "invalid_client")
	a := home.call(p.dpop, two, http.MethodGet, ownKeys)
	var keys struct {
		Items []struct {
			Kid     string     `json:"kid"`
			Set     string     `json:"set"`
			Retired *time.Time `json:"retired_at"`
		} `json:"items"`
	}
	if err := json.Unmarshal(a.body, &keys); err != nil || a.code != http.StatusOK || len(keys.Items) != 3 {
		t.Fatalf("keys: %d %s", a.code, a.body)
	}
	for _, k := range keys.Items {
		if (k.Retired == nil) != (k.Kid == "m2") || (k.Set == "act") != (k.Kid == "a1") {
			t.Errorf("%+v", k)
		}
	}

	// Without the identity side nothing is answered.
	fix := team.New(t, home.db)
	fix.Exec(`ALTER TABLE ` + fix.Ident("managing_app_keys") + ` RENAME TO gone`)
	home.call(p.dpop, two, http.MethodGet, ownKeys).is(t, "the check can't be made", http.StatusServiceUnavailable, "check_unavailable")
}

// What an app does is in the log of the home workspace: each token and each key it retired, with the key it used.
func TestManagingTokenIsLogged(t *testing.T) {
	home, _, _ := newSides(t)
	p := newProduct(t, home)
	tok := p.token("m1")
	home.call(p.dpop, tok, http.MethodDelete, ownKeys+"/a1").is(t, "retire", http.StatusOK, "")
	if err := home.authn.DeliverAudit(t.Context()); err != nil {
		t.Fatal(err)
	}
	fix := team.New(t, home.db)
	for event, field := range map[string]string{managed.EventTokenIssued: "kid", managed.EventKeyRetired: "with_kid"} {
		if n := fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = $2 AND entry->>'app' = $3
			AND convert_from(content, 'UTF8')::jsonb @> jsonb_build_object('via', 'app', $4::text, 'm1')`,
			string(home.cfg.Workspace), event, string(p.app.ID), field); n != 1 {
			t.Errorf("%s: %d entries", event, n)
		}
	}
	if n := fix.Count(`SELECT count(*) FROM audit_entries WHERE position($1 in convert_from(content, 'UTF8')) > 0`, tok); n != 0 {
		t.Error("the token is in the log")
	}
}

// A refusal of a proven app is logged as the app's, with its key, and takes from the app's own budget: neither a stranger at
// the same address nor another app loses an entry to it. A token that only names an app counts for nobody.
func TestRefusalsOfAManagingAppAreItsOwn(t *testing.T) {
	home, other, _ := newSides(t)
	p, q := newProduct(t, home), newProduct(t, home)
	tok, second := p.token("m1"), q.token("m2")
	fix := team.New(t, home.db)
	refused := func(app, kid, code string) int {
		return fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = $2
			AND coalesce(entry->>'app', '') = $3 AND coalesce(convert_from(content, 'UTF8')::jsonb->>'kid', '') = $4 AND entry->'refusal'->>'code' = $5`,
			string(home.cfg.Workspace), httpapi.EventRequestRefused, app, kid, code)
	}
	id := string(p.app.ID)
	home.call(p.dpop, tok, http.MethodGet, ownKeys, "Kelso-Workspace", string(other.cfg.Workspace)).is(t, "another workspace named", http.StatusForbidden, "workspace_mismatch")
	if n := refused(id, "m1", "workspace_mismatch"); n != 1 {
		t.Errorf("%d entries of the app for a wrong workspace", n)
	}
	for range httpapi.DefaultRefusalAuditLimit.Burst + 5 {
		home.call(p.dpop, tok, http.MethodGet, "/v1/me").is(t, "a route for people", http.StatusForbidden, "insufficient_scope")
	}
	if n := refused(id, "m1", "insufficient_scope"); n < 1 || n > httpapi.DefaultRefusalAuditLimit.Burst {
		t.Errorf("%d entries of the app for a route that isn't for it", n)
	}
	const op = "/v1/ops/github.repo.get"
	nonce, err := home.tokens.DPoPNonce(t.Context(), home.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, gwOrigin+op, strings.NewReader(`{"input":{}}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "DPoP "+tok)
	r.Header.Set("DPoP", p.dpop.proof(t, http.MethodPost, gwOrigin+op, nonce, tok))
	a := home.serve(r)
	a.is(t, "a call to a service", http.StatusForbidden, "insufficient_scope")
	if !strings.Contains(string(a.body), `"reached_service":"no"`) {
		t.Errorf("a refused call doesn't say that nothing was sent: %s", a.body)
	}
	home.call(q.dpop, second, http.MethodGet, "/v1/me").is(t, "another app", http.StatusForbidden, "insufficient_scope")
	if n := refused(string(q.app.ID), "m2", "insufficient_scope"); n != 1 {
		t.Errorf("%d entries of another app", n)
	}
	before := refused("", "", "unauthenticated")
	home.serve(httptest.NewRequest(http.MethodGet, gwOrigin+ownKeys, nil)).is(t, "a stranger", http.StatusUnauthorized, "unauthenticated")
	stolen := home.call(newProofKey(t), tok, http.MethodGet, ownKeys)
	stolen.is(t, "without the token's key", http.StatusUnauthorized, "unauthenticated")
	if n := refused("", "", "unauthenticated"); n != before+2 {
		t.Errorf("%d entries of strangers, want 2", n-before)
	}
	if n := refused(id, "m1", "unauthenticated"); n != 0 {
		t.Errorf("%d entries name an app that wasn't proven", n)
	}
}

// The name an app gives a user stays in the user's workspace: no refusal and no error writes it into the home workspace's log or into
// the gateway's own, which both outlive that workspace.
func TestNamesOfAnAppsUsersAreInNoLog(t *testing.T) {
	home, other, _ := newSides(t)
	p, fix := newProduct(t, home), team.New(t, home.db)
	wsp, tok, name := string(other.cfg.Workspace), p.token("m1"), "max.mustermann"
	storetest.Manage(t, home.db, wsp, string(p.app.ID))
	path := "/v1/managed-workspaces/" + wsp
	entries := func(logged string) int {
		return fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry->>'event' = $2
			AND convert_from(content, 'UTF8')::jsonb->>'path' = $3`, string(home.cfg.Workspace), httpapi.EventRequestRefused, logged)
	}
	user, query := path+"/users/"+name, "/v1/managed-workspaces?external_id="+name

	home.serve(httptest.NewRequest(http.MethodPut, gwOrigin+user, nil)).is(t, "no token", http.StatusUnauthorized, "unauthenticated")
	home.serve(httptest.NewRequest(http.MethodGet, gwOrigin+query, nil)).is(t, "no token, in the query", http.StatusUnauthorized, "unauthenticated")
	home.serve(httptest.NewRequest(http.MethodPut, gwOrigin+strings.Replace(user, "workspaces", "workspace", 1), nil)).is(t, "misspelled, no token", http.StatusUnauthorized, "unauthenticated")
	bare := p.signed(tok, http.MethodGet, user, "")
	bare.Header.Set("DPoP", p.dpop.proof(t, http.MethodGet, gwOrigin+user, "", tok))
	home.serve(bare).is(t, "no nonce", http.StatusUnauthorized, "use_dpop_nonce")
	home.call(p.dpop, tok, http.MethodGet, user, "Kelso-Workspace", wsp).is(t, "another workspace named", http.StatusForbidden, "workspace_mismatch")
	if _, err := p.reg.Stop(t.Context(), p.app.ID); err != nil {
		t.Fatal(err)
	}
	p.send(tok, http.MethodPut, user, "").is(t, "a stopped app", http.StatusForbidden, "app_stopped")
	if _, err := p.reg.Start(t.Context(), p.app.ID); err != nil {
		t.Fatal(err)
	}
	fix.Exec(`ALTER TABLE users RENAME TO gone`)
	p.send(tok, http.MethodPut, user, "").is(t, "an internal error", http.StatusInternalServerError, "internal")
	fix.Exec(`ALTER TABLE gone RENAME TO users`)
	if err := home.authn.DeliverAudit(t.Context()); err != nil {
		t.Fatal(err)
	}

	if n := entries(path + "/users/{external_id}"); n < 3 {
		t.Errorf("%d refusals in the log under the route's pattern", n)
	}
	if n := entries("/v1/…"); n != 1 {
		t.Errorf("%d refusals in the log for the misspelled one", n)
	}
	if n := entries("/v1/managed-workspaces"); n != 1 {
		t.Errorf("%d refusals in the log for the one with a query", n)
	}
	if n := fix.Count(`SELECT count(*) FROM audit_entries WHERE position($1 in entry::text || convert_from(content, 'UTF8')) > 0`, name); n != 0 {
		t.Errorf("the name is in %d entries", n)
	}
	out := home.logged.String()
	if !strings.Contains(out, path+"/users/{external_id}") {
		t.Errorf("the internal error isn't in the gateway's log: %s", out)
	}
	if strings.Contains(out, name) {
		t.Errorf("the name is in the gateway's log: %s", out)
	}
}
