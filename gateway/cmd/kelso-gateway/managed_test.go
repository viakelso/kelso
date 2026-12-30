package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/openapi"
	contract "viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/apitest"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// wayOut says when a request that was admitted asks the live check again.
type wayOut int

const (
	once    wayOut = iota // never: what it answers or changes is done at once
	waits                 // whenever something is there to answer, and at least every 15 seconds
	service               // it uses a service or gives out what came from one, which may take longer
)

// waysOut has a row for every operation that a token of a managed workspace reaches, so a new one is thought about here.
var waysOut = map[string]wayOut{
	"listTokenFamilies": once, "revokeTokenFamily": once, "listAgents": once, "createAgent": once, "deleteAgent": once,
	"createSession": once, "getSession": once, "closeSession": once, "getCatalog": once,
	"callOp": service, "callHTTP": service, "callGraphQL": service, "listMCPTools": service, "callMCPTool": service, "callOpAny": service,
	"getIdempotencyKey": once, "requestContentRelease": once,
	"listApprovals": once, "getApproval": once, "waitApproval": waits, "cancelApproval": once,
	"listWatchKinds": once, "listWatches": once, "createWatch": once, "getWatch": once, "updateWatch": once, "deleteWatch": once,
	"pauseWatch": once, "resumeWatch": once,
	"listSubscriptions": once, "createSubscription": once, "getSubscription": once, "updateSubscription": once, "deleteSubscription": once,
	"listSubscriptionEvents": waits, "ackSubscription": once, "streamSubscription": waits, "listDeadLetters": once,
	"fetchFile": service, "createStage": service,
}

// manage lets a managing app run the second workspace, whose tokens so far count as issued with the app's key act-1. The
// first workspace's gateway serves them.
func (s *side) manage() (*managed.Registry, managed.App) {
	t := s.t
	t.Helper()
	reg, err := managed.New(managed.Config{Identity: s.idn, Home: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), Connectors: []string{"github"}})
	if err != nil {
		t.Fatal(err)
	}
	j := newProofKey(t).jwk()
	j["kid"] = "act-1"
	raw, err := json.Marshal(map[string]any{"keys": []any{j}})
	if err != nil {
		t.Fatal(err)
	}
	act, err := tokens.ParseClientJWKS(raw)
	if err != nil {
		t.Fatal(err)
	}
	app, err := reg.Add(t.Context(), "Board", managed.Ceiling{Automation: core.AutomationInteractive, MintTaintFloor: core.TaintNone,
		Steering: "off", Scopes: []string{core.ScopeOpsRead}, Connectors: []string{"github"}, Operations: []string{"github.issue.*"},
		Loosest:      managed.Loosest{Read: core.OutcomeAllow, Write: core.OutcomeAllow, Outward: core.OutcomeAsk, HighRisk: core.OutcomeAsk},
		UsersPerHour: managed.Unlimited, DestructionsPerHour: managed.Unlimited}, map[managed.Set]tokens.ClientKeys{managed.SetAct: act})
	if err != nil {
		t.Fatal(err)
	}
	storetest.Manage(t, s.db, string(s.cfg.Workspace), string(app.ID))
	storetest.SetFamilyKey(t, s.db, string(s.cfg.Workspace), "act-1")
	return reg, app
}

// Every operation a token of a managed workspace reaches refuses it, in the contract's form, when the app was stopped, the
// workspace isn't in use, a side can't be trusted or the key was retired. After the start each answers as before.
func TestEveryWayOutAsksTheLiveCheck(t *testing.T) {
	home, other, _ := newSides(t)
	pk := newProofKey(t)
	tr, err := redeemCode(t, other.gateway, pk, cliCode(t, other.gateway, pk, other.owner, "/v1"))
	if err != nil {
		t.Fatal(err)
	}
	reg, app := other.manage()
	doc, err := contract.LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := home.tokens.DPoPNonce(t.Context(), other.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(op apitest.Op) answer {
		r := op.Request(t, gwOrigin)
		r.Header.Set("Authorization", "DPoP "+tr.AccessToken)
		r.Header.Set("DPoP", pk.proof(t, r.Method, gwOrigin+r.URL.EscapedPath(), nonce, tr.AccessToken))
		return home.serve(r)
	}
	var ops []apitest.Op
	seen := 0
	for _, op := range apitest.Operations(t) {
		if !op.NeedsCaller() || op.Workspace != openapi.WorkspaceAny {
			continue
		}
		if _, ok := waysOut[op.ID]; !ok {
			t.Errorf("%s has no row in waysOut", op.ID)
		} else {
			seen++
		}
		ops = append(ops, op)
	}
	if seen != len(waysOut) {
		t.Errorf("%d rows of waysOut, %d operations", len(waysOut), seen)
	}
	refresh := func() answer {
		return home.formWith(pk, "/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {"kelso-cli"}, "refresh_token": {tr.RefreshToken}}, nonce)
	}
	refused := func(when string, code int, name string, oauthCode int, oauthErr string) {
		t.Helper()
		for _, op := range ops {
			a := serve(op)
			if a.code != code || a.problem() != name {
				t.Errorf("%s, %s: %d %s", when, op.ID, a.code, a.body)
			} else if err := doc.Managed("refusal", a.body); err != nil {
				t.Errorf("%s, %s: %v", when, op.ID, err)
			}
			if later := a.header.Get("Retry-After") != ""; later != (code == http.StatusServiceUnavailable) {
				t.Errorf("%s, %s: Retry-After %q", when, op.ID, a.header.Get("Retry-After"))
			}
		}
		a := refresh()
		var got struct{ Error, Code string }
		_ = json.Unmarshal(a.body, &got)
		if name == "unauthenticated" { // a revoked token has no cause of its own
			name = ""
		}
		if a.code != oauthCode || got.Error != oauthErr || got.Code != name {
			t.Errorf("%s, refresh: %d %s", when, a.code, a.body)
		} else if err := doc.Managed("token_refusal", a.body); err != nil {
			t.Errorf("%s, refresh: %v", when, err)
		}
		if later := a.header.Get("Retry-After") != ""; later != (oauthCode == http.StatusServiceUnavailable) {
			t.Errorf("%s, refresh: Retry-After %q", when, a.header.Get("Retry-After"))
		}
	}
	own := map[string]answer{}
	for _, op := range ops {
		if own[op.ID] = serve(op); own[op.ID].code == http.StatusUnauthorized {
			t.Fatalf("%s before: %s", op.ID, own[op.ID].body)
		}
	}

	if _, err := reg.Stop(t.Context(), app.ID); err != nil {
		t.Fatal(err)
	}
	refused("stopped", http.StatusForbidden, "app_stopped", http.StatusBadRequest, "unauthorized_client")
	if _, err := reg.Start(t.Context(), app.ID); err != nil {
		t.Fatal(err)
	}
	wsp := string(other.cfg.Workspace)
	storetest.SetManaged(t, other.db, wsp, `suspended_by_app = true`)
	refused("suspended", http.StatusForbidden, "workspace_suspended", http.StatusBadRequest, "unauthorized_client")
	storetest.SetManaged(t, other.db, wsp, `suspended_by_app = false`)
	for _, identity := range []bool{true, false} {
		undo := storetest.LoseManager(t, other.db, wsp, identity)
		refused("one side lost it", http.StatusServiceUnavailable, "check_unavailable", http.StatusServiceUnavailable, "temporarily_unavailable")
		undo()
	}
	for _, op := range ops {
		if a := serve(op); a.code != own[op.ID].code || a.problem() != own[op.ID].problem() {
			t.Errorf("%s after: %d %s, before: %d %s", op.ID, a.code, a.body, own[op.ID].code, own[op.ID].body)
		}
	}
	if _, err := reg.RetireKey(t.Context(), app.ID, "act-1"); err != nil {
		t.Fatal(err)
	}
	refused("key retired", http.StatusUnauthorized, "unauthenticated", http.StatusBadRequest, "invalid_grant")
}

// A person removed from a managed workspace is told so with the history the answer was read from: only then may the app
// forget them.
func TestRemovedUserOfAManagedWorkspaceIsUnknown(t *testing.T) {
	home, other, _ := newSides(t)
	pk := newProofKey(t)
	tr, err := redeemCode(t, other.gateway, pk, cliCode(t, other.gateway, pk, other.owner, "/v1"))
	if err != nil {
		t.Fatal(err)
	}
	other.manage()
	team.New(t, other.db).Exec(`UPDATE users SET status = 'deleted' WHERE id = $1`, string(other.ownerID))
	doc, err := contract.LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := home.tokens.DPoPNonce(t.Context(), other.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, gwOrigin+"/v1/approvals", nil)
	r.Header.Set("Authorization", "DPoP "+tr.AccessToken)
	r.Header.Set("DPoP", pk.proof(t, r.Method, gwOrigin+r.URL.EscapedPath(), nonce, tr.AccessToken))
	a := home.serve(r)
	if a.code != http.StatusForbidden || a.problem() != "user_unknown" {
		t.Fatalf("request: %d %s", a.code, a.body)
	}
	if err := doc.Managed("refusal", a.body); err != nil {
		t.Error(err)
	}
	a = home.formWith(pk, "/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {"kelso-cli"}, "refresh_token": {tr.RefreshToken}}, nonce)
	if a.code != http.StatusBadRequest || !strings.Contains(string(a.body), `"code":"user_unknown"`) {
		t.Fatalf("refresh: %d %s", a.code, a.body)
	}
	if err := doc.Managed("token_refusal", a.body); err != nil {
		t.Errorf("%v: %s", err, a.body)
	}
}

// With one side of the database restored alone, a gateway that runs stops serving, and none starts.
func TestHalfRestoredDatabaseIsNotServed(t *testing.T) {
	var f serveFlags
	home, _, _ := newSides(t, func(s *serveFlags) { f = *s })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- home.watchHistory(ctx, 20*time.Millisecond) }()
	select {
	case err := <-ended:
		t.Fatalf("ended without a restore: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	storetest.SetHistory(t, home.db, true, "hst_restored")
	if err := <-ended; !errors.Is(err, managed.ErrHistory) {
		t.Fatalf("while it runs: %v", err)
	}
	g, err := assemble(t.Context(), f, slog.New(slog.DiscardHandler))
	if err == nil {
		g.close()
	}
	if !errors.Is(err, managed.ErrHistory) {
		t.Fatalf("at the start: %v", err)
	}
}
