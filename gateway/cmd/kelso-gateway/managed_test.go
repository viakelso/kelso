package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/problem"
	contract "viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/apitest"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/grant"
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
	"listConnections": once, "getConnection": once, "getMe": once,
	"createSession": once, "getSession": once, "closeSession": once, "getCatalog": once,
	"callOp": service, "callHTTP": service, "callGraphQL": service, "listMCPTools": service, "callMCPTool": service, "callOpAny": service,
	"getIdempotencyKey": once, "requestContentRelease": once,
	"listApprovals": once, "getApproval": once, "waitApproval": waits, "cancelApproval": once,
	"buildClientApprovalStatement": once, "decideApprovalByClient": once,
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
	reg, err := managed.New(managed.Config{Identity: s.idn, Home: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), Connectors: []string{"github"}, Log: slog.New(slog.DiscardHandler)})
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
		Steering: "off", Scopes: []string{core.ScopeOpsRead, core.ScopeEventsRead}, Connectors: []string{"github"}, Operations: []string{"github.issue.*"},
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

// Work that began before a stop isn't taken up after the start, even when both come between two checks: an open stream and a
// long-poll end without what came meanwhile, and a run signs no further grant. What begins after the start works.
func TestAStopEndsWhatIsInHand(t *testing.T) {
	home, other, _ := newSides(t)
	bg, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = home.events.Run(bg) }()
	t.Cleanup(func() { stop(); <-done })
	pk := newProofKey(t)
	tr, err := deviceLogin(t, other, pk)
	if err != nil {
		t.Fatal(err)
	}
	reg, app := other.manage()
	wsp := other.cfg.Workspace
	proof := func(method, path string) string {
		nonce, err := home.tokens.DPoPNonce(t.Context(), wsp)
		if err != nil {
			t.Fatal(err)
		}
		return pk.proof(t, method, gwOrigin+path, nonce, tr.AccessToken)
	}
	request := func(ctx context.Context, method, path, query, body string) *http.Request {
		r := httptest.NewRequestWithContext(ctx, method, gwOrigin+path+query, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "DPoP "+tr.AccessToken)
		r.Header.Set("DPoP", proof(method, path))
		return r
	}
	verify := func() core.Principal {
		t.Helper()
		p, err := home.tokens.VerifyAccess(t.Context(), core.AccessRequest{Token: tr.AccessToken, Scheme: "DPoP",
			DPoP: proof(http.MethodGet, "/v1/me"), Method: http.MethodGet, URL: gwOrigin + "/v1/me", Resource: "/v1"})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	before := verify()
	signer := grantSigner{km: home.keys, home: home.cfg.Workspace, may: home.tokens.MaySign}
	run, err := signer.GrantSigner(t.Context(), wsp, before)
	if err != nil {
		t.Fatal(err)
	}
	own, err := signer.GrantSigner(t.Context(), home.cfg.Workspace, core.Principal{Workspace: home.cfg.Workspace})
	if err != nil {
		t.Fatal(err)
	}
	signs := func(when string, s grant.Signer, want problem.Code) {
		t.Helper()
		if _, err := s.Sign(t.Context(), []byte("grant")); (err == nil) != (want == "") || err != nil && kelso.CodeOf(err) != want {
			t.Errorf("%s: %v, want %q", when, err, want)
		}
	}
	signs("before", run, "")
	if _, err := signer.GrantSigner(t.Context(), home.cfg.Workspace, before); err == nil {
		// The home workspace is asked about nothing, so nobody else's work may pass as its own.
		t.Error("a signer of the home workspace for another one's principal")
	}
	if _, err := signer.GrantSigner(t.Context(), wsp, core.Principal{Workspace: home.cfg.Workspace}); err == nil {
		t.Error("a signer of a managed workspace for another one's principal")
	}

	a := home.serve(request(t.Context(), http.MethodPost, "/v1/subscriptions", "", `{"system_types":["watch.paused"]}`))
	var sub struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(a.body, &sub); err != nil || a.code != http.StatusCreated {
		t.Fatalf("subscription: %d %s", a.code, a.body)
	}
	of := "/v1/subscriptions/" + sub.ID
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second) // less than between two checks
	defer cancel()
	type ended struct {
		what string
		answer
	}
	got := make(chan ended, 2)
	poll, stream := request(ctx, http.MethodGet, of+"/events", "?wait=20", ""), request(ctx, http.MethodGet, of+"/stream", "", "")
	go func() { got <- ended{"long-poll", home.serve(poll)} }()
	go func() { got <- ended{"stream", home.serve(stream)} }()
	time.Sleep(500 * time.Millisecond) // both wait
	if _, err := reg.Stop(t.Context(), app.ID); err != nil {
		t.Fatal(err)
	}
	signs("stopped", run, problem.AppStopped)
	signs("stopped, the home workspace", own, "")
	if _, err := run.Sign(core.WithDestroying(t.Context()), []byte("grant")); err != nil {
		t.Errorf("stopped, an order to destroy a credential: %v", err)
	}
	if _, err := reg.Start(t.Context(), app.ID); err != nil {
		t.Fatal(err)
	}
	id := ids.New(ids.PrefixWatch)
	if err := home.events.System(t.Context(), wsp, core.Audience{Root: before.Root()}, "watch.paused", id, nil); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if e := <-got; strings.Contains(string(e.body), id) || !strings.Contains(string(e.body), `"code":"unauthenticated"`) {
			t.Errorf("%s: %d %s", e.what, e.code, e.body)
		}
	}
	if ctx.Err() != nil {
		t.Error("they ended with the test's own time")
	}
	signs("started again, the run from before", run, problem.Conflict)
	next, err := signer.GrantSigner(t.Context(), wsp, verify())
	if err != nil {
		t.Fatal(err)
	}
	signs("started again, a new run", next, "")
	if a := home.serve(request(t.Context(), http.MethodGet, of+"/events", "", "")); a.code != http.StatusOK || !strings.Contains(string(a.body), id) {
		t.Errorf("a new read: %d %s", a.code, a.body)
	}
	// So does a ceiling lowered meanwhile, for a run in hand, and the same token has less at once.
	if _, err := reg.SetCeiling(t.Context(), app.ID, func(c *managed.Ceiling) { c.Scopes = []string{core.ScopeOpsRead} }); err != nil {
		t.Fatal(err)
	}
	signs("the ceiling lowered", next, problem.Conflict)
	if a := home.serve(request(t.Context(), http.MethodGet, of+"/events", "", "")); a.code != http.StatusForbidden ||
		!strings.Contains(string(a.body), `"code":"ceiling_denied"`) || !strings.Contains(string(a.body), core.ScopeEventsRead) {
		t.Errorf("a read outside the lowered ceiling: %d %s", a.code, a.body)
	}
}

// A stop and a lower ceiling are found by a gateway that nobody tells, once each, and the round cancels the approvals asked
// for before.
func TestAStopIsFoundAndCancelsApprovals(t *testing.T) {
	home, other, _ := newSides(t)
	reg, app := other.manage()
	wsp, fix := other.cfg.Workspace, team.New(t, home.db)
	all := home.backgroundJobs(home.audit)
	job := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == "approvals" })]
	found := func(want bool) {
		t.Helper()
		got, err := job.Find(t.Context(), []core.WorkspaceID{home.cfg.Workspace, wsp})
		if err != nil || len(got) > 1 || slices.Contains(got, wsp) != want {
			t.Fatalf("found %v, %v; want the workspace: %v", got, err, want)
		}
	}
	round := func(open int) {
		t.Helper()
		if _, err := job.Run(t.Context(), wsp); err != nil {
			t.Fatal(err)
		}
		if n := fix.Count(`SELECT count(*) FROM approvals WHERE workspace_id = $1 AND status = 'pending'`, string(wsp)); n != open {
			t.Fatalf("%d approvals wait, want %d", n, open)
		}
	}
	ask := func() {
		st := home.live.Standing(t.Context(), wsp)
		fix.Exec(fmt.Sprintf(`INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, op, tier, dh,
			summary, policy_version, approvers, expires_at, managed_epoch, managed_narrowings) VALUES ('%s', '%s', 'call_a', '%s', '%[3]s', '{%[3]s}', '\x00', 'fam_a',
			'kelso.policy.activate@1', 'op', '\x00', 's', '\x00', '{}', now() + interval '1 hour', %d, %d)`,
			wsp, ids.New(ids.PrefixApproval), other.ownerID, st.Epoch, st.Narrowings))
	}
	found(true) // managed since the gateway started
	found(false)
	ask()
	round(1)
	if _, err := reg.Stop(t.Context(), app.ID); err != nil {
		t.Fatal(err)
	}
	found(true)
	round(0)
	if _, err := reg.Start(t.Context(), app.ID); err != nil {
		t.Fatal(err)
	}
	found(true)
	ask()
	round(1)
	if _, err := reg.SetCeiling(t.Context(), app.ID, func(c *managed.Ceiling) { c.Loosest.Write = core.OutcomeDeny }); err != nil {
		t.Fatal(err)
	}
	found(true)
	round(0)
	found(false)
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

// Every order is signed by one signer, which asks before each: the judge of the call that runs, else whether the access lives.
// What kelso does by itself with a kept item has no access that could end.
func TestTheSignerAsksBeforeEachOrder(t *testing.T) {
	home, _, _ := newSides(t)
	wsp := home.cfg.Workspace
	var lives error
	asked := 0
	signer := grantSigner{km: home.keys, home: wsp, lives: func(context.Context, core.Principal) error { asked++; return lives }}
	s, err := signer.GrantSigner(t.Context(), wsp, core.Principal{Workspace: wsp, Family: "fam_x"})
	if err != nil {
		t.Fatal(err)
	}
	ended, denied := kelso.New(problem.Unauthenticated, "revoked"), kelso.New(problem.PolicyDenied, "")
	judged := func(err error) context.Context {
		return core.WithJudge(t.Context(), core.Judge{May: func(context.Context) error { return err }})
	}
	for _, c := range []struct {
		name  string
		ctx   context.Context
		lives error
		want  problem.Code
		asked int
	}{
		{"it lives", t.Context(), nil, "", 1},
		{"it ended", t.Context(), ended, problem.Unauthenticated, 1},
		{"a call that is judged", judged(nil), ended, "", 0},
		{"a call that is refused", judged(denied), nil, problem.PolicyDenied, 0},
		{"a renewal of the keeper", core.WithRenewal(t.Context()), ended, "", 0},
		{"the end of a kept item", core.WithEnding(t.Context()), ended, "", 0},
		{"an order to destroy a credential", core.WithDestroying(t.Context()), ended, "", 0},
	} {
		asked, lives = 0, c.lives
		if _, err := s.Sign(c.ctx, []byte("grant")); (err == nil) != (c.want == "") || err != nil && kelso.CodeOf(err) != c.want || asked != c.asked {
			t.Errorf("%s: %v, asked %d times", c.name, err, asked)
		}
	}
}

// A running call is asked about its access, not about the session it began in: a renewal may have started the next one.
func TestHowACallerStandsNow(t *testing.T) {
	home, _, _ := newSides(t)
	ctx, wsp := t.Context(), home.cfg.Workspace
	fam, ses, client, now := ids.New(ids.PrefixFamily), ids.New(ids.PrefixSession), "cli", time.Now()
	if err := home.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		root := string(home.ownerID)
		if _, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp), ID: ses, RootPrincipalID: root,
			CreatorFamilyID: &fam, Taint: string(core.TaintNone), ConfMax: "public", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			return err
		}
		_, err := q.InsertTokenFamily(ctx, store.InsertTokenFamilyParams{WorkspaceID: string(wsp), ID: fam, PrincipalID: root,
			RootPrincipalID: &root, Level: "standard", Scopes: []string{core.ScopeOpsRead}, Constraints: []byte(`{}`), Wsid: &ses,
			ClientID: &client})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	c := callersNow{an: home.authn, tok: home.tokens}
	d := core.Descriptor{Workspace: wsp, Op: &core.OpRef{ID: "github.issue.get", Version: 1, Kind: "read"}, Now: now,
		Principal: core.Principal{Workspace: wsp, ID: core.PrincipalID(home.ownerID), Family: core.FamilyID(fam), Scopes: []string{core.ScopeOpsRead, core.ScopeOpsWrite}},
		Session:   core.SessionRef{ID: core.SessionID(ids.New(ids.PrefixSession))}}
	p, err := c.stands(ctx, d)
	if err != nil || slices.Contains(p.Scopes, core.ScopeOpsWrite) {
		t.Errorf("after a renewal: %v, with the scopes %v", err, p.Scopes)
	}
	if err := errors.Join(c.lives(ctx, d.Principal), c.lives(ctx, core.Principal{Workspace: wsp})); err != nil {
		t.Errorf("a living access, and kelso's own work: %v", err)
	}
	if err := home.tokens.RevokeFamily(ctx, wsp, core.FamilyID(fam), "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.stands(ctx, d); kelso.CodeOf(err) != problem.Unauthenticated || kelso.CodeOf(c.lives(ctx, d.Principal)) != problem.Unauthenticated {
		t.Errorf("a revoked access: %v", err)
	}
	web := core.Principal{Workspace: wsp, WebSession: ids.New(ids.PrefixWebSession)}
	if _, err := c.stands(ctx, core.Descriptor{Workspace: wsp, Principal: web}); err == nil || c.lives(ctx, web) == nil {
		t.Error("a web session that isn't there stands")
	}
}

// A check that the database doesn't answer ends by itself: nobody waits for an approved call and could end it. Nothing is signed.
func TestTheSignerDoesNotAskForever(t *testing.T) {
	home, _, _ := newSides(t)
	wsp := home.cfg.Workspace
	signer := grantSigner{km: home.keys, home: wsp, wait: 50 * time.Millisecond}
	s, err := signer.GrantSigner(t.Context(), wsp, core.Principal{Workspace: wsp})
	if err != nil {
		t.Fatal(err)
	}
	judged := core.Judge{May: func(ctx context.Context) error {
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Error("still asking")
		}
		return kelso.New(problem.PolicyDenied, "") // as the policy that can't be read
	}}
	gone, leave := context.WithCancel(t.Context())
	leave()
	for name, ctx := range map[string]context.Context{"no answer": t.Context(), "the client has gone": gone} {
		if sig, err := s.Sign(core.WithJudge(ctx, judged), []byte("grant")); sig != nil || kelso.CodeOf(err) != problem.Transient {
			t.Errorf("%s: %v, signed: %v", name, err, sig != nil)
		}
	}
}
