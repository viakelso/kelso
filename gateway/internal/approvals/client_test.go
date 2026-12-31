package approvals_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
	"viakelso.com/kelso/pkg/evidence"
)

// Client approvals (docs/design/35-client-approvals.md) end to end: a real app registry verifies the app's signed
// decisions, the approval service builds the statement and records the decision.

// clientApp is an app registered with signed_approval_decisions on, and its own token for a person.
type clientApp struct {
	w   *world
	reg *apps.Registry
	app core.App
	key *tokenstest.Key
	kid string
}

// newClientApp registers an app in w whose admin turned the setting on, and points w's service at the registry.
func newClientApp(w *world) *clientApp {
	w.t.Helper()
	reg, err := apps.New(apps.Config{Tx: w.store.WithWorkspace, Audit: w.audit, Clock: w.clock, Issuer: origin})
	if err != nil {
		w.t.Fatal(err)
	}
	key := tokenstest.NewES256()
	jwk := maps.Clone(key.JWK())
	jwk["kid"] = "k1"
	jwks, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
	a, err := reg.Register(apps.WithHost(w.ctx), w.owner, core.AppRegistration{Name: "Board",
		RedirectURIs: []string{"https://board.test/cb"}, JWKS: jwks,
		Grants:         []string{tokens.GrantAuthorizationCode, tokens.GrantRefreshToken},
		Scopes:         []string{core.ScopeOpsWrite, core.ScopeApprovalsDecide, core.ScopeApprovalsReadAll},
		Automation:     core.AutomationInteractive,
		MintTaintFloor: core.TaintBase, SignedApprovalDecisions: true}, nil)
	if err != nil {
		w.t.Fatalf("register: %v", err)
	}
	w.svc = w.service(approvals.Config{Clients: reg})
	return &clientApp{w: w, reg: reg, app: a, key: key, kid: "k1"}
}

// token is the app's own token for user: DPoP-bound, approvals:decide, no agent in between.
func (c *clientApp) token(user core.UserID, roles ...string) core.Principal {
	id := core.PrincipalID(user)
	return core.Principal{Workspace: c.w.wsp, ID: id, Kind: ids.KindUser, Level: core.LevelStandard, Roles: roles,
		Scopes: []string{core.ScopeApprovalsDecide, core.ScopeOpsWrite}, Chain: core.Chain{IDs: []core.PrincipalID{id}},
		App: string(c.app.App), ClientID: c.app.ClientID, DPoP: true, Access: "fam_app", Family: core.FamilyID(ids.New(ids.PrefixFamily))}
}

// inbox is the app's own token for user with approvals:read_all as well: the person's approval surface.
func (c *clientApp) inbox(user core.UserID, roles ...string) core.Principal {
	p := c.token(user, roles...)
	p.Scopes = append(p.Scopes, core.ScopeApprovalsReadAll)
	return p
}

// ask is a call the app's own token for the owner makes: the app's request, which the app reads in full.
func (c *clientApp) ask(body string) call {
	return c.askFor(c.w.ownerID, []string{"owner"}, body)
}

// askFor is a call the app's own token for user makes.
func (c *clientApp) askFor(user core.UserID, roles []string, body string) call {
	x := c.w.comment(body)
	p := c.token(user, roles...)
	p.Scopes = []string{core.ScopeOpsWrite}
	p.Session = core.SessionID(ids.New(ids.PrefixSession))
	x.by, x.session = p, p.Session
	return x
}

// statement builds kelso's statement of id for p.
func (c *clientApp) statement(p core.Principal, id core.ApprovalID) core.ClientStatement {
	c.w.t.Helper()
	st, err := c.w.svc.ClientStatement(c.w.ctx, p, id)
	if err != nil {
		c.w.t.Fatalf("client statement: %v", err)
	}
	if st.Hash != sha256.Sum256(st.Statement) || st.Approval != id {
		c.w.t.Fatalf("statement: %+v", st)
	}
	return st
}

// sign signs a decision of user over st; mod changes its claims.
func (c *clientApp) sign(user core.UserID, st core.ClientStatement, decision string, mod func(map[string]any)) string {
	now := c.w.clock.Now()
	cl := map[string]any{"iss": c.app.ClientID, "aud": origin, "sub": string(user), "aid": string(st.Approval),
		"st_hash": base64.RawURLEncoding.EncodeToString(st.Hash[:]), "decision": decision,
		"amr": []string{"passkey"}, "auth_time": now.Add(-10 * time.Second).Unix(), "iat": now.Unix(),
		"exp": now.Add(time.Minute).Unix(), "jti": tokenstest.Random()}
	if mod != nil {
		mod(cl)
	}
	return c.key.Sign(map[string]any{"typ": tokens.ClientDecisionType, "kid": c.kid}, cl)
}

// decide builds a statement and sends the signed decision as p.
func (c *clientApp) decide(p core.Principal, id core.ApprovalID, decision string, mod func(map[string]any)) (core.Approval, error) {
	c.w.t.Helper()
	st := c.statement(p, id)
	return c.w.svc.ClientDecide(c.w.ctx, p, id, c.sign(core.UserID(p.ID), st, decision, mod))
}

func detailOf(err error) string {
	var ke *kelso.Error
	if errors.As(err, &ke) {
		return ke.Detail
	}
	return ""
}

// A client app approves for the owner: the approval is approved and executes as after a passkey approval, the
// decision is recorded as the owner's through the app, and the audit entry carries the client's evidence.
func TestClientApproves(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("from the board"))
	got, err := c.decide(p, a.ID, "approve", nil)
	if err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("decide: %+v %v", got, err)
	}
	if len(got.Decisions) != 1 || got.Decisions[0].ViaApp != c.app.App || got.Decisions[0].By != core.PrincipalID(w.ownerID) {
		t.Fatalf("decisions: %+v", got.Decisions)
	}
	d := w.decisions(a.ID)
	if len(d) != 1 || d[0].ViaApp == nil || *d[0].ViaApp != string(c.app.App) || len(d[0].StepUp) != 1 ||
		d[0].StepUp[0] != "passkey" || d[0].CredentialID != nil {
		t.Fatalf("row: %+v", d)
	}
	var entry core.AuditEntry
	for _, e := range w.audit.Entries() {
		if e.Event == "approval.decided" && e.Fields["approval"] == string(a.ID) {
			entry = e
		}
	}
	f := entry.Fields
	key, _ := f["client_key"].(map[string]any)
	if f["via"] != "client" || f["app"] != string(c.app.App) || f["client_decision"] == "" || key["kid"] != "k1" ||
		key["jkt"] != c.key.JKT() || mustJSON(key["jwk"]) != mustJSON(c.key.JWK()) || f["auth_time"] == nil || f["decision"] != "approve" {
		t.Fatalf("approval.decided: %+v", f)
	}
	// The entry verifies offline (decision 8): the JWS with the JWK it records, over the statement it records.
	jwk, _ := json.Marshal(key["jwk"])
	if _, err := evidence.VerifyClientDecisionFor(f["client_decision"].(string), jwk, evidence.ClientDecisionWant{
		App: string(c.app.App), Decider: string(w.ownerID), Approval: string(a.ID), Decision: "approve",
		Statement: f["statement"].([]byte), JKT: c.key.JKT(), At: entry.Time}); err != nil {
		t.Fatalf("offline: %v", err)
	}
	if cl, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil || cl.Approval.Status != core.ApprovalExecuting {
		t.Fatalf("claim: %+v %v", cl.Approval, err)
	}
}

// A reject denies the approval and drops its sealed input, as a deny on kelso's page does.
func TestClientRejects(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	a := w.hold(c.ask("no"))
	got, err := c.decide(c.token(w.ownerID, "owner"), a.ID, "reject", func(m map[string]any) {
		m["amr"], m["auth_time"] = []string{"none"}, nil
		delete(m, "auth_time")
	})
	if err != nil || got.Status != core.ApprovalDenied {
		t.Fatalf("reject: %+v %v", got, err)
	}
	w.sealedGone(a.ID)
}

// Every refusal the design lists, each on a fresh approval; none changes the approval.
func TestClientDecisionRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	other := tokenstest.NewES256()
	for name, tc := range map[string]struct {
		run    func(id core.ApprovalID) error
		code   problem.Code
		detail string
	}{
		"forged signature": {func(id core.ApprovalID) error {
			jws := c.sign(w.ownerID, c.statement(p, id), "approve", nil)
			b := []byte(jws)
			b[len(b)-3] ^= 1
			_, err := w.svc.ClientDecide(w.ctx, p, id, string(b))
			return err
		}, problem.ClientDecisionInvalid, "signature"},
		"wrong key": {func(id core.ApprovalID) error {
			st := c.statement(p, id)
			bad := &clientApp{w: w, app: c.app, key: other, kid: "k1"}
			_, err := w.svc.ClientDecide(w.ctx, p, id, bad.sign(w.ownerID, st, "approve", nil))
			return err
		}, problem.ClientDecisionInvalid, "signature"},
		"wrong statement hash": {func(id core.ApprovalID) error {
			st := c.statement(p, id)
			st.Hash = sha256.Sum256([]byte("another statement"))
			_, err := w.svc.ClientDecide(w.ctx, p, id, c.sign(w.ownerID, st, "approve", nil))
			return err
		}, problem.Conflict, ""},
		"another approval's statement": {func(id core.ApprovalID) error {
			b := w.hold(c.ask("another " + string(id)))
			st := c.statement(p, b.ID)
			_, err := w.svc.ClientDecide(w.ctx, p, id, c.sign(w.ownerID, st, "approve", func(m map[string]any) { m["aid"] = string(id) }))
			return err
		}, problem.Conflict, ""},
		"expired": {func(id core.ApprovalID) error {
			_, err := c.decide(p, id, "approve", func(m map[string]any) { m["exp"] = w.clock.Now().Add(-time.Second).Unix() })
			return err
		}, problem.ClientDecisionInvalid, "expired"},
		"stale step-up": {func(id core.ApprovalID) error {
			_, err := c.decide(p, id, "approve", func(m map[string]any) { m["auth_time"] = w.clock.Now().Add(-time.Hour).Unix() })
			return err
		}, problem.ClientDecisionInvalid, "step_up_stale"},
		"not the person the token is for": {func(id core.ApprovalID) error {
			st := c.statement(p, id)
			_, err := w.svc.ClientDecide(w.ctx, p, id, c.sign(w.aliceID, st, "approve", nil))
			return err
		}, problem.ClientDecisionInvalid, "claims"},
	} {
		a := w.hold(c.ask(name))
		err := tc.run(a.ID)
		if code(err) != tc.code || (tc.detail != "" && detailOf(err) != tc.detail) {
			t.Errorf("%s: %v (detail %q)", name, err, detailOf(err))
		}
		if r := w.row(a.ID); r.Status != string(core.ApprovalPending) || len(w.decisions(a.ID)) != 0 {
			t.Errorf("%s: approval changed: %s", name, r.Status)
		}
	}
}

// A decision is used once: the same JWS again is a replay, even for a fresh statement it doesn't name.
func TestClientDecisionReplay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("once"))
	jws := c.sign(w.ownerID, c.statement(p, a.ID), "reject", nil)
	if _, err := w.svc.ClientDecide(w.ctx, p, a.ID, jws); err != nil {
		t.Fatal(err)
	}
	_, err := w.svc.ClientDecide(w.ctx, p, a.ID, jws)
	wantCode(t, err, problem.ApprovalClosed)

	// The same jti on a fresh decision of another approval.
	b := w.hold(c.ask("twice"))
	jti := tokenstest.Random()
	same := func(m map[string]any) { m["jti"] = jti }
	if _, err := c.decide(p, b.ID, "approve", same); err != nil {
		t.Fatal(err)
	}
	d := w.hold(c.ask("thrice"))
	_, err = c.decide(p, d.ID, "approve", same)
	if code(err) != problem.ClientDecisionInvalid || detailOf(err) != approvals.DetailReplayed {
		t.Fatalf("replayed jti: %v", err)
	}
	if r := w.row(d.ID); r.Status != string(core.ApprovalPending) {
		t.Fatalf("status %s", r.Status)
	}
}

// Without the setting (off, or the app disabled) the app decides nothing, and an approval it decided while it had
// the setting no longer counts at execution (08 rule 3).
func TestClientApprovalSettingOff(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("before"))
	if _, err := c.decide(p, a.ID, "approve", nil); err != nil {
		t.Fatal(err)
	}
	b := w.hold(c.ask("after"))
	st := c.statement(p, b.ID)
	off := false
	if _, err := c.reg.Change(apps.WithHost(w.ctx), w.owner, c.app.App, core.AppPatch{SignedApprovalDecisions: &off,
		Scopes: []string{core.ScopeOpsWrite}}, "", nil); err != nil {
		t.Fatal(err)
	}
	_, err := w.svc.ClientStatement(w.ctx, p, b.ID)
	wantCode(t, err, problem.ClientApprovalDisabled)
	_, err = w.svc.ClientDecide(w.ctx, p, b.ID, c.sign(w.ownerID, st, "approve", nil))
	wantCode(t, err, problem.ClientApprovalDisabled)
	if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err == nil {
		t.Fatal("an approval through an app that lost the setting executed")
	}
	if r := w.row(a.ID); r.Status == string(core.ApprovalExecuting) {
		t.Fatalf("status %s", r.Status)
	}
	// kelso's own page still decides.
	if _, err := w.approve(w.owner, w.ownerKey, b.ID); err != nil {
		t.Fatalf("passkey approve: %v", err)
	}

	// A service without a verifier has no app with the setting.
	w.svc = w.service(approvals.Config{})
	d := w.hold(c.ask("none"))
	_, err = w.svc.ClientStatement(w.ctx, p, d.ID)
	wantCode(t, err, problem.ClientApprovalDisabled)
}

// Only the app's own DPoP-bound token for a person with approvals:decide decides: not an agent under it, not a
// token without the scope, not the person's web session.
func TestClientDeciderIsTheAppsTokenForAPerson(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	a := w.hold(c.ask("who"))
	good := c.token(w.ownerID, "owner")
	agent := good
	agent.ID, agent.Kind = core.PrincipalID(ids.New(ids.PrefixAgent)), ids.KindAgent
	agent.Chain = core.Chain{IDs: []core.PrincipalID{good.ID, agent.ID}}
	noScope := good
	noScope.Scopes = []string{core.ScopeOpsWrite}
	noDPoP := good
	noDPoP.DPoP = false
	web := w.owner
	for name, p := range map[string]core.Principal{"agent": agent, "no scope": noScope, "no DPoP": noDPoP, "web": web} {
		_, err := w.svc.ClientStatement(w.ctx, p, a.ID)
		if code(err) != problem.InsufficientScope {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An app gets no statement of a request that the log couldn't hold with its decision, so the person isn't asked in vain.
// And the app can still reject it, without the statement it doesn't get.
func TestClientStatementTooLargeForTheLog(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	req := w.holdRequest(c.ask("large"))
	req.Bind = map[string]string{"owner": strings.Repeat("a", 36<<10)}
	a, err := w.svc.Hold(w.ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	p := c.token(w.ownerID, "owner")
	_, err = w.svc.ClientStatement(w.ctx, p, a.ID)
	if wantCode(t, err, problem.InvalidInput); detailOf(err) != approvals.DetailTooLarge {
		t.Fatalf("detail %q doesn't tell the app that it can only reject", detailOf(err))
	}
	noStatement := func(m map[string]any) { delete(m, "st_hash") }
	st := core.ClientStatement{Approval: a.ID}
	_, err = w.svc.ClientDecide(w.ctx, p, a.ID, c.sign(w.ownerID, st, "approve", noStatement))
	wantCode(t, err, problem.ClientDecisionInvalid)
	got, err := w.svc.ClientDecide(w.ctx, p, a.ID, c.sign(w.ownerID, st, "reject", noStatement))
	if err != nil || got.Status != core.ApprovalDenied {
		t.Fatalf("reject without a statement: %+v %v", got, err)
	}
	w.sealedGone(a.ID)
}

// A reject without a statement is checked as any other decision: the person must be allowed to decide, a rule may keep
// the approval on kelso's page, and the decision counts once and only for its approval.
func TestClientRejectWithoutAStatementRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	owner := c.token(w.ownerID, "owner")
	reject := func(id core.ApprovalID, mod func(map[string]any)) string {
		return c.sign(w.ownerID, core.ClientStatement{Approval: id}, "reject", func(m map[string]any) {
			delete(m, "st_hash")
			if mod != nil {
				mod(m)
			}
		})
	}
	a, b := w.hold(c.ask("one")), w.hold(c.ask("two"))
	_, err := w.svc.ClientDecide(w.ctx, owner, b.ID, reject(a.ID, nil))
	wantCode(t, err, problem.ClientDecisionInvalid)
	other := w.hold(w.comment("another requester"))
	_, err = w.svc.ClientDecide(w.ctx, owner, other.ID, reject(other.ID, nil))
	wantCode(t, err, problem.NotFound)
	jti := func(m map[string]any) { m["jti"] = "once" }
	if _, err := w.svc.ClientDecide(w.ctx, owner, a.ID, reject(a.ID, jti)); err != nil {
		t.Fatal(err)
	}
	_, err = w.svc.ClientDecide(w.ctx, owner, a.ID, reject(a.ID, nil))
	wantCode(t, err, problem.ApprovalClosed)
	_, err = w.svc.ClientDecide(w.ctx, owner, b.ID, reject(b.ID, jti))
	if wantCode(t, err, problem.ClientDecisionInvalid); detailOf(err) != approvals.DetailReplayed {
		t.Fatalf("a jti used twice: %v", err)
	}
	onPage := c.ask("page only")
	onPage.spec = core.ApproverSpec{KelsoPageOnly: true}
	page := w.hold(onPage)
	_, err = w.svc.ClientDecide(w.ctx, owner, page.ID, reject(page.ID, nil))
	wantCode(t, err, problem.ClientApprovalRefused)
}

// By default the setting alone decides: an approve whose step-up is ["none"] counts.
func TestClientApprovesWithoutStepUp(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	a := w.hold(c.ask("none"))
	got, err := c.decide(c.token(w.ownerID, "owner"), a.ID, "approve", func(m map[string]any) {
		m["amr"] = []string{"none"}
		delete(m, "auth_time")
	})
	if err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("approve: %+v %v", got, err)
	}
	if d := w.decisions(a.ID); len(d) != 1 || len(d[0].StepUp) != 1 || d[0].StepUp[0] != "none" {
		t.Fatalf("row: %+v", d)
	}
}

// The policy decides what a client's decision may approve: kelso_page_only keeps an approval on kelso's page, and
// client_step_up names the step-up methods it accepts.
func TestClientApprovalPolicy(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")

	page := c.ask("page only")
	page.spec = core.ApproverSpec{KelsoPageOnly: true}
	a := w.hold(page)
	_, err := w.svc.ClientStatement(w.ctx, p, a.ID)
	if code(err) != problem.ClientApprovalRefused || detailOf(err) != approvals.RefusedKelsoPage {
		t.Fatalf("kelso_page_only: %v", err)
	}
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatalf("kelso's page: %v", err)
	}

	strong := c.ask("passkey only")
	strong.spec = core.ApproverSpec{ClientStepUp: []string{core.StepUpPasskey}}
	b := w.hold(strong)
	_, err = c.decide(p, b.ID, "approve", func(m map[string]any) { m["amr"] = []string{"password"} })
	if code(err) != problem.ClientApprovalRefused || detailOf(err) != approvals.RefusedStepUp {
		t.Fatalf("client_step_up: %v", err)
	}
	if got, err := c.decide(p, b.ID, "approve", nil); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("passkey step-up: %+v %v", got, err)
	}
	// A reject needs no step-up the policy names: rejecting is always open (08).
	d := w.hold(func() call { x := c.ask("reject"); x.spec = strong.spec; return x }())
	if got, err := c.decide(p, d.ID, "reject", func(m map[string]any) { m["amr"] = []string{"password"} }); err != nil ||
		got.Status != core.ApprovalDenied {
		t.Fatalf("reject: %+v %v", got, err)
	}
}

// The app decides only what it reads in full. Without approvals:read_all that is its own requests for the person, with
// their preview; a request it can't read (the person's agent's, another app's) is not_found to every client-approval
// call, as to GET, so the app never approves blind nor learns the approval exists.
func TestClientDecidesOnlyWhatItReads(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	own := w.hold(c.ask("the app's own"))
	v, err := w.svc.View(w.ctx, p, own.ID)
	if err != nil || !v.CanDecide || v.Approval.Preview.After != "the app's own" {
		t.Fatalf("the app's view of its own request: %+v %v", v, err)
	}
	list, _, err := w.svc.List(w.ctx, p, core.ApprovalFilter{})
	if err != nil || len(list) != 1 || list[0].Approval.ID != own.ID || !list[0].CanDecide ||
		list[0].Approval.Preview.After != "the app's own" {
		t.Fatalf("the app's list: %+v %v", list, err)
	}

	agents := w.hold(w.comment("the agent's"))
	if _, err := w.svc.View(w.ctx, p, agents.ID); code(err) != problem.NotFound {
		t.Fatalf("the app reads the agent's request: %v", err)
	}
	_, err = w.svc.ClientStatement(w.ctx, p, agents.ID)
	wantCode(t, err, problem.NotFound)
	// A decision over a statement it got some other way (here, of its own approval) names the agent's approval.
	st := c.statement(p, own.ID)
	_, err = w.svc.ClientDecide(w.ctx, p, agents.ID, c.sign(w.ownerID, st, "approve", func(m map[string]any) { m["aid"] = string(agents.ID) }))
	wantCode(t, err, problem.NotFound)
	_, err = w.svc.ClientDecide(w.ctx, p, agents.ID, c.sign(w.ownerID, st, "reject", func(m map[string]any) { m["aid"] = string(agents.ID) }))
	wantCode(t, err, problem.NotFound)
	if r := w.row(agents.ID); r.Status != string(core.ApprovalPending) {
		t.Fatalf("the agent's request: %s", r.Status)
	}
}

// With approvals:read_all the app is the person's approval surface: it lists, reads in full and decides every
// approval the person may decide (their agent's request, another app's), and never one only another person may
// decide. Without the setting it reads only its own requests again, and decides nothing.
func TestClientReadsAllThePersonMayDecide(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.inbox(w.ownerID, "owner")
	agents := w.hold(w.comment("the agent's"))
	v, err := w.svc.View(w.ctx, p, agents.ID)
	if err != nil || !v.CanDecide || v.Approval.Preview.After != "the agent's" {
		t.Fatalf("the app's view of the agent's request: %+v %v", v, err)
	}
	x := w.comment("alice's")
	x.spec = core.ApproverSpec{Users: []core.UserID{w.aliceID}}
	alices := w.hold(x)
	list, _, err := w.svc.List(w.ctx, p, core.ApprovalFilter{Status: []core.ApprovalStatus{core.ApprovalPending}})
	if err != nil || len(list) != 1 || list[0].Approval.ID != agents.ID || !list[0].CanDecide ||
		list[0].Approval.Preview.After != "the agent's" {
		t.Fatalf("the app's list: %+v %v", list, err)
	}
	if got, err := c.decide(p, agents.ID, "approve", nil); err != nil || got.Status != core.ApprovalApproved ||
		got.Decisions[0].ViaApp != c.app.App || got.Decisions[0].By != core.PrincipalID(w.ownerID) {
		t.Fatalf("the app approves the agent's request: %+v %v", got, err)
	}

	// Another person's approval: never visible, never decided, whatever the scope.
	if _, err := w.svc.View(w.ctx, p, alices.ID); code(err) != problem.NotFound {
		t.Fatalf("the owner's app reads alice's approval: %v", err)
	}
	_, err = w.svc.ClientStatement(w.ctx, p, alices.ID)
	wantCode(t, err, problem.NotFound)
	if v, err := w.svc.View(w.ctx, c.inbox(w.aliceID, "approver"), alices.ID); err != nil || !v.CanDecide {
		t.Fatalf("alice's own app: %+v %v", v, err)
	}

	// Another app's request for the same person.
	other := newClientApp(w)
	theirs := w.hold(other.ask("the other app's"))
	if got, err := c.decide(p, theirs.ID, "reject", nil); err != nil || got.Status != core.ApprovalDenied {
		t.Fatalf("the app rejects another app's request: %+v %v", got, err)
	}

	// The setting off: the scope reads nothing beyond the app's own requests.
	later := w.hold(w.comment("later"))
	off := false
	if _, err := c.reg.Change(apps.WithHost(w.ctx), w.owner, c.app.App, core.AppPatch{SignedApprovalDecisions: &off,
		Scopes: []string{core.ScopeOpsWrite}}, "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.View(w.ctx, p, later.ID); code(err) != problem.NotFound {
		t.Fatalf("an app without the setting reads the agent's request: %v", err)
	}
	if list, _, err := w.svc.List(w.ctx, p, core.ApprovalFilter{}); err != nil || len(list) != 0 {
		t.Fatalf("an app without the setting lists: %+v %v", list, err)
	}
	_, err = w.svc.ClientStatement(w.ctx, p, later.ID)
	wantCode(t, err, problem.ClientApprovalDisabled)
}

// A wait tells an app what it may see and decide now. When an admin takes approvals:decide from the app, its token and so the
// caller stay the same, but the preview and the right to decide are gone.
func TestAWaitFollowsTheAppsGrant(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("the app's own"))
	wait := func() (core.Approval, core.ApprovalAccess) {
		t.Helper()
		got, access, err := w.svc.Wait(w.ctx, p, a.ID, 0)
		if err != nil {
			t.Fatal(err)
		}
		return got, access
	}
	got, before := wait()
	if !before.Decides || got.Preview.After != "the app's own" {
		t.Fatalf("with the grant: %+v %+v", before, got.Preview)
	}
	if _, err := c.reg.Change(apps.WithHost(w.ctx), w.owner, c.app.App, core.AppPatch{Scopes: []string{core.ScopeOpsWrite}}, "", nil); err != nil {
		t.Fatal(err)
	}
	got, after := wait()
	if after.Decides || got.Preview.After != "" {
		t.Errorf("without it: %+v %+v", after, got.Preview)
	}
	if !core.SameAccess(before.Principal, after.Principal) || before.Same(after) {
		t.Errorf("the caller is the same, what it may see isn't: %+v, then %+v", before, after)
	}
}

// Under the floor (human_only) a client's approve must report a human step-up: ["none"] is refused, any method passes;
// and a recorded ["none"] approve doesn't count once the policy at execution puts it under the floor.
func TestClientFloorNeedsAStepUp(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	none := func(m map[string]any) { m["amr"] = []string{"none"}; delete(m, "auth_time") }
	floor := c.ask("transfer the repo")
	floor.floor, floor.spec = true, core.ApproverSpec{HumanOnly: true}
	a := w.hold(floor)
	_, err := c.decide(p, a.ID, "approve", none)
	if code(err) != problem.ClientApprovalRefused || detailOf(err) != approvals.RefusedStepUp {
		t.Fatalf("approve under the floor without a step-up: %v", err)
	}
	if got, err := c.decide(p, a.ID, "reject", none); err != nil || got.Status != core.ApprovalDenied {
		t.Fatalf("reject under the floor: %+v %v", got, err)
	}
	b := w.hold(func() call { x := c.ask("again"); x.floor, x.spec = true, core.ApproverSpec{HumanOnly: true}; return x }())
	if got, err := c.decide(p, b.ID, "approve", func(m map[string]any) { m["amr"] = []string{"totp"} }); err != nil ||
		got.Status != core.ApprovalApproved {
		t.Fatalf("approve under the floor with a TOTP step-up: %+v %v", got, err)
	}

	// The floor alone (no human_only in the spec) refuses ["none"] too.
	fa := w.hold(func() call { x := c.ask("floor only"); x.floor = true; return x }())
	_, err = c.decide(p, fa.ID, "approve", none)
	if code(err) != problem.ClientApprovalRefused || detailOf(err) != approvals.RefusedStepUp {
		t.Fatalf("approve under the floor alone without a step-up: %v", err)
	}

	// Outside the floor ["none"] counts; at execution under the floor it doesn't, with human_only or by the floor
	// alone.
	for name, spec := range map[string]core.ApproverSpec{"human_only": {HumanOnly: true}, "floor alone": {}} {
		w.policy.Func = nil
		d := w.hold(c.ask("ordinary " + name))
		if _, err := c.decide(p, d.ID, "approve", none); err != nil {
			t.Fatal(err)
		}
		w.policy.Func = func(_ core.Descriptor, dc core.DecisionContext) core.Decision {
			if dc.Approved {
				return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"writes"}, Floor: true}
			}
			return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes"}, Floor: true, Approvers: spec}
		}
		_, err = w.svc.Claim(w.ctx, w.wsp, d.ID)
		if code(err) != problem.PolicyDenied || detailOf(err) != "the approval no longer satisfies the approver rule" {
			t.Fatalf("%s: a none approve counted under the floor at execution: %v", name, err)
		}
	}
}

// The approvers resolved now decide, not the token's roles: a member demoted after the hold builds no statement, and
// one demoted between the statement and the decision can't decide.
func TestClientApproversResolvedNow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	w.svc = w.service(approvals.Config{Clients: c.reg, Approvers: approvals.NewResolver(w.store)})
	alice := c.token(w.aliceID, "approver")
	ask := func(body string) core.Approval {
		x := c.askFor(w.aliceID, []string{"approver"}, body)
		x.spec = core.ApproverSpec{Roles: []string{"approver"}}
		return w.hold(x)
	}
	demote := func() {
		w.exec(fmt.Sprintf(`DELETE FROM role_bindings WHERE workspace_id = '%s' AND user_id = '%s'`, w.wsp, w.aliceID))
	}
	restore := func() {
		w.exec(fmt.Sprintf(`INSERT INTO role_bindings (workspace_id, id, user_id, role_id)
		  SELECT '%[1]s', '%[2]s', '%[3]s', id FROM roles WHERE workspace_id = '%[1]s' AND name = 'approver'`,
			w.wsp, ids.New(ids.PrefixRoleBinding), w.aliceID))
	}
	a, b := ask("one"), ask("two")
	st := c.statement(alice, b.ID)
	demote()
	_, err := w.svc.ClientStatement(w.ctx, alice, a.ID)
	wantCode(t, err, problem.NotFound)
	_, err = w.svc.ClientDecide(w.ctx, alice, b.ID, c.sign(w.aliceID, st, "approve", nil))
	wantCode(t, err, problem.NotFound)
	restore()
	if got, err := w.svc.ClientDecide(w.ctx, alice, b.ID, c.sign(w.aliceID, st, "approve", nil)); err != nil ||
		got.Status != core.ApprovalApproved {
		t.Fatalf("restored: %+v %v", got, err)
	}
}

// A statement whose stored bytes no longer describe the approval decides nothing.
func TestClientStatementMustDescribeTheApproval(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("changed"))
	st := c.statement(p, a.ID)
	w.exec(fmt.Sprintf(`UPDATE approvals SET effects = '{read}' WHERE workspace_id = '%s' AND id = '%s'`, w.wsp, a.ID))
	_, err := w.svc.ClientDecide(w.ctx, p, a.ID, c.sign(w.ownerID, st, "approve", nil))
	wantCode(t, err, problem.Conflict)
	if r := w.row(a.ID); r.Status != string(core.ApprovalPending) {
		t.Fatalf("status %s", r.Status)
	}
}

// A statement is used by the one who built it: one kelso's page built, or another app's, decides nothing here.
func TestClientStatementIsItsBuilders(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("built by whom"))
	sts, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	page := core.ClientStatement{Approval: a.ID, Statement: sts.Statement, Hash: sha256.Sum256(sts.Statement)}
	_, err = w.svc.ClientDecide(w.ctx, p, a.ID, c.sign(w.ownerID, page, "approve", nil))
	wantCode(t, err, problem.Conflict)
	if got, err := c.decide(p, a.ID, "approve", nil); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("its own statement: %+v %v", got, err)
	}
}

// A refused client decision is audited (approval.client_refused): who, which app, the approval and why.
func TestClientRefusalAudited(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("audited"))
	jws := c.sign(w.ownerID, c.statement(p, a.ID), "approve", nil)
	forged := []byte(jws)
	forged[len(forged)-3] ^= 1
	_, err := w.svc.ClientDecide(w.ctx, p, a.ID, string(forged))
	wantCode(t, err, problem.ClientDecisionInvalid)
	if _, err := w.svc.ClientDecide(w.ctx, p, a.ID, jws); err != nil {
		t.Fatal(err)
	}
	b := w.hold(c.ask("replayed"))
	jti := tokenstest.Random()
	if _, err := c.decide(p, b.ID, "reject", func(m map[string]any) { m["jti"] = jti }); err != nil {
		t.Fatal(err)
	}
	d := w.hold(c.ask("replayed again"))
	_, err = c.decide(p, d.ID, "approve", func(m map[string]any) { m["jti"] = jti })
	wantCode(t, err, problem.ClientDecisionInvalid)
	// Every refusal, not only an invalid JWS: a decision over a statement that isn't the approval's (a wrong st_hash),
	// and one on an approval no longer open.
	st := c.statement(p, d.ID)
	st.Hash = sha256.Sum256([]byte("another statement"))
	_, err = w.svc.ClientDecide(w.ctx, p, d.ID, c.sign(w.ownerID, st, "approve", nil))
	wantCode(t, err, problem.Conflict)
	e := w.hold(c.ask("closed"))
	late := c.statement(p, e.ID)
	if _, err := c.decide(p, e.ID, "reject", nil); err != nil {
		t.Fatal(err)
	}
	_, err = w.svc.ClientDecide(w.ctx, p, e.ID, c.sign(w.ownerID, late, "approve", nil))
	wantCode(t, err, problem.ApprovalClosed)
	var got []string
	for _, e := range w.audit.Entries() {
		if e.Event != approvals.AuditClientRefused {
			continue
		}
		if e.Fields["app"] != string(c.app.App) || e.Fields["decider"] != string(w.ownerID) || e.Fields["access"] != "fam_app" {
			t.Fatalf("entry %+v", e.Fields)
		}
		got = append(got, e.Fields["approval"].(string)+" "+e.Fields["problem"].(string)+" "+e.Fields["reason"].(string))
	}
	want := []string{string(a.ID) + " client_decision_invalid signature", string(d.ID) + " client_decision_invalid replayed",
		string(d.ID) + " conflict statement", string(e.ID) + " approval_closed denied"}
	if !slices.Equal(got, want) {
		t.Fatalf("client_refused entries %v, want %v", got, want)
	}
}

// deadlineLog notes whether each append had a time limit.
type deadlineLog struct {
	core.AuditLog
	bounded []bool
}

func (l *deadlineLog) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	_, ok := ctx.Deadline()
	l.bounded = append(l.bounded, ok)
	return l.AuditLog.Append(ctx, q, e)
}

// The end of an approval whose call ran is recorded also when nobody waits for it any more, but not without a limit.
// An approval that isn't executing has no end to record, and loses no entry.
func TestFinishWhenTheCallerIsGone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	a := w.hold(c.ask("gone"))
	if _, err := c.decide(p, a.ID, "approve", nil); err != nil {
		t.Fatal(err)
	}
	log := &deadlineLog{AuditLog: w.audit}
	svc, err := approvals.New(approvals.Config{Store: w.store, Keys: w.keys, Passkeys: w.authn, Policy: w.policy, Tokens: w.tokens,
		Brokers: w.broker, Audit: log, Clock: w.clock, Sessions: w.sessions, Clients: c.reg, Lease: w.idn.NewLease(), Recording: notRecording, Connection: anyConnection})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	log.bounded = nil
	gone, leave := context.WithCancel(w.ctx)
	leave()
	if err := svc.Finish(gone, w.wsp, a.ID, core.ExecutionResult{Status: core.ApprovalExecuted}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, svc.Finish(gone, w.wsp, a.ID, core.ExecutionResult{Status: core.ApprovalExecuted}), problem.ApprovalClosed)
	if ev := w.events(a.ID); !slices.Equal(log.bounded, []bool{true}) || ev[len(ev)-1] != approvals.EventFinished {
		t.Fatalf("appends with a time limit: %v, events %v", log.bounded, ev)
	}
}

// A refused client decision is audited also when the app has gone, but its write can't hold a connection forever.
func TestClientRefusalAuditedWhenTheCallerIsGone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	log := &deadlineLog{AuditLog: w.audit}
	svc, err := approvals.New(approvals.Config{Store: w.store, Keys: w.keys, Passkeys: w.authn, Policy: w.policy, Tokens: w.tokens,
		Brokers: w.broker, Audit: log, Clock: w.clock, Sessions: w.sessions, Clients: c.reg, Lease: w.idn.NewLease(), Recording: notRecording, Connection: anyConnection})
	if err != nil {
		t.Fatal(err)
	}
	gone, leave := context.WithCancel(w.ctx)
	leave()
	svc.ClientRefused(gone, c.token(w.ownerID, "owner"), core.ApprovalID(ids.New(ids.PrefixApproval)), kelso.New(problem.Conflict, "statement"))
	if !slices.Equal(log.bounded, []bool{true}) {
		t.Fatalf("appends with a time limit: %v, want one", log.bounded)
	}
}

// Narrowing the app's scopes takes effect on the tokens it holds at once, as turning the setting off does, not at
// their refresh: without approvals:read_all in the app's scopes its inbox token reads and decides only the app's own
// requests; without approvals:decide it decides nothing, and a decision it recorded no longer counts.
func TestClientScopesNarrowedAtOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.inbox(w.ownerID, "owner")
	agents := w.hold(w.comment("the agent's"))
	own := w.hold(c.ask("the app's own"))
	decided := w.hold(c.ask("decided before"))
	if _, err := c.decide(p, decided.ID, "approve", nil); err != nil {
		t.Fatal(err)
	}
	if v, err := w.svc.View(w.ctx, p, agents.ID); err != nil || !v.CanDecide {
		t.Fatalf("before: %+v %v", v, err)
	}
	st := c.statement(p, agents.ID)

	if _, err := c.reg.Change(apps.WithHost(w.ctx), w.owner, c.app.App, core.AppPatch{
		Scopes: []string{core.ScopeOpsWrite, core.ScopeApprovalsDecide}}, "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.View(w.ctx, p, agents.ID); code(err) != problem.NotFound {
		t.Fatalf("read_all gone from the app, its token still reads the agent's request: %v", err)
	}
	list, _, err := w.svc.List(w.ctx, p, core.ApprovalFilter{Status: []core.ApprovalStatus{core.ApprovalPending}})
	if err != nil || len(list) != 1 || list[0].Approval.ID != own.ID || !list[0].CanDecide {
		t.Fatalf("list without read_all: %+v %v", list, err)
	}
	_, err = w.svc.ClientStatement(w.ctx, p, agents.ID)
	wantCode(t, err, problem.NotFound)
	_, err = w.svc.ClientDecide(w.ctx, p, agents.ID, c.sign(w.ownerID, st, "approve", nil))
	wantCode(t, err, problem.NotFound)
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		if v, err := w.svc.InboxVisible(w.ctx, q, p, agents.ID); err != nil || v {
			t.Errorf("inbox events without read_all: %v %v", v, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ownSt := c.statement(p, own.ID)

	if _, err := c.reg.Change(apps.WithHost(w.ctx), w.owner, c.app.App, core.AppPatch{
		Scopes: []string{core.ScopeOpsWrite}}, "", nil); err != nil {
		t.Fatal(err)
	}
	_, err = w.svc.ClientStatement(w.ctx, p, own.ID)
	wantCode(t, err, problem.InsufficientScope)
	_, err = w.svc.ClientDecide(w.ctx, p, own.ID, c.sign(w.ownerID, ownSt, "approve", nil))
	wantCode(t, err, problem.InsufficientScope)
	if v, err := w.svc.View(w.ctx, p, own.ID); err != nil || v.CanDecide || v.Approval.Preview.After != "" {
		t.Fatalf("approvals:decide gone, the app's view of its own request: %+v %v", v, err)
	}
	if _, err := w.svc.Claim(w.ctx, w.wsp, decided.ID); err == nil {
		t.Fatal("an approval through an app that lost approvals:decide executed")
	}
}

// An app whose setting is off isn't told it may decide: its token sees its own requests as their requester, without
// the preview, and CanDecide false.
func TestClientSettingOffNoDeciderView(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	own := w.hold(c.ask("the app's own"))
	if v, err := w.svc.View(w.ctx, p, own.ID); err != nil || !v.CanDecide || v.Approval.Preview.After != "the app's own" {
		t.Fatalf("setting on: %+v %v", v, err)
	}
	off := false
	if _, err := c.reg.Change(apps.WithHost(w.ctx), w.owner, c.app.App, core.AppPatch{SignedApprovalDecisions: &off,
		Scopes: []string{core.ScopeOpsWrite}}, "", nil); err != nil {
		t.Fatal(err)
	}
	v, err := w.svc.View(w.ctx, p, own.ID)
	if err != nil || v.CanDecide || v.Approval.Preview.After != "" {
		t.Fatalf("setting off, the app's view of its own request: %+v %v", v, err)
	}
	list, _, err := w.svc.List(w.ctx, p, core.ApprovalFilter{})
	if err != nil || len(list) != 1 || list[0].CanDecide || list[0].Approval.Preview.After != "" {
		t.Fatalf("setting off, the app's list: %+v %v", list, err)
	}
}

// The right to decide is asked of the approval itself: its requester doesn't have it, whether or not they see the
// approval, an app has it only where its person may decide through it, and a decision doesn't end it.
func TestMayDecide(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	page := c.ask("page only")
	page.spec = core.ApproverSpec{KelsoPageOnly: true}
	mine, onPage, agents := w.hold(c.ask("through the app")), w.hold(page), w.hold(w.comment("an agent's"))
	may := func(p core.Principal, id core.ApprovalID) bool {
		t.Helper()
		ok, err := w.svc.MayDecide(w.ctx, p, id)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	app, inbox := c.token(w.ownerID, "owner"), c.inbox(w.ownerID, "owner")
	bearer := app
	bearer.DPoP = false
	for _, x := range []struct {
		name string
		p    core.Principal
		id   core.ApprovalID
		want bool
	}{
		{"the owner", w.owner, agents.ID, true},
		{"the requesting agent", w.comment("").by, agents.ID, false},
		{"the app, its own request", app, mine.ID, true},
		{"the app, for kelso's page only", app, onPage.ID, false},
		{"the owner, for kelso's page only", w.owner, onPage.ID, true},
		{"the app, a request it doesn't read", app, agents.ID, false},
		{"the app with the person's inbox", inbox, agents.ID, true},
		{"the app's token that decides nothing", bearer, mine.ID, false},
		{"an unknown approval", w.owner, core.ApprovalID(ids.New(ids.PrefixApproval)), false},
		{"a malformed id", w.owner, "apr_'", false},
	} {
		if got := may(x.p, x.id); got != x.want {
			t.Errorf("%s: %v", x.name, got)
		}
	}
	if _, err := w.approve(w.owner, w.ownerKey, agents.ID); err != nil {
		t.Fatal(err)
	}
	if !may(w.owner, agents.ID) || !may(inbox, agents.ID) || may(w.comment("").by, agents.ID) {
		t.Error("a decided approval has other deciders")
	}
}
