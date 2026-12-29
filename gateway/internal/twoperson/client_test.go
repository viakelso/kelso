package twoperson_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// Client approvals (docs/design/35-client-approvals.md) and two-person holds: an app with approvals:read_all decides
// a held admin change for another owner or admin, who counts as one decider as on kelso's page; never for its
// requester, and never an owner's widening of their own personal connection, which stays on kelso's page.

// clientApp registers an app with signed_approval_decisions on and approvals:read_all, and returns a function that decides id as user
// through it: kelso's statement, then the app's signed decision.
func (e *env) clientApp() func(user core.Principal, id core.ApprovalID) (core.Approval, error) {
	e.t.Helper()
	key := tokenstest.NewES256()
	jwk := maps.Clone(key.JWK())
	jwk["kid"] = "k1"
	jwks, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
	a, err := e.apps.Register(apps.WithHost(e.ctx), e.a, core.AppRegistration{Name: "Board",
		RedirectURIs: []string{"https://board.test/cb"}, JWKS: jwks,
		Grants: []string{tokens.GrantAuthorizationCode, tokens.GrantRefreshToken},
		Scopes: []string{core.ScopeApprovalsDecide, core.ScopeApprovalsReadAll}, Automation: core.AutomationInteractive,
		MintTaintFloor: core.TaintBase, SignedApprovalDecisions: true}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return func(user core.Principal, id core.ApprovalID) (core.Approval, error) {
		p := core.Principal{Workspace: e.wsp, ID: user.ID, Kind: ids.KindUser, Level: core.LevelStandard, Roles: user.Roles,
			Scopes: []string{core.ScopeApprovalsDecide, core.ScopeApprovalsReadAll}, Chain: core.Chain{IDs: []core.PrincipalID{user.ID}},
			App: string(a.App), ClientID: a.ClientID, DPoP: true, Family: core.FamilyID(ids.New(ids.PrefixFamily))}
		st, err := e.appr.ClientStatement(e.ctx, p, id)
		if err != nil {
			return core.Approval{}, err
		}
		h := sha256.Sum256(st.Statement)
		now := e.clock.Now()
		jws := key.Sign(map[string]any{"typ": tokens.ClientDecisionType, "kid": "k1"}, map[string]any{
			"iss": a.ClientID, "aud": origin, "sub": string(user.ID), "aid": string(id),
			"st_hash": base64.RawURLEncoding.EncodeToString(h[:]), "decision": "approve", "amr": []string{"passkey"},
			"auth_time": now.Unix(), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": tokenstest.Random()})
		return e.appr.ClientDecide(e.ctx, p, id, jws)
	}
}

// A held widening activation: the requester's own app never decides it (their own request is not theirs to decide,
// so the app doesn't see it); the second admin's app approves it as the second admin, one decider as on kelso's
// page, and the activation runs.
func TestClientDecidesTwoPersonHold(t *testing.T) {
	e := newEnv(t)
	narrow, wide := e.version(srcNarrow), e.version(srcWide)
	if _, err := e.activate(e.a, narrow); err != nil {
		t.Fatal(err)
	}
	b, _ := e.admin("ben")
	decide := e.clientApp()
	_, err := e.activate(e.a, wide)
	h := e.held(err, core.OpPolicyActivate)
	if _, err := decide(e.a, h.ID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("A approved their own activation through a client: %v", err)
	}
	got, err := decide(b, h.ID)
	if err != nil || got.Status != core.ApprovalApproved || len(got.Decisions) != 1 || got.Decisions[0].By != b.ID {
		t.Fatalf("B approves through a client: %+v %v", got, err)
	}
	if err := e.execute(h.ID); err != nil {
		t.Fatal(err)
	}
	if e.active() != wide {
		t.Fatalf("active %d, want %d", e.active(), wide)
	}
}

// An owner's held widening of their own personal connection: no client app decides it, for the owner (their own
// request: not_found) or another admin (client_approval_refused, kelso_page: it stays on kelso's page); another
// admin approves it on kelso's page, and it runs.
func TestClientNeverDecidesOwnerWidening(t *testing.T) {
	e := newEnv(t)
	fx := team.New(t, e.db)
	group := ids.New(ids.PrefixBrokerGroup)
	fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $3)`, string(e.wsp), group, group)
	mine := ids.New(ids.PrefixConnection)
	fx.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, scope, owner_user_id)
		VALUES ($1, $2, 'my-slack', 'slack', 1, $3, 'active', 'local', 'personal', $4)`, string(e.wsp), mine, group, string(e.a.ID))
	base := e.version(strings.Replace(srcNarrow, "github-org: { shortcut: approve-writes } }", "github-org: { shortcut: approve-writes }, my-slack: {} }", 1))
	if _, err := e.activate(e.a, base); err != nil {
		t.Fatal(err)
	}
	b, bKey := e.admin("ben")
	decide := e.clientApp()
	view, err := e.pol.Permissions(e.ctx, e.wsp, nil, "en")
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	if err := json.Unmarshal(view.Settings, &st); err != nil {
		t.Fatal(err)
	}
	st["services"] = map[string]any{"my-slack": map[string]any{"tools": map[string]string{"draft_message": "sha256:" + strings.Repeat("ab", 32)}}}
	raw, _ := json.Marshal(st)
	_, err = e.pol.PutPermissions(core.WithStepUp(core.WithPrincipal(e.ctx, e.a)), e.wsp, e.a.ID, raw, nil, view.ETag, true, "en")
	h := e.held(err, core.OpPolicyActivate)
	if _, err := decide(e.a, h.ID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("the owner approved their own widening through a client: %v", err)
	}
	if _, err := decide(b, h.ID); !refusedOnPage(err) {
		t.Fatalf("B approved the owner's widening through a client: %v", err)
	}
	if _, err := e.approve(b, bKey, h.ID); err != nil {
		t.Fatalf("B approves on kelso's page: %v", err)
	}
	if err := e.execute(h.ID); err != nil {
		t.Fatalf("the approved widening: %v", err)
	}
	if e.active() == base {
		t.Fatal("the widening didn't run")
	}
}

// refusedOnPage reports whether err keeps a decision on kelso's page (client_approval_refused, kelso_page).
func refusedOnPage(err error) bool {
	var ke *kelso.Error
	return errors.As(err, &ke) && ke.Code == problem.ClientApprovalRefused && ke.Detail == approvals.RefusedKelsoPage
}
