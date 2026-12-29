package apps_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// Client approvals (docs/design/35-client-approvals.md): the setting on the registration and the registry's check
// of a signed decision.

const decisionApproval = core.ApprovalID("apr_aaaaaaaaaaaaaaaaaaaaaaaaaa")

var decisionHash = func() string {
	h := sha256.Sum256([]byte("statement"))
	return base64.RawURLEncoding.EncodeToString(h[:])
}()

// decision signs a decision of c for user; mod changes its claims.
func (c *client) decision(user ids.UserID, mod func(map[string]any)) string {
	now := c.e.clock.Now()
	cl := map[string]any{"iss": c.app.ClientID, "aud": issuer, "sub": string(user), "aid": string(decisionApproval),
		"st_hash": decisionHash, "decision": "approve", "amr": []string{"passkey"}, "auth_time": now.Unix(),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": tokenstest.Random()}
	if mod != nil {
		mod(cl)
	}
	return c.sign.Sign(map[string]any{"typ": tokens.ClientDecisionType, "kid": c.kid}, cl)
}

// signedRegistration is a registration with signed_approval_decisions on and approvals:decide.
func signedRegistration(sign *tokenstest.Key) core.AppRegistration {
	r := registration(sign, core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeApprovalsWait, core.ScopeApprovalsDecide)
	r.SignedApprovalDecisions = true
	return r
}

// The setting is off by default; approvals:decide needs it; turning it on and raising the age are widenings that
// need a step-up, recorded in app.changed; turning it off is not, and needs the scope gone in the same change.
func TestSignedApprovalDecisionsSetting(t *testing.T) {
	e := setup(t)
	admin := e.web(e.owner)
	sign := tokenstest.NewES256()
	off := e.register(nil)
	if off.app.SignedApprovalDecisions || off.app.MaxAge() != core.DefaultApprovalMaxAge {
		t.Fatalf("default: %+v", off.app.AppClient)
	}
	if _, err := e.reg.Register(e.ctx, admin, registration(sign, core.ScopeOpsRead, core.ScopeApprovalsDecide), e.stepUp()); code(err) != problem.InvalidInput {
		t.Fatalf("approvals:decide without the setting: %v", err)
	}
	if _, err := e.reg.Register(e.ctx, admin, registration(sign, core.ScopeOpsRead, core.ScopeApprovalsReadAll), e.stepUp()); code(err) != problem.InvalidInput {
		t.Fatalf("approvals:read_all without the setting: %v", err)
	}
	alone := signedRegistration(sign)
	alone.Scopes = []string{core.ScopeOpsRead, core.ScopeApprovalsReadAll}
	if _, err := e.reg.Register(e.ctx, admin, alone, e.stepUp()); code(err) != problem.InvalidInput {
		t.Fatalf("approvals:read_all without approvals:decide: %v", err)
	}
	bad := signedRegistration(sign)
	bad.ApprovalMaxAge = 1500 * time.Millisecond
	if _, err := e.reg.Register(e.ctx, admin, bad, e.stepUp()); code(err) != problem.InvalidInput {
		t.Fatalf("a max age in fractions of a second: %v", err)
	}
	on := signedRegistration(sign)
	on.ApprovalMaxAge = 2 * time.Minute
	c := e.register(&on)
	if !c.app.SignedApprovalDecisions || c.app.MaxAge() != 2*time.Minute {
		t.Fatalf("registered: %+v", c.app.AppClient)
	}
	reg := e.events(core.EventAppRegistered)
	if f := reg[len(reg)-1].Fields; f["signed_approval_decisions"] != true || f["approval_max_age"] != int64(120) {
		t.Fatalf("app.registered: %+v", f)
	}

	yes, no := true, false
	age := func(d time.Duration) *time.Duration { return &d }
	for name, tc := range map[string]struct {
		app    core.AppID
		patch  core.AppPatch
		widens bool
	}{
		"turn it on":            {off.app.App, core.AppPatch{SignedApprovalDecisions: &yes}, true},
		"raise the age":         {c.app.App, core.AppPatch{ApprovalMaxAge: age(time.Hour)}, true},
		"back to the default":   {c.app.App, core.AppPatch{ApprovalMaxAge: age(0)}, true}, // 120 s → 300 s
		"lower the age":         {c.app.App, core.AppPatch{ApprovalMaxAge: age(time.Minute)}, false},
		"turn it off, no scope": {c.app.App, core.AppPatch{SignedApprovalDecisions: &no, Scopes: []string{core.ScopeOpsRead}}, false},
	} {
		w, err := e.reg.Changed(e.ctx, admin, tc.app, tc.patch)
		if err != nil || w.Widening != tc.widens {
			t.Errorf("%s: %+v %v", name, w, err)
		}
		if tc.widens {
			if _, err := e.reg.Change(e.ctx, admin, tc.app, tc.patch, "", nil); code(err) != problem.StepUpRequired {
				t.Errorf("%s without a step-up: %v", name, err)
			}
		}
	}
	if _, err := e.reg.Change(e.ctx, admin, c.app.App, core.AppPatch{SignedApprovalDecisions: &no}, "", nil); code(err) != problem.InvalidInput {
		t.Fatalf("turning it off while approvals:decide stays: %v", err)
	}
	got, err := e.reg.Change(e.ctx, admin, off.app.App, core.AppPatch{SignedApprovalDecisions: &yes}, "", e.stepUp())
	if err != nil || !got.SignedApprovalDecisions {
		t.Fatalf("turning it on with a step-up: %+v %v", got.AppClient, err)
	}
	ch := e.events(core.EventAppChanged)
	f := ch[len(ch)-1].Fields
	if w, _ := f["widening"].([]string); !slices.Contains(w, "signed_approval_decisions turned on") || f["step_up"] == nil ||
		f["actor"] != string(e.owner) || f["signed_approval_decisions"] != true {
		t.Fatalf("app.changed: %+v", f)
	}
	if ch, _ := f["changes"].([]string); !slices.Equal(ch, []string{"signed_approval_decisions"}) {
		t.Fatalf("changes: %v", ch)
	}
	if got, err := e.reg.Change(e.ctx, admin, c.app.App, core.AppPatch{SignedApprovalDecisions: &no,
		Scopes: []string{core.ScopeOpsRead}}, "", nil); err != nil || got.SignedApprovalDecisions {
		t.Fatalf("turning it off: %+v %v", got.AppClient, err)
	}
}

// A person's token through the app holds approvals:decide only when the app's ceiling and the consent have it.
func TestAppTokenApprovalsDecide(t *testing.T) {
	e := setup(t)
	r := signedRegistration(tokenstest.NewES256())
	c := e.register(&r)
	tok := c.connect(e.owner, "ops:write approvals:decide", nil)
	p := e.mustVerify(tok.AccessToken)
	if !p.HasScope(core.ScopeApprovalsDecide) || p.App != string(c.app.App) || !p.DPoP || p.ID != core.PrincipalID(e.owner) {
		t.Fatalf("the app's token: %+v", p)
	}
	other := e.register(nil)
	if _, _, err := other.authorize(e.owner, "ops:read approvals:decide", nil, nil); err == nil {
		t.Fatal("an app without the setting got approvals:decide")
	}
	if _, _, err := other.authorize(e.owner, "ops:read approvals:read_all", nil, nil); err == nil {
		t.Fatal("an app without the setting got approvals:read_all")
	}
	// With the setting and the scope in its ceiling, the person's consent gives the app their whole inbox.
	all := signedRegistration(tokenstest.NewES256())
	all.Scopes = append(all.Scopes, core.ScopeApprovalsReadAll)
	ca := e.register(&all)
	p = e.mustVerify(ca.connect(e.owner, "ops:write approvals:decide approvals:read_all", nil).AccessToken)
	if !p.HasScope(core.ScopeApprovalsReadAll) || !p.HasScope(core.ScopeApprovalsDecide) {
		t.Fatalf("the app's token with approvals:read_all: %+v", p.Scopes)
	}
}

// VerifyDecision: the setting first, then the signature with the app's own keys, then the claims.
func TestVerifyDecision(t *testing.T) {
	e := setup(t)
	r := signedRegistration(tokenstest.NewES256())
	c := e.register(&r)
	want := core.ClientDecisionWant{User: core.UserID(e.owner), Approval: decisionApproval}
	verify := func(app core.AppID, jws string) (core.ClientDecision, error) {
		return e.reg.VerifyDecision(e.ctx, e.wsp, app, jws, want)
	}
	d, err := verify(c.app.App, c.decision(e.owner, nil))
	if err != nil || d.Decision != "approve" || d.KeyID != "k1" || d.KeyThumbprint != c.sign.JKT() || d.App != c.app.App ||
		base64.RawURLEncoding.EncodeToString(d.StatementHash) != decisionHash || d.AuthTime.IsZero() {
		t.Fatalf("a good decision: %+v %v", d, err)
	}
	detail := func(err error) string {
		var ke *kelso.Error
		if kelso.CodeOf(err) != problem.ClientDecisionInvalid || !errors.As(err, &ke) {
			return "code " + string(kelso.CodeOf(err))
		}
		return ke.Detail
	}
	other := e.register(nil)
	for name, tc := range map[string]struct {
		app  core.AppID
		jws  string
		code problem.Code
		det  string
	}{
		"setting off":      {other.app.App, other.decision(e.owner, nil), problem.ClientApprovalDisabled, ""},
		"unknown app":      {core.AppID(ids.New(ids.PrefixApp)), c.decision(e.owner, nil), problem.ClientApprovalDisabled, ""},
		"another's iss":    {c.app.App, other.decision(e.owner, nil), problem.ClientDecisionInvalid, "claims"},
		"wrong key":        {c.app.App, (&client{e: e, app: c.app, sign: tokenstest.NewES256(), kid: "k1"}).decision(e.owner, nil), problem.ClientDecisionInvalid, "signature"},
		"another person":   {c.app.App, c.decision(e.addUser("bob"), nil), problem.ClientDecisionInvalid, "claims"},
		"another approval": {c.app.App, c.decision(e.owner, func(m map[string]any) { m["aid"] = ids.New(ids.PrefixApproval) }), problem.ClientDecisionInvalid, "claims"},
		"expired":          {c.app.App, c.decision(e.owner, func(m map[string]any) { m["exp"] = e.clock.Now().Add(-time.Second).Unix() }), problem.ClientDecisionInvalid, "expired"},
		"stale step-up": {c.app.App, c.decision(e.owner, func(m map[string]any) {
			m["auth_time"] = e.clock.Now().Add(-core.DefaultApprovalMaxAge - time.Minute).Unix()
		}), problem.ClientDecisionInvalid, "step_up_stale"},
	} {
		_, err := verify(tc.app, tc.jws)
		if kelso.CodeOf(err) != tc.code || (tc.det != "" && detail(err) != tc.det) {
			t.Errorf("%s: %v (%s)", name, err, detail(err))
		}
	}
	// A disabled app decides nothing.
	if err := e.reg.Disable(e.ctx, e.web(e.owner), c.app.App); err != nil {
		t.Fatal(err)
	}
	if _, err := verify(c.app.App, c.decision(e.owner, nil)); kelso.CodeOf(err) != problem.ClientApprovalDisabled {
		t.Fatalf("disabled app: %v", err)
	}
	if _, err := e.reg.DecisionClient(e.ctx, nil, e.wsp, c.app.App); kelso.CodeOf(err) != problem.ClientApprovalDisabled {
		t.Fatalf("DecisionClient of a disabled app: %v", err)
	}
}

// A decision signed with a key the app rotated to at its JWKS URL verifies after one refetch, as an assertion does.
func TestVerifyDecisionRotatedKey(t *testing.T) {
	e := setup(t)
	k1, k2 := tokenstest.NewES256(), tokenstest.NewES256()
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k1": k1}))
	r := signedRegistration(k1)
	r.JWKS, r.JWKSURL = nil, e.jwks.url()
	c := e.register(&r)
	c.sign = k1
	want := core.ClientDecisionWant{User: core.UserID(e.owner), Approval: decisionApproval}
	if _, err := e.reg.VerifyDecision(e.ctx, e.wsp, c.app.App, c.decision(e.owner, nil), want); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(2 * time.Minute)
	e.jwks.set(jwksOf(map[string]*tokenstest.Key{"k2": k2}))
	c.sign, c.kid = k2, "k2"
	if _, err := e.reg.VerifyDecision(e.ctx, e.wsp, c.app.App, c.decision(e.owner, nil), want); err != nil {
		t.Fatalf("rotated key: %v", err)
	}
}

var _ core.ClientDecisions = (*apps.Registry)(nil)

// The step-up over an app's change shows what it widens, item by item (ChangeStepUpDetails), and the change applies
// only while it still widens just that (core.ShownMatches, under the lock): a scope added since the step-up's statement
// was worked out is a conflict, not a widening nobody saw.
func TestAppChangeStepUpShowsTheWidening(t *testing.T) {
	e := setup(t)
	admin := e.web(e.owner)
	c := e.register(nil)
	on := true
	scopes := append(slices.Clone(c.app.Scopes), core.ScopeApprovalsDecide)
	patch := core.AppPatch{SignedApprovalDecisions: &on, Scopes: scopes}
	lines, err := e.reg.ChangeStepUpDetails(e.ctx, admin, c.app.App, patch)
	want := []string{apps.WideningLine + "scope added: " + core.ScopeApprovalsDecide,
		apps.WideningLine + "signed_approval_decisions turned on"}
	if err != nil || !slices.Equal(lines, want) {
		t.Fatalf("details %q %v; want %q", lines, err, want)
	}

	stale, _ := core.WithStepUpShown(core.WithStepUp(e.ctx))
	core.VerifiedStepUpShown(stale, want[1:])
	if _, err := e.reg.Change(stale, admin, c.app.App, patch, "", e.stepUp()); code(err) != problem.Conflict {
		t.Fatalf("a widening the step-up didn't show: %v", err)
	}
	seen, _ := core.WithStepUpShown(core.WithStepUp(e.ctx))
	core.VerifiedStepUpShown(seen, want)
	if got, err := e.reg.Change(seen, admin, c.app.App, patch, "", e.stepUp()); err != nil || !got.SignedApprovalDecisions {
		t.Fatalf("as shown: %+v %v", got.AppClient, err)
	}

	// Turning it off and dropping the scope narrows: no lines, no step-up.
	off := false
	back := core.AppPatch{SignedApprovalDecisions: &off, Scopes: c.app.Scopes}
	if lines, err := e.reg.ChangeStepUpDetails(e.ctx, admin, c.app.App, back); err != nil || len(lines) != 0 {
		t.Fatalf("narrowing details %q %v", lines, err)
	}
	if got, err := e.reg.Change(e.ctx, admin, c.app.App, back, "", nil); err != nil || got.SignedApprovalDecisions {
		t.Fatalf("turning it off: %+v %v", got.AppClient, err)
	}
}
