package confirm_test

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
)

// Each case is an attack against the fake provider.

func upstreamWorld(t *testing.T, o opts) *world {
	t.Helper()
	w := newWorld(t, o)
	w.setMethod(core.ConfirmUpstream, false)
	w.clock.Advance(time.Second) // later than the sign-ins that linked the members
	return w
}

// The same ID token presented twice, on the same or another challenge, is refused.
func TestUpstreamTokenIsSpentOnce(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a, b := w.hold("a"), w.hold("b")
	stA, stB := w.statement(a.ID), w.statement(b.ID)
	res, err := w.up.CompleteRequest(w.ctx, w.confirmAs(w.owner, stA.ChallengeID, strong("owner")), w.binder)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.conf.Complete(w.ctx, res, core.ClientInfo{}); err != nil {
		t.Fatal(err)
	}
	// Again on the same challenge.
	_, err = w.conf.Complete(w.ctx, res, core.ClientInfo{})
	w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedReplay)
	// On another challenge.
	other := res
	other.Challenge = core.ConfirmChallengeID(stB.ChallengeID)
	_, err = w.conf.Complete(w.ctx, other, core.ClientInfo{})
	w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedNonce)
	if w.status(b.ID) != core.ApprovalPending {
		t.Fatal("b decided")
	}
	// The consumed set holds the token whatever the challenge: a second step-up challenge confirmed with a token of
	// the same text would be refused there (checked here by presenting it again after the challenge row is reset).
	w.exec(`UPDATE confirm_challenges SET used_at = NULL WHERE id = '` + stA.ChallengeID + `'`)
	w.exec(`UPDATE oidc_links SET last_auth_at = NULL`)
	_, err = w.conf.Complete(w.ctx, res, core.ClientInfo{})
	w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedReplay)
}

// auth_time missing, older than the challenge minus the skew, or in the future beyond it is refused with
// confirmation_stale; a provider that reuses its session (ignoring prompt=login) is refused too.
func TestUpstreamAuthTimeMustBeFresh(t *testing.T) {
	w := upstreamWorld(t, opts{})
	for _, f := range []fakes.OIDCFault{fakes.FaultNoAuthTime, fakes.FaultStaleAuthTime, fakes.FaultFutureAuthTime} {
		a := w.hold(string(f))
		st := w.statement(a.ID)
		w.op.Inject(f)
		err := w.callback(w.confirmAs(w.owner, st.ChallengeID, strong("owner")))
		w.wantFailure(err, problem.ConfirmationStale, audit.ConfirmFailedAuthTime)
		if w.status(a.ID) != core.ApprovalPending {
			t.Fatalf("%s: decided", f)
		}
	}
	// The owner's provider session is from the link (minutes ago now): a provider that answers from it.
	w.clock.Advance(10 * time.Minute)
	a := w.hold("reuse")
	st := w.statement(a.ID)
	err := w.callback(w.confirmAs(w.owner, st.ChallengeID, fakes.OIDCLogin{Subject: "owner", ReuseSession: true}))
	w.wantFailure(err, problem.ConfirmationStale, audit.ConfirmFailedAuthTime)
}

// Two challenges created within the skew, where the fake reuses one authentication for both, confirm the first and
// refuse the second.
func TestUpstreamOneAuthenticationConfirmsOneChallenge(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a, b := w.hold("a"), w.hold("b")
	stA, stB := w.statement(a.ID), w.statement(b.ID)
	w.clock.Advance(time.Second)
	if err := w.callback(w.confirmAs(w.owner, stA.ChallengeID, strong("owner"))); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(5 * time.Second)
	err := w.callback(w.confirmAs(w.owner, stB.ChallengeID, fakes.OIDCLogin{Subject: "owner", ReuseSession: true}))
	w.wantFailure(err, problem.ConfirmationStale, audit.ConfirmFailedAuthTime)
	if w.status(a.ID) != core.ApprovalApproved || w.status(b.ID) != core.ApprovalPending {
		t.Fatalf("a %s, b %s", w.status(a.ID), w.status(b.ID))
	}
}

// A skew above 120 s is refused at save.
func TestUpstreamSkewIsCapped(t *testing.T) {
	w := newWorld(t, opts{})
	for _, s := range []int{121, 600} {
		_, err := w.update(upstream.ProviderInput{SkewSeconds: &s})
		code(t, err, problem.InvalidInput)
	}
	ok := 120
	if _, err := w.update(upstream.ProviderInput{SkewSeconds: &ok}); err != nil {
		t.Fatal(err)
	}
}

// Sub of another user, acr not in acr_any, amr not meeting amr_any: refused, each with a confirm.failed entry and its
// reason.
func TestUpstreamIdentityAndStrengthAreChecked(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a := w.hold("bob signs")
	st := w.statement(a.ID)
	err := w.callback(w.confirmAs(w.owner, st.ChallengeID, strong("bob")))
	w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedLink)

	st = w.statement(a.ID)
	err = w.callback(w.confirmAs(w.owner, st.ChallengeID, fakes.OIDCLogin{Subject: "owner", AMR: []string{"otp"}}))
	w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedACRAMR)

	acr := []string{"urn:strong"}
	if _, err := w.update(upstream.ProviderInput{ACRAny: &acr}); err != nil {
		t.Fatal(err)
	}
	st = w.statement(a.ID)
	err = w.callback(w.confirmAs(w.owner, st.ChallengeID, fakes.OIDCLogin{Subject: "owner", AMR: []string{"hwk"}, ACR: "urn:weak"}))
	w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedACRAMR)
	if w.status(a.ID) != core.ApprovalPending {
		t.Fatal("decided")
	}
	st = w.statement(a.ID)
	if err := w.callback(w.confirmAs(w.owner, st.ChallengeID, fakes.OIDCLogin{Subject: "owner", AMR: []string{"hwk"}, ACR: "urn:strong"})); err != nil {
		t.Fatal(err)
	}
}

// With neither acr_any nor amr_any configured, or a token whose amr is only pwd: refused unless allow_password_only is
// set.
func TestUpstreamPasswordOnlyIsRefusedByDefault(t *testing.T) {
	w := upstreamWorld(t, opts{amrAny: []string{}})
	a := w.hold("x")
	st := w.statement(a.ID)
	err := w.callback(w.confirmAs(w.owner, st.ChallengeID, strong("owner")))
	w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedPasswordOnly)

	pwd := []string{"pwd", "hwk"}
	if _, err := w.update(upstream.ProviderInput{AMRAny: &pwd}); err != nil {
		t.Fatal(err)
	}
	st = w.statement(a.ID)
	err = w.callback(w.confirmAs(w.owner, st.ChallengeID, fakes.OIDCLogin{Subject: "owner", AMR: []string{"pwd"}}))
	w.wantFailure(err, problem.UpstreamAuthFailed, audit.ConfirmFailedPasswordOnly)

	w.setMethod(core.ConfirmUpstream, true)
	st = w.statement(a.ID)
	if err := w.callback(w.confirmAs(w.owner, st.ChallengeID, fakes.OIDCLogin{Subject: "owner", AMR: []string{"pwd"}})); err != nil {
		t.Fatalf("allowed password-only: %v", err)
	}
}

// A callback in another browser (no binder cookie), after exp, or after the method changed: refused.
func TestUpstreamCallbackBindingExpiryAndMethod(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a := w.hold("x")
	st := w.statement(a.ID)
	q := w.confirmAs(w.owner, st.ChallengeID, strong("owner"))
	w.wantFailure(w.callbackWith(q, ""), problem.UpstreamAuthFailed, audit.ConfirmFailedBinder)
	w.wantFailure(w.callbackWith(w.confirmAs(w.owner, st.ChallengeID, strong("owner")), "another-browser"),
		problem.UpstreamAuthFailed, audit.ConfirmFailedBinder)

	// After exp: the round trip and the challenge end at the challenge's expiry (at most five minutes).
	q = w.confirmAs(w.owner, st.ChallengeID, strong("owner"))
	w.clock.Advance(confirmTTL + time.Second)
	if err := w.callback(q); kelso.CodeOf(err) != problem.UpstreamAuthFailed {
		t.Fatalf("after exp: %v", err)
	}
	if w.status(a.ID) != core.ApprovalPending {
		t.Fatal("decided after exp")
	}

	// After the method changed.
	st = w.statement(a.ID)
	q = w.confirmAs(w.owner, st.ChallengeID, strong("owner"))
	w.setMethod(core.ConfirmPasskey, false)
	w.wantFailure(w.callback(q), problem.ConfirmationMethodMismatch, audit.ConfirmFailedMethod)
	if w.status(a.ID) != core.ApprovalPending {
		t.Fatal("decided after the method changed")
	}
}

// A passkey assertion in upstream mode, and an upstream confirmation in passkey mode: confirmation_method_mismatch, and
// no state changes.
func TestConfirmationMethodIsExclusive(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a := w.hold("x")
	st := w.statement(a.ID)
	// A passkey approve submitted in upstream mode.
	ev, err := evidence.Evidence{ST: st.Statement, Who: string(w.ownerID), Cred: []byte("cred"),
		WA: evidence.Assertion{AD: []byte("ad"), CDJ: []byte("{}"), Sig: []byte("sig")}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.apr.Decide(w.ctx, w.owner, core.DecisionInput{IDs: []core.ApprovalID{a.ID}, Verdict: approvals.VerdictApprove,
		ChallengeID: st.ChallengeID, Evidence: ev})
	code(t, err, problem.ConfirmationMethodMismatch)
	// A passkey step-up in upstream mode: neither options nor an assertion.
	req, h := w.stepUpRequest("a")
	_, err = w.authn.StepUpOptions(w.ctx, w.owner, req, h)
	code(t, err, problem.ConfirmationMethodMismatch)
	err = w.authn.VerifyStepUp(w.ctx, w.owner, h, core.StepUpAssertion{ChallengeID: st.ChallengeID, CredentialID: []byte("c"),
		AuthenticatorData: []byte("a"), ClientDataJSON: []byte("{}"), Signature: []byte("s")})
	code(t, err, problem.ConfirmationMethodMismatch)
	// Nothing changed: the statement's challenge still confirms upstream.
	if err := w.callback(w.confirmAs(w.owner, st.ChallengeID, strong("owner"))); err != nil {
		t.Fatalf("after the refusals: %v", err)
	}

	// Passkey mode: an upstream step-up form and an upstream round trip are refused.
	w.setMethod(core.ConfirmPasskey, false)
	step := w.newStepUpRow(core.ConfirmUpstream, h)
	err = w.authn.VerifyStepUp(w.ctx, w.owner, h, core.StepUpAssertion{ChallengeID: step, Method: string(core.ConfirmUpstream)})
	code(t, err, problem.ConfirmationMethodMismatch)
	if got := w.confirmStatus(w.owner, step); got != core.ConfirmStatusConfirmed {
		t.Fatalf("the upstream step-up changed: %s", got)
	}
}

// An upstream step-up confirmed for request A can't be spent for request B, and is spent once; the poll shows it
// confirmed.
func TestUpstreamStepUpIsBoundToItsRequest(t *testing.T) {
	w := upstreamWorld(t, opts{})
	ch := w.stepUpChallenge(w.owner, "a")
	if ch.Begin == nil || ch.Method != core.ConfirmUpstream {
		t.Fatalf("challenge %+v", ch)
	}
	if got := w.confirmStatus(w.owner, string(ch.ID)); got != core.ConfirmStatusPending {
		t.Fatalf("status %s", got)
	}
	up := core.StepUpAssertion{ChallengeID: string(ch.ID), Method: string(core.ConfirmUpstream)}
	_, hashA := w.stepUpRequest("a")
	_, hashB := w.stepUpRequest("b")
	// Not confirmed yet: refused.
	code(t, w.authn.VerifyStepUp(w.ctx, w.owner, hashA, up), problem.StepUpRequired)
	if err := w.callback(w.confirmAs(w.owner, string(ch.ID), strong("owner"))); err != nil {
		t.Fatal(err)
	}
	if got := w.confirmStatus(w.owner, string(ch.ID)); got != core.ConfirmStatusConfirmed {
		t.Fatalf("status %s", got)
	}
	code(t, w.authn.VerifyStepUp(w.ctx, w.owner, hashB, up), problem.StepUpRequired)
	// Another session of the same user can't spend it either.
	other := w.owner
	other.WebSession = w.signIn("owner").Principal.WebSession
	code(t, w.authn.VerifyStepUp(w.ctx, other, hashA, up), problem.StepUpRequired)
	if err := w.authn.VerifyStepUp(w.ctx, w.owner, hashA, up); err != nil {
		t.Fatalf("spend for A: %v", err)
	}
	code(t, w.authn.VerifyStepUp(w.ctx, w.owner, hashA, up), problem.StepUpRequired)
}

// Provider unavailable: approvals and step-ups fail with upstream_unavailable and nothing else accepts them.
func TestUpstreamUnavailableFailsClosed(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a := w.hold("x")
	st := w.statement(a.ID)
	q := w.confirmAs(w.owner, st.ChallengeID, strong("owner"))
	w.op.Inject(fakes.FaultServerError)
	code(t, w.callback(q), problem.UpstreamUnavailable)
	step := w.stepUpChallenge(w.owner, "a")
	q = w.confirmAs(w.owner, string(step.ID), strong("owner"))
	w.op.Inject(fakes.FaultServerError)
	code(t, w.callback(q), problem.UpstreamUnavailable)
	for _, r := range w.failures() {
		t.Fatalf("an outage is no refusal of the person: confirm.failed %s", r)
	}
	// No fallback: a passkey path is refused, and nothing was decided or confirmed. Presenting the step-up the outage
	// left unconfirmed is refused as such.
	_, h := w.stepUpRequest("a")
	code(t, w.authn.VerifyStepUp(w.ctx, w.owner, h, core.StepUpAssertion{ChallengeID: string(step.ID),
		Method: string(core.ConfirmUpstream)}), problem.StepUpRequired)
	req, _ := w.stepUpRequest("a")
	_, err := w.authn.StepUpOptions(w.ctx, w.owner, req, h)
	code(t, err, problem.ConfirmationMethodMismatch)
	if w.status(a.ID) != core.ApprovalPending || w.confirmStatus(w.owner, string(step.ID)) != core.ConfirmStatusPending {
		t.Fatal("something was confirmed")
	}
	if f := w.failures(); len(f) != 1 || f[0] != audit.ConfirmFailedUnconfirmed {
		t.Fatalf("confirm.failed %v", f)
	}
}

// Concurrent callbacks for one approval execute it once.
func TestUpstreamConcurrentCallbacksDecideOnce(t *testing.T) {
	w := upstreamWorld(t, opts{})
	a := w.hold("x")
	st := w.statement(a.ID)
	const n = 4
	results := make([]upstream.Result, n)
	for i := range n {
		w.clock.Advance(time.Second) // each a distinct fresh sign-in
		r, err := w.up.CompleteRequest(w.ctx, w.confirmAs(w.owner, st.ChallengeID, strong("owner")), w.binder)
		if err != nil {
			t.Fatal(err)
		}
		results[i] = r
	}
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = w.conf.Complete(w.ctx, results[i], core.ClientInfo{})
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("%d callbacks succeeded: %v", ok, errs)
	}
	got, err := w.apr.Get(w.ctx, w.wsp, a.ID)
	if err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("approval %+v %v", got, err)
	}
	decided := 0
	for _, e := range w.audit.Entries() {
		if e.Event == audit.EventApprovalDecided {
			decided++
		}
	}
	if decided != 1 {
		t.Fatalf("%d approval.decided entries", decided)
	}
}

// In passkey mode the Confirmer is the approval service's passkey one: an approve with a passkey and a passkey step-up
// work through it, and a link by a signed-in user is confirmed with a passkey before its round trip spends it.
func TestPasskeyModeThroughTheConfirmer(t *testing.T) {
	w := newWorld(t, opts{})
	key := webauthntest.New(origin, rpID, webauthntest.ES256)
	w.enrolPasskey(w.ownerID, key)
	a := w.hold("x")
	st := w.statement(a.ID)
	options, _ := json.Marshal(map[string]any{"challenge": b64(st.Challenge[:]), "rpId": rpID})
	as, err := key.AssertRaw(options)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := evidence.Evidence{ST: st.Statement, Who: string(w.ownerID), Cred: as.CredentialID,
		WA: evidence.Assertion{AD: as.AuthenticatorData, CDJ: as.ClientDataJSON, Sig: as.Signature}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.apr.Decide(w.ctx, w.owner, core.DecisionInput{IDs: []core.ApprovalID{a.ID}, Verdict: approvals.VerdictApprove,
		ChallengeID: st.ChallengeID, Evidence: ev}); err != nil {
		t.Fatalf("passkey approve: %v", err)
	}
	// A step-up through POST /v1/confirm in passkey mode answers with WebAuthn options.
	req, h := w.stepUpRequest("a")
	ch, err := w.conf.CreateStepUp(w.ctx, w.owner, req, h)
	if err != nil || ch.Options == nil || ch.Method != core.ConfirmPasskey {
		t.Fatalf("step-up %+v %v", ch, err)
	}
	sa, err := key.AssertRaw(ch.Options.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.authn.VerifyStepUp(w.ctx, w.owner, h, core.StepUpAssertion{ChallengeID: string(ch.ID), CredentialID: sa.CredentialID,
		AuthenticatorData: sa.AuthenticatorData, ClientDataJSON: sa.ClientDataJSON, Signature: sa.Signature}); err != nil {
		t.Fatalf("passkey step-up: %v", err)
	}
	// An upstream confirmation of an approval is refused in passkey mode.
	b := w.hold("y")
	stB := w.statement(b.ID)
	_, err = w.up.BeginFor(w.ctx, beginConfirm(w, stB.ChallengeID))
	code(t, err, problem.ConfirmationMethodMismatch)

	// An app of the owner's acts as them, and links no identity.
	app := w.owner
	app.App, app.WebSession, app.Family = "app_x", "", core.FamilyID(ids.New(ids.PrefixFamily))
	_, err = w.conf.LinkBound(w.ctx, app, string(w.idp))
	code(t, err, problem.InsufficientScope)

	// Linking a second identity: the link challenge is confirmed with a passkey, then the round trip spends it.
	bound, err := w.conf.LinkBound(w.ctx, w.owner, string(w.idp))
	if err != nil {
		t.Fatal(err)
	}
	link, err := w.conf.Create(w.ctx, w.owner, core.ConfirmLink, string(w.idp), bound, time.Time{})
	if err != nil || link.Options == nil {
		t.Fatalf("link challenge %+v %v", link, err)
	}
	beginLink := func() map[string]string {
		return w.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamLink, Challenge: link.ID},
			User: w.ownerID, Session: w.owner.WebSession}, strong("owner-2"))
	}
	completeLink := func() error {
		res, err := w.up.CompleteRequest(w.ctx, beginLink(), w.binder)
		if err != nil {
			return err
		}
		_, err = w.authn.CompleteUpstream(w.ctx, res, core.ClientInfo{RemoteAddr: "192.0.2.7"})
		return err
	}
	if err := completeLink(); err == nil {
		t.Fatal("an unconfirmed link was made")
	}
	la, err := key.Assert(link.Options.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.conf.ConfirmPasskey(w.ctx, w.owner, string(link.ID), la, core.ClientInfo{RemoteAddr: "192.0.2.7"}); err != nil {
		t.Fatalf("confirm link: %v", err)
	}
	if err := completeLink(); err != nil {
		t.Fatalf("link: %v", err)
	}
	links, err := w.up.Links(w.ctx, w.ownerID)
	if err != nil || len(links) != 2 {
		t.Fatalf("links %v %v", links, err)
	}
	// In upstream mode a session alone can't start a link.
	w.setMethod(core.ConfirmUpstream, false)
	_, err = w.conf.Create(w.ctx, w.owner, core.ConfirmLink, string(w.idp), bound, time.Time{})
	code(t, err, problem.ConfirmationMethodMismatch)
}

// The CLI's hand-off in upstream mode (ADR-0027 §2.6): the CLI creates the step-up, the same user's browser confirms
// it at the provider, the CLI polls GET /v1/confirm and repeats its request with the upstream form.
func TestUpstreamStepUpHandOffFromTheCLI(t *testing.T) {
	w := upstreamWorld(t, opts{})
	dev := core.PrincipalID(ids.New(ids.PrefixDevice))
	cli := core.Principal{Workspace: w.wsp, ID: dev, Kind: "device", Level: core.LevelStandard, Roles: []string{"owner"},
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(w.ownerID), dev}}, Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	ch := w.stepUpChallenge(cli, "a")
	// Another user's session can't see or begin it.
	bob := w.sessionPrincipal(w.bobID, w.signIn("bob").Principal.WebSession)
	_, _, _, err := w.conf.Status(w.ctx, bob, string(ch.ID))
	code(t, err, problem.NotFound)
	if _, err := w.up.BeginFor(w.ctx, upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Workspace: w.wsp,
		Purpose: core.UpstreamConfirm, Challenge: ch.ID}, User: w.bobID, Session: bob.WebSession}); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("bob began the owner's hand-off: %v", err)
	}
	if err := w.callback(w.confirmAs(w.owner, string(ch.ID), strong("owner"))); err != nil {
		t.Fatal(err)
	}
	if got := w.confirmStatus(cli, string(ch.ID)); got != core.ConfirmStatusConfirmed {
		t.Fatalf("the CLI's poll: %s", got)
	}
	_, h := w.stepUpRequest("a")
	up := core.StepUpAssertion{ChallengeID: string(ch.ID), Method: string(core.ConfirmUpstream)}
	// The browser's session didn't create it, so it can't spend it; the CLI can, once.
	code(t, w.authn.VerifyStepUp(w.ctx, w.owner, h, up), problem.StepUpRequired)
	if err := w.authn.VerifyStepUp(w.ctx, cli, h, up); err != nil {
		t.Fatalf("CLI spend: %v", err)
	}
	code(t, w.authn.VerifyStepUp(w.ctx, cli, h, up), problem.StepUpRequired)
}
