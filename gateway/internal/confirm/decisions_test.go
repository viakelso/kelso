package confirm_test

import (
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// Device and consent decisions in upstream mode. Each is a step-up over the decision's own hash (the device decision's
// hash the token service computes itself, the consent's the request as the gateway received it), confirmed at the
// provider and spent once by the decision it was made for.

const deviceClient = "kelso-device-test"

// tokenService is the real token service over the world's store, with the passkey service's VerifyStepUp (and so
// the Confirmer) behind device approvals.
func (w *world) tokenService() *tokens.Service {
	w.t.Helper()
	ts, err := tokens.New(tokens.Config{Issuer: origin, Clients: []tokens.Client{{ID: deviceClient,
		Grants: []string{tokens.GrantDeviceCode}, AllowBearer: true}}},
		tokens.Deps{Store: w.store, Keys: w.keys, Clock: w.clock, Audit: w.audit, StepUp: w.authn})
	if err != nil {
		w.t.Fatal(err)
	}
	return ts
}

// deviceCode starts a device request and returns its user code as shown.
func (w *world) deviceCode(ts *tokens.Service) string {
	w.t.Helper()
	g, err := ts.DeviceAuthorization(w.ctx, w.wsp, core.DeviceAuthorizationRequest{ClientID: deviceClient})
	if err != nil {
		w.t.Fatalf("device authorization: %v", err)
	}
	return g.UserCode
}

// deviceStepUp is the step-up request of a device approval as the confirm page sends it.
func (w *world) deviceStepUp(userCode, name string) (core.StepUpRequest, [32]byte) {
	w.t.Helper()
	body, _ := json.Marshal(map[string]any{"verdict": "approve", "device_name": name})
	req := core.StepUpRequest{Workspace: string(w.wsp), Method: "POST", Route: tokens.DeviceDecisionRoute,
		Params: map[string]string{"user_code": userCode}, Body: body}
	h, err := authn.StepUpRequestHash(req)
	if err != nil {
		w.t.Fatal(err)
	}
	want, err := tokens.DeviceDecisionHash(string(w.wsp), userCode, "approve", name)
	if err != nil || want != h {
		w.t.Fatalf("the page's request hash isn't the device decision's: %v", err)
	}
	return req, h
}

// confirmUpstream creates p's upstream step-up for req, confirms it at the provider, and returns the Kelso-Step-Up
// assertion that spends it.
func (w *world) confirmUpstream(p core.Principal, req core.StepUpRequest, h [32]byte) core.StepUpAssertion {
	w.t.Helper()
	ch, err := w.conf.CreateStepUp(w.ctx, p, req, h)
	if err != nil {
		w.t.Fatalf("step-up challenge: %v", err)
	}
	if err := w.callback(w.confirmAs(p, string(ch.ID), strong("owner"))); err != nil {
		w.t.Fatalf("callback: %v", err)
	}
	w.clock.Advance(1) // one authentication confirms one challenge: the next sign-in is a later one
	return core.StepUpAssertion{ChallengeID: string(ch.ID), Method: string(core.ConfirmUpstream)}
}

// A device decision in upstream mode is bound to its decision hash: a confirmation made for one user code, device name
// or verdict decides no other, a passkey assertion is the other method, and the right one decides the request it was
// made for, once.
func TestUpstreamDeviceDecisionIsBoundToItsHash(t *testing.T) {
	w := upstreamWorld(t, opts{})
	ts := w.tokenService()
	codeA, codeB := w.deviceCode(ts), w.deviceCode(ts)
	reqA, hA := w.deviceStepUp(codeA, "laptop")
	up := w.confirmUpstream(w.owner, reqA, hA)
	approve := func(code, name string, a core.StepUpAssertion) error {
		_, err := ts.DecideDeviceAuthorization(w.ctx, w.owner, code, core.DeviceDecision{Verdict: "approve",
			DeviceName: name, StepUp: &a})
		return err
	}
	code(t, approve(codeB, "laptop", up), problem.StepUpRequired) // another request
	code(t, approve(codeA, "phone", up), problem.StepUpRequired)  // another name
	code(t, approve(codeA, "", up), problem.StepUpRequired)       // no name
	passkey := core.StepUpAssertion{ChallengeID: up.ChallengeID}  // the passkey form of the same challenge
	code(t, approve(codeA, "laptop", passkey), problem.ConfirmationMethodMismatch)
	// The other session of the same user didn't make it.
	other := w.sessionPrincipal(w.ownerID, w.signIn("owner").Principal.WebSession)
	_, err := ts.DecideDeviceAuthorization(w.ctx, other, codeA, core.DeviceDecision{Verdict: "approve", DeviceName: "laptop", StepUp: &up})
	code(t, err, problem.StepUpRequired)
	for _, c := range []string{codeA, codeB} {
		if d, err := ts.GetDeviceAuthorization(w.ctx, w.owner, c); err != nil || d.Status != "pending" {
			t.Fatalf("a refused decision decided %s: %+v %v", c, d, err)
		}
	}
	d, err := ts.DecideDeviceAuthorization(w.ctx, w.owner, codeA, core.DeviceDecision{Verdict: "approve", DeviceName: "laptop", StepUp: &up})
	if err != nil || d.Status != "approved" {
		t.Fatalf("approve: %+v %v", d, err)
	}
	// Spent: it decides nothing else, even a request for the same name.
	code(t, approve(codeB, "laptop", up), problem.StepUpRequired)
	// A deny needs no confirmation in either method.
	if d, err := ts.DecideDeviceAuthorization(w.ctx, w.owner, codeB, core.DeviceDecision{Verdict: "deny"}); err != nil || d.Status != "denied" {
		t.Fatalf("deny: %+v %v", d, err)
	}
}

// A consent decision in upstream mode is bound to its decision hash, the request the gateway received (POST
// /v1/auth/authorize/decision): a confirmation made to sign a client in at the standard level can't allow the top
// level, another client, scope or redirect, and the one made for the request allows it once.
func TestUpstreamConsentDecisionIsBoundToItsHash(t *testing.T) {
	w := upstreamWorld(t, opts{})
	consent := func(change func(map[string]any)) (core.StepUpRequest, [32]byte) {
		body := map[string]any{"verdict": "allow", "response_type": "code", "client_id": authn.CLIClientID,
			"redirect_uri": "http://127.0.0.1:4711/cb", "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGUMb3s1oA",
			"code_challenge_method": "S256", "state": "s1", "scope": "ops:read", "resource": origin + "/v1",
			"kelso_level": "standard"}
		if change != nil {
			change(body)
		}
		b, _ := json.Marshal(body)
		req := core.StepUpRequest{Workspace: string(w.wsp), Method: "POST", Route: "/v1/auth/authorize/decision",
			Params: map[string]string{}, Body: b}
		h, err := authn.StepUpRequestHash(req)
		if err != nil {
			t.Fatal(err)
		}
		return req, h
	}
	req, h := consent(nil)
	up := w.confirmUpstream(w.owner, req, h)
	for name, change := range map[string]func(map[string]any){
		"top":          func(b map[string]any) { b["kelso_level"] = "top" },
		"other client": func(b map[string]any) { b["client_id"] = "someone-else" },
		"wider scope":  func(b map[string]any) { b["scope"] = "ops:read ops:write" },
		"redirect":     func(b map[string]any) { b["redirect_uri"] = "https://evil.example/cb" },
		"longer ttl":   func(b map[string]any) { b["kelso_ttl"] = 28800 },
	} {
		_, other := consent(change)
		if err := w.authn.VerifyStepUp(w.ctx, w.owner, other, up); kelso.CodeOf(err) != problem.StepUpRequired {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Five refusals reach the user's step-up failure limit, as for a passkey step-up; the next minute it is spent.
	w.clock.Advance(time.Minute)
	if err := w.authn.VerifyStepUp(w.ctx, w.owner, h, up); err != nil {
		t.Fatalf("the consent it was made for: %v", err)
	}
	code(t, w.authn.VerifyStepUp(w.ctx, w.owner, h, up), problem.StepUpRequired)
}
