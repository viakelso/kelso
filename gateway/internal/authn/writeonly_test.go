package authn_test

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/grant/jcs"
)

const providerSecret = "s3cr3t-provider-client-secret-7Hq2"

// setIdP is a step-up request that carries a write-only value: a provider's client_secret.
func setIdP(secret string) core.StepUpRequest {
	body, _ := json.Marshal(map[string]any{"issuer": "https://login.example.com", "client_id": "kelso",
		"client_auth": "client_secret_basic", "client_secret": secret})
	return core.StepUpRequest{Workspace: testWorkspace, Method: http.MethodPut, Route: "/v1/admin/identity-providers/{idp}",
		Params: map[string]string{"idp": "idp_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, Body: body}
}

// A step-up binds a write-only value by its digest: no challenge row holds the secret, the hand-off shows the digest
// and hashes to the bound hash, and the step-up is refused for the same request with another secret.
func TestStepUpWriteOnlyValueIsBoundByDigest(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	h := hashReq(setIdP(providerSecret))
	if h == hashReq(setIdP(providerSecret+"x")) {
		t.Fatal("another secret has the same request hash")
	}

	a := w.stepUp(p, h, w.key)
	if rows, holding := storetest.ChallengesHolding(t, w.db, providerSecret); rows == 0 || holding != 0 {
		t.Fatalf("%d of %d challenge rows hold the secret", holding, rows)
	}

	// The hand-off shows the bound form: the digest, which hashes to the bound hash as it is.
	opts, err := w.svc.StepUpOptions(w.ctx, p, setIdP(providerSecret), h)
	if err != nil {
		t.Fatal(err)
	}
	ho, err := w.svc.StepUpHandOff(w.ctx, p, opts.ChallengeID)
	if err != nil {
		t.Fatal(err)
	}
	shown, _ := json.Marshal(ho.Request)
	if strings.Contains(string(shown), providerSecret) || !strings.Contains(string(shown), `"client_secret":"sha256:`) {
		t.Fatalf("hand-off request %s", shown)
	}
	c, err := jcs.Canonicalize(shown)
	if err != nil || sha256.Sum256(c) != h {
		t.Fatalf("the shown request does not hash to the bound hash (%v)", err)
	}

	// The same request with another secret: refused, and the step-up is spent by the attempt.
	other, err := authn.StepUpRequestHash(setIdP("another-secret"))
	if err != nil {
		t.Fatal(err)
	}
	code(t, w.svc.VerifyStepUp(w.ctx, p, other, a), problem.StepUpRequired)
	code(t, w.svc.VerifyStepUp(w.ctx, p, h, a), problem.StepUpRequired)
	b := w.stepUp(p, h, w.key)
	if err := w.svc.VerifyStepUp(w.ctx, p, h, b); err != nil {
		t.Fatal(err)
	}
}

// The summary a step-up stores and logs is built from the bound request: a write-only value a route lists among its
// fields shows as its digest, never the secret.
func TestStepUpSummaryShowsTheDigest(t *testing.T) {
	w := newWorld(t)
	defer authn.SetStepUpFields("PUT /v1/admin/identity-providers/{idp}", "client_id", "client_secret")()
	p, _ := w.auth(w.mustEnrol().Cookie)
	h := hashReq(setIdP(providerSecret))
	a := w.stepUp(p, h, w.key)
	if rows, holding := storetest.ChallengesHolding(t, w.db, providerSecret); rows == 0 || holding != 0 {
		t.Fatalf("%d of %d challenge rows hold the secret", holding, rows)
	}
	if err := w.svc.VerifyStepUp(w.ctx, p, h, a); err != nil {
		t.Fatal(err)
	}
	ups := w.events(authn.EventStepUp)
	if len(ups) != 1 || strings.Contains(dump(ups), providerSecret) || !strings.Contains(dump(ups), `client_secret: \"sha256:`) {
		t.Fatalf("step_up entries: %s", dump(ups))
	}
}

// Write-only is a position in the route's schema, not a name: the provider's client_secret (whose value here is an
// object, bound whole) is bound by its digest, while a client_secret key elsewhere in the body is a plain value,
// held and hashed as it is. (The body's keys are the route's own, as a step-up body's must be; their values' shapes
// are the route's decoder's to refuse.)
func TestStepUpWriteOnlyByPosition(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	req := func(nested string) core.StepUpRequest {
		r := setIdP(providerSecret)
		r.Body, _ = json.Marshal(map[string]any{"issuer": "https://login.example.com",
			"client_secret": map[string]any{"value": "obj3ct-secret-9Zx"},
			"display_name":  map[string]any{"client_secret": nested},
			"accept_hosts":  []any{map[string]any{"client_secret": "in-array-plain-4Kp"}}})
		return r
	}
	h := hashReq(req("n3sted-plain-2Qw"))
	if h == hashReq(req("n3sted-plain-other")) {
		t.Fatal("another nested value has the same request hash")
	}
	w.stepUp(p, h, w.key)
	if rows, holding := storetest.ChallengesHolding(t, w.db, "obj3ct-secret-9Zx"); rows == 0 || holding != 0 {
		t.Fatalf("the write-only value: %d of %d challenge rows hold it", holding, rows)
	}
	for _, s := range []string{"n3sted-plain-2Qw", "in-array-plain-4Kp"} {
		if rows, holding := storetest.ChallengesHolding(t, w.db, s); rows == 0 || holding == 0 {
			t.Fatalf("%s, off the write-only position: %d of %d challenge rows hold it", s, holding, rows)
		}
	}
}

// A personal policy's rules are free-form: a rule matching args.url (or naming a token) is shown to the person who
// approves the change, in the hand-off and the summary, as it is.
func TestStepUpPolicyRulesShownInClear(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	const hook = "https://hooks.example.org/allowed-7Rk"
	body, _ := json.Marshal(map[string]any{"rules": []any{map[string]any{
		"match": map[string]any{"args": map[string]any{"url": hook, "token": "tok-name-3Vb", "code": "c0de"}}, "verdict": "allow"}}})
	req := core.StepUpRequest{Workspace: testWorkspace, Method: http.MethodPut, Route: "/v1/connections/{connection}/policy",
		Params: map[string]string{"connection": "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, Body: body}
	h := hashReq(req)
	opts, err := w.svc.StepUpOptions(w.ctx, p, req, h)
	if err != nil {
		t.Fatal(err)
	}
	ho, err := w.svc.StepUpHandOff(w.ctx, p, opts.ChallengeID)
	if err != nil {
		t.Fatal(err)
	}
	shown, _ := json.Marshal(ho.Request)
	for _, v := range []string{hook, "tok-name-3Vb", `"code":"c0de"`} {
		if !strings.Contains(string(shown), v) {
			t.Fatalf("the hand-off hides %s: %s", v, shown)
		}
	}
	if strings.Contains(string(shown), "sha256:") {
		t.Fatalf("the hand-off digests a free-form value: %s", shown)
	}
	a := w.stepUp(p, h, w.key)
	if err := w.svc.VerifyStepUp(w.ctx, p, h, a); err != nil {
		t.Fatal(err)
	}
	// The summary shows the rules as they are (cut at 80 runes, so the token and the code, which sort first).
	if ups := w.events(authn.EventStepUp); len(ups) != 1 || !strings.Contains(dump(ups), "tok-name-3Vb") ||
		!strings.Contains(dump(ups), "c0de") || strings.Contains(dump(ups), "sha256:") {
		t.Fatalf("step_up entries: %s", dump(ups))
	}
}
