package confirm_test

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// An upstream step-up binds a write-only value (a provider's client_secret) by its digest: no challenge row holds
// the secret, and the confirmed step-up is refused for the same request with another secret.
func TestUpstreamStepUpWriteOnlyValueIsBoundByDigest(t *testing.T) {
	w := upstreamWorld(t, opts{})
	const secret = "s3cr3t-provider-client-secret-7Hq2"
	setIdP := func(secret string) (core.StepUpRequest, [32]byte) {
		body, _ := json.Marshal(map[string]any{"issuer": "https://login.example.com", "client_id": "kelso",
			"client_auth": "client_secret_basic", "client_secret": secret})
		req := core.StepUpRequest{Workspace: string(w.wsp), Method: "PUT", Route: "/v1/admin/identity-providers/{idp}",
			Params: map[string]string{"idp": "idp_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, Body: body}
		h, err := authn.StepUpRequestHash(req)
		if err != nil {
			t.Fatal(err)
		}
		return req, h
	}
	req, h := setIdP(secret)
	ch, err := w.conf.CreateStepUp(w.ctx, w.owner, req, h)
	if err != nil {
		t.Fatal(err)
	}
	if rows, holding := storetest.ChallengesHolding(t, w.db, secret); rows == 0 || holding != 0 {
		t.Fatalf("%d of %d challenge rows hold the secret", holding, rows)
	}
	if err := w.callback(w.confirmAs(w.owner, string(ch.ID), strong("owner"))); err != nil {
		t.Fatal(err)
	}
	up := core.StepUpAssertion{ChallengeID: string(ch.ID), Method: string(core.ConfirmUpstream)}
	_, other := setIdP("another-secret")
	code(t, w.authn.VerifyStepUp(w.ctx, w.owner, other, up), problem.StepUpRequired)
	if err := w.authn.VerifyStepUp(w.ctx, w.owner, h, up); err != nil {
		t.Fatalf("spend: %v", err)
	}
}
