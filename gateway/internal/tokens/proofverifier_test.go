package tokens_test

import (
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// The web-session binding of ID uses the workspace verifier.
var _ authn.ProofVerifier = (*tokens.WorkspaceProofVerifier)(nil)

func TestProofVerifierForWebSessions(t *testing.T) {
	e := setup(t)
	v := e.svc.ProofVerifier(e.wsp)
	const signIn = issuer + "/v1/auth/sign-in/finish"
	for _, k := range []*tokenstest.Key{tokenstest.NewEd25519(), tokenstest.NewES256()} {
		p := e.proof(k, "POST", signIn, tokenstest.ProofOpts{})
		jkt, err := v.VerifyProof(e.ctx, p, "POST", signIn)
		if err != nil || jkt != k.JKT() {
			t.Fatalf("%q %v, want %s", jkt, err, k.JKT())
		}
		if _, err := v.VerifyProof(e.ctx, p, "POST", signIn); !errors.Is(err, tokens.ErrDPoPReplay) {
			t.Fatalf("replay: %v", err)
		}
	}
	k := tokenstest.NewEd25519()
	// htu normalisation: case, default port, query.
	if _, err := v.VerifyProof(e.ctx, e.proof(k, "GET", "https://KELSO.test:443/v1/me", tokenstest.ProofOpts{}), "GET", issuer+"/v1/me?x=1"); err != nil {
		t.Fatalf("normalised htu: %v", err)
	}
	cases := map[string]struct{ proof, method, url string }{
		"method":     {e.proof(k, "GET", signIn, tokenstest.ProofOpts{}), "POST", signIn},
		"url":        {e.proof(k, "POST", issuer+"/v1/other", tokenstest.ProofOpts{}), "POST", signIn},
		"origin":     {e.proof(k, "POST", "https://evil.example/v1/auth/sign-in/finish", tokenstest.ProofOpts{}), "POST", signIn},
		"stale":      {e.proof(k, "POST", signIn, tokenstest.ProofOpts{IAT: e.clock.Now().Add(-2 * time.Minute)}), "POST", signIn},
		"future":     {e.proof(k, "POST", signIn, tokenstest.ProofOpts{IAT: e.clock.Now().Add(time.Minute)}), "POST", signIn},
		"typ":        {e.proof(k, "POST", signIn, tokenstest.ProofOpts{Typ: "JWT"}), "POST", signIn},
		"ath":        {e.proof(k, "POST", signIn, tokenstest.ProofOpts{AccessToken: "tok"}), "POST", signIn},
		"empty":      {"", "POST", signIn},
		"garbage":    {"a.b.c", "POST", signIn},
		"no method":  {e.proof(k, "", signIn, tokenstest.ProofOpts{}), "", signIn},
		"bad url":    {e.proof(k, "POST", signIn, tokenstest.ProofOpts{}), "POST", "/v1/auth/sign-in/finish"},
		"not a JWS":  {"eyJhbGciOiJub25lIn0..", "POST", signIn},
		"wrong kind": {k.ActorToken("agt_x", signIn, e.clock.Now(), 30*time.Second), "POST", signIn},
	}
	for name, c := range cases {
		if _, err := v.VerifyProof(e.ctx, c.proof, c.method, c.url); !errors.Is(err, tokens.ErrDPoPProof) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A refused proof doesn't spend its jti: the same jti in a valid proof still passes.
	jti := "jti-reused-after-refusal"
	if _, err := v.VerifyProof(e.ctx, e.proof(k, "GET", signIn, tokenstest.ProofOpts{JTI: jti}), "POST", signIn); err == nil {
		t.Fatal("wrong method accepted")
	}
	if _, err := v.VerifyProof(e.ctx, e.proof(k, "POST", signIn, tokenstest.ProofOpts{JTI: jti}), "POST", signIn); err != nil {
		t.Fatalf("jti burnt by a refused proof: %v", err)
	}
	// Malformed workspace.
	if _, err := e.svc.ProofVerifier("nope").VerifyProof(e.ctx, e.proof(k, "POST", signIn, tokenstest.ProofOpts{}), "POST", signIn); err == nil {
		t.Fatal("malformed workspace accepted")
	}
}

// With an access token the proof must carry its ath.
func TestVerifyProofWithAccessToken(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	url := issuer + "/v1/catalog"
	req := tokens.ProofRequest{Method: "GET", URL: url, AccessToken: "the-token"}
	req.Proof = e.proof(k, "GET", url, tokenstest.ProofOpts{})
	if _, err := e.svc.VerifyProof(e.ctx, e.wsp, req); !errors.Is(err, tokens.ErrDPoPProof) {
		t.Fatalf("no ath: %v", err)
	}
	req.Proof = e.proof(k, "GET", url, tokenstest.ProofOpts{AccessToken: "other"})
	if _, err := e.svc.VerifyProof(e.ctx, e.wsp, req); !errors.Is(err, tokens.ErrDPoPProof) {
		t.Fatalf("wrong ath: %v", err)
	}
	req.Proof = e.proof(k, "GET", url, tokenstest.ProofOpts{AccessToken: "the-token"})
	if jkt, err := e.svc.VerifyProof(e.ctx, e.wsp, req); err != nil || jkt != k.JKT() {
		t.Fatalf("%q %v", jkt, err)
	}
}

// Server nonces (on by default): a proof without the current nonce gets ErrDPoPNonce; the previous epoch's still
// works, older ones don't.
func TestVerifyProofNonces(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.DisableDPoPNonces = false })
	v := e.svc.ProofVerifier(e.wsp)
	k := tokenstest.NewEd25519()
	url := issuer + "/v1/me"
	try := func(n string) error {
		_, err := v.VerifyProof(e.ctx, e.proof(k, "GET", url, tokenstest.ProofOpts{Nonce: n}), "GET", url)
		return err
	}
	if err := try(""); !errors.Is(err, tokens.ErrDPoPNonce) {
		t.Fatalf("no nonce: %v", err)
	}
	n, err := e.svc.DPoPNonce(e.ctx, e.wsp)
	if err != nil {
		t.Fatal(err)
	}
	if err := try(n); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(5 * time.Minute)
	if err := try(n); err != nil {
		t.Fatalf("previous epoch: %v", err)
	}
	e.clock.Advance(5 * time.Minute)
	if err := try(n); !errors.Is(err, tokens.ErrDPoPNonce) {
		t.Fatalf("stale nonce: %v", err)
	}
}
