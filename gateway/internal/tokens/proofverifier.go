package tokens

import (
	"context"
	"errors"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Errors of VerifyProof, for errors.Is. Every refusal is one of them or an internal error; none carries the proof.
var (
	// ErrDPoPProof: the proof is malformed, not signed by its embedded key, or names another method, URL, time or
	// access token.
	ErrDPoPProof = errProof
	// ErrDPoPNonce: server nonces are on and the proof lacks a current one. The caller answers with the
	// DPoP-Nonce header from Service.DPoPNonce (RFC 9449 §8: error use_dpop_nonce) and the client retries.
	ErrDPoPNonce = errUseNonce
	// ErrDPoPReplay: the proof's jti was seen inside the proof window.
	ErrDPoPReplay = errReplay
)

// ProofRequest is what a DPoP proof is checked against.
type ProofRequest struct {
	// Proof is the DPoP header: exactly one, as sent.
	Proof string
	// Method is the request method (htm), e.g. "POST".
	Method string
	// URL is the request URL (htu) as the server computes it: its own configured origin and the request path,
	// never the Host header or a forwarded URL taken from the request. Query and fragment are ignored, scheme and
	// host compare case-insensitively and default ports are dropped (RFC 9449 §4.3).
	URL string
	// AccessToken, when set, is the access token presented with the proof; the proof must carry ath =
	// base64url(SHA-256(token)). When empty, a proof with ath is refused.
	AccessToken string
}

// VerifyProof checks a DPoP proof (RFC 9449 §4.3) for a request of workspace ten and returns the RFC 7638 thumbprint
// (base64url) of its key: typ dpop+jwt, the public key in jwk (EdDSA or ES256, no kid), the signature, htm and htu,
// iat within ProofWindow (and at most 5 s ahead), ath, the server nonce when nonces are on, and the jti, which is
// recorded so the same proof is refused for ProofWindow. The replay cache is per process.
//
// The jti is spent as soon as the proof verifies, before the caller checks the thumbprint against what it expects:
// callers that verify proofs for unauthenticated requests (starting a web session) must rate-limit them, as the
// access-token paths of this package do by checking the credential first.
func (s *Service) VerifyProof(ctx context.Context, wsp core.WorkspaceID, req ProofRequest) (string, error) {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return "", errors.New("tokens: malformed workspace")
	}
	if req.Proof == "" || req.Method == "" {
		return "", ErrDPoPProof
	}
	pr, err := s.verifyProof(ctx, proofInput{wsp: wsp, proof: req.Proof, method: req.Method, url: req.URL, accessToken: req.AccessToken})
	if err != nil {
		return "", err
	}
	if err := s.spend(&pr); err != nil {
		return "", err
	}
	return pr.jkt, nil
}

// WorkspaceProofVerifier verifies DPoP proofs sent without an access token for one workspace: the proofs a web session
// is bound to at sign-in and presents on every request (22 Authentication to the API). It implements
// authn.ProofVerifier.
type WorkspaceProofVerifier struct {
	s   *Service
	wsp core.WorkspaceID
}

// ProofVerifier returns the DPoP proof verifier of workspace ten (the gateway's one workspace).
func (s *Service) ProofVerifier(wsp core.WorkspaceID) *WorkspaceProofVerifier {
	return &WorkspaceProofVerifier{s: s, wsp: wsp}
}

// VerifyProof checks a proof made without an access token (no ath) for method and url, which the caller computes
// from its own origin and the request path. See Service.VerifyProof.
func (v *WorkspaceProofVerifier) VerifyProof(ctx context.Context, proof, method, url string) (string, error) {
	return v.s.VerifyProof(ctx, v.wsp, ProofRequest{Proof: proof, Method: method, URL: url})
}
