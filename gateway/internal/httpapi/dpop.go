package httpapi

import (
	"context"

	"viakelso.com/kelso/gateway/internal/authn"
)

// NonceSignal wraps the web-session DPoP proof verifier so a proof refused only for a missing or stale server nonce
// is answered as RFC 9449 §8 asks: invalid_dpop with error="use_dpop_nonce" and a fresh DPoP-Nonce header, so the
// browser retries with the nonce. authn reports every proof refusal as invalid_dpop without the cause; the wrapper
// marks the request instead. isNonce recognises the verifier's nonce error (tokens.ErrDPoPNonce).
func NonceSignal(v authn.ProofVerifier, isNonce func(error) bool) authn.ProofVerifier {
	return nonceSignal{v: v, isNonce: isNonce}
}

type nonceSignal struct {
	v       authn.ProofVerifier
	isNonce func(error) bool
}

func (n nonceSignal) VerifyProof(ctx context.Context, proof, method, url string) (string, error) {
	jkt, err := n.v.VerifyProof(ctx, proof, method, url)
	if err != nil && n.isNonce(err) {
		if ri, ok := ctx.Value(ctxKey{}).(*reqInfo); ok {
			ri.needNonce = true
		}
	}
	return jkt, err
}
