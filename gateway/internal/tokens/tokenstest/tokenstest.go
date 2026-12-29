// Package tokenstest plays the client side of the token service in tests: DPoP keys that sign proofs (RFC 9449)
// and actor tokens (05 Agent identity), and PKCE pairs. It has no dependency on the tokens package, so tests of the
// service and of its callers (the HTTP layer, the CLI) can use it alike. Never use outside tests.
package tokenstest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"time"
)

var b64 = base64.RawURLEncoding

// Key is a client's DPoP key pair.
type Key struct {
	priv crypto.Signer
	alg  string
}

// NewEd25519 returns a fresh EdDSA key.
func NewEd25519() *Key {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &Key{priv: priv, alg: "EdDSA"}
}

// NewES256 returns a fresh P-256 key.
func NewES256() *Key {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &Key{priv: priv, alg: "ES256"}
}

// Public returns the public key.
func (k *Key) Public() crypto.PublicKey { return k.priv.Public() }

// JWK returns the public JWK members.
func (k *Key) JWK() map[string]string {
	switch p := k.priv.Public().(type) {
	case ed25519.PublicKey:
		return map[string]string{"crv": "Ed25519", "kty": "OKP", "x": b64.EncodeToString(p)}
	case *ecdsa.PublicKey:
		b, _ := p.Bytes()
		return map[string]string{"crv": "P-256", "kty": "EC", "x": b64.EncodeToString(b[1:33]), "y": b64.EncodeToString(b[33:])}
	}
	return nil
}

// JKT returns the RFC 7638 thumbprint.
func (k *Key) JKT() string {
	canon, _ := json.Marshal(k.JWK())
	sum := sha256.Sum256(canon)
	return b64.EncodeToString(sum[:])
}

// Sign builds a compact JWS over header and claims.
func (k *Key) Sign(header map[string]any, claims any) string {
	if header["alg"] == nil {
		header["alg"] = k.alg
	}
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	var sig []byte
	switch p := k.priv.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(p, []byte(input))
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256([]byte(input))
		der, _ := ecdsa.SignASN1(rand.Reader, p, sum[:])
		var rs struct{ R, S *big.Int }
		_, _ = asn1.Unmarshal(der, &rs)
		sig = make([]byte, 64)
		rs.R.FillBytes(sig[:32])
		rs.S.FillBytes(sig[32:])
	}
	return input + "." + b64.EncodeToString(sig)
}

// ProofOpts customises a DPoP proof.
type ProofOpts struct {
	AccessToken string    // sets ath
	Nonce       string    // sets nonce
	IAT         time.Time // default: now
	JTI         string    // default: random
	Typ         string    // default: dpop+jwt
}

// Proof returns a DPoP proof for method and url.
func (k *Key) Proof(method, url string, o ProofOpts) string {
	if o.IAT.IsZero() {
		o.IAT = time.Now()
	}
	if o.JTI == "" {
		o.JTI = Random()
	}
	if o.Typ == "" {
		o.Typ = "dpop+jwt"
	}
	claims := map[string]any{"jti": o.JTI, "htm": method, "htu": url, "iat": o.IAT.Unix()}
	if o.AccessToken != "" {
		sum := sha256.Sum256([]byte(o.AccessToken))
		claims["ath"] = b64.EncodeToString(sum[:])
	}
	if o.Nonce != "" {
		claims["nonce"] = o.Nonce
	}
	return k.Sign(map[string]any{"typ": o.Typ, "jwk": k.JWK()}, claims)
}

// ActorToken returns the agent's self-signed actor token for the token endpoint aud.
func (k *Key) ActorToken(agent, aud string, iat time.Time, ttl time.Duration) string {
	return k.Sign(map[string]any{"typ": "kelso-actor+jwt", "jwk": k.JWK()}, map[string]any{
		"sub": agent, "aud": aud, "iat": iat.Unix(), "exp": iat.Add(ttl).Unix(), "jti": Random(),
		"cnf": map[string]string{"jkt": k.JKT()},
	})
}

// Random returns 128 random bits, base64url.
func Random() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return b64.EncodeToString(b[:])
}

// PKCE returns a verifier and its S256 challenge.
func PKCE() (verifier, challenge string) {
	var b [32]byte
	_, _ = rand.Read(b[:])
	verifier = b64.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(verifier))
	return verifier, b64.EncodeToString(sum[:])
}
