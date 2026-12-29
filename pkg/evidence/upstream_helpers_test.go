package evidence

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

// Test provider for upstream evidence: a signing key with its JWK, and ID tokens with chosen claims.

const (
	testIssuer = "https://idp.example"
	testClient = "kelso-client"
	testSub    = "subject-1"
	testCID    = "cch_01testchallenge0000000000"
	testWho    = "usr_01"
)

type provider struct {
	alg  string
	kid  string
	priv crypto.Signer
	jwk  []byte
}

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// edProvider is deterministic, so its tokens are reproducible byte for byte.
func edProvider() provider {
	s := sha256.Sum256([]byte("kelso-testvector\x00upstream-ed25519"))
	priv := ed25519.NewKeyFromSeed(s[:])
	p := provider{alg: JWSEdDSA, kid: "ed-1", priv: priv}
	p.jwk, _ = json.Marshal(map[string]string{"kty": "OKP", "crv": "Ed25519", "kid": p.kid, "x": enc(priv.Public().(ed25519.PublicKey))})
	return p
}

func newProvider(t testing.TB, alg string) provider {
	t.Helper()
	p := provider{alg: alg, kid: alg + "-1"}
	switch alg {
	case JWSEdDSA:
		return edProvider()
	case JWSES256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := k.PublicKey.Bytes() // the uncompressed point
		p.priv = k
		p.jwk, _ = json.Marshal(map[string]string{"kty": "EC", "crv": "P-256", "kid": p.kid, "x": enc(pub[1:33]), "y": enc(pub[33:])})
	case JWSRS256, JWSPS256:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		p.priv = k
		p.jwk, _ = json.Marshal(map[string]string{"kty": "RSA", "kid": p.kid, "n": enc(k.N.Bytes()),
			"e": enc(big.NewInt(int64(k.E)).Bytes())})
	}
	return p
}

func (p provider) key(t testing.TB) UpstreamKey {
	t.Helper()
	k, err := ParseUpstreamKey(p.jwk)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// sign returns a compact JWS of claims under header (alg and kid filled in when absent).
func (p provider) sign(t testing.TB, header map[string]any, claims any) string {
	t.Helper()
	if header == nil {
		header = map[string]any{}
	}
	if _, ok := header["alg"]; !ok {
		header["alg"] = p.alg
	}
	if _, ok := header["kid"]; !ok {
		header["kid"] = p.kid
	}
	hb, _ := json.Marshal(header)
	cb, ok := claims.([]byte)
	if !ok {
		cb, _ = json.Marshal(claims)
	}
	input := enc(hb) + "." + enc(cb)
	d := sha256.Sum256([]byte(input))
	var sig []byte
	var err error
	switch p.alg {
	case JWSEdDSA:
		sig = ed25519.Sign(p.priv.(ed25519.PrivateKey), []byte(input))
	case JWSES256:
		r, s, e := ecdsa.Sign(rand.Reader, p.priv.(*ecdsa.PrivateKey), d[:])
		err = e
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case JWSRS256:
		sig, err = rsa.SignPKCS1v15(rand.Reader, p.priv.(*rsa.PrivateKey), crypto.SHA256, d[:])
	case JWSPS256:
		sig, err = rsa.SignPSS(rand.Reader, p.priv.(*rsa.PrivateKey), crypto.SHA256, d[:],
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	}
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + enc(sig)
}

// tokenClaims are the claims of a good token for st under testCID, at the sample statement's time.
type tokenClaims struct {
	Iss      string   `json:"iss,omitempty"`
	Sub      string   `json:"sub,omitempty"`
	Aud      any      `json:"aud,omitempty"`
	Azp      string   `json:"azp,omitempty"`
	Nonce    string   `json:"nonce,omitempty"`
	Exp      int64    `json:"exp,omitempty"`
	Iat      int64    `json:"iat,omitempty"`
	AuthTime int64    `json:"auth_time,omitempty"`
	ACR      string   `json:"acr,omitempty"`
	AMR      []string `json:"amr,omitempty"`
}

// Times of the good case, around the sample statement (iat 1_760_000_000).
var (
	tChallenge = time.Unix(1_760_000_010, 0).UTC()
	tAuth      = int64(1_760_000_030)
	tDecided   = time.Unix(1_760_000_040, 0).UTC()
)

func goodClaims(st []byte, cid string) tokenClaims {
	return tokenClaims{Iss: testIssuer, Sub: testSub, Aud: testClient, Nonce: UpstreamNonce(UpstreamPurposeApproval, cid, Challenge(st)),
		Exp: tAuth + 300, Iat: tAuth + 1, AuthTime: tAuth, AMR: []string{"hwk", "mfa"}}
}

func goodLink() UpstreamLink {
	return UpstreamLink{Issuer: testIssuer, Subject: testSub, ClientID: testClient}
}

func upstreamEv(st []byte, i *uint, idt string) UpstreamEvidence {
	return UpstreamEvidence{V: UpstreamVersion, Kind: KindUpstream, ST: st, I: i, Who: testWho, CID: testCID,
		Iss: testIssuer, Sub: testSub, IDT: idt}
}

func sha256b64(b []byte) string {
	s := sha256.Sum256(b)
	return enc(s[:])
}
