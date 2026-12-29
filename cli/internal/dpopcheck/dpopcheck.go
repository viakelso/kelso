// Package dpopcheck is a reference DPoP proof checker (RFC 9449 section 4.3) for the CLI's tests. It is written
// independently of sdk/go/dpop, on go-jose, so the SDK's proofs are validated by code that doesn't share their
// encoder. It implements every check a resource server or token endpoint makes: one JWS, typ dpop+jwt, an asymmetric
// alg, a public jwk and nothing private, a valid signature, htm and htu matching the request, iat within the window,
// a fresh jti, the server nonce, and ath binding the access token.
package dpopcheck

import (
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Request is what the checker compares a proof against.
type Request struct {
	Method      string
	URL         *url.URL
	AccessToken string // empty at the token endpoint
	Nonce       string // the nonce the server expects; empty if none is required
}

// Checker validates proofs and remembers jti values for the window.
type Checker struct {
	Window time.Duration    // accepted |now - iat|; default 60 s
	Now    func() time.Time // default time.Now

	mu   sync.Mutex
	seen map[string]time.Time
}

// ErrNonce is returned when the proof lacks the expected nonce; a server answers it with use_dpop_nonce.
var ErrNonce = errors.New("dpopcheck: nonce required")

type claims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   *int64 `json:"iat"`
	ATH   string `json:"ath"`
	Nonce string `json:"nonce"`
}

// Check validates one proof and returns the RFC 7638 thumbprint (jkt) of its key.
func (c *Checker) Check(proof string, r Request) (string, error) {
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	window := c.Window
	if window == 0 {
		window = 60 * time.Second
	}
	if strings.Count(proof, ".") != 2 {
		return "", errors.New("dpopcheck: not a compact JWS")
	}
	jws, err := jose.ParseSigned(proof, []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.EdDSA, jose.PS256, jose.RS256})
	if err != nil {
		return "", fmt.Errorf("dpopcheck: parse: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return "", errors.New("dpopcheck: want exactly one signature")
	}
	h := jws.Signatures[0].Protected
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != "dpop+jwt" {
		return "", errors.New("dpopcheck: typ is not dpop+jwt")
	}
	if h.JSONWebKey == nil || !h.JSONWebKey.Valid() {
		return "", errors.New("dpopcheck: missing or invalid jwk")
	}
	if !h.JSONWebKey.IsPublic() {
		return "", errors.New("dpopcheck: jwk carries private key material")
	}
	payload, err := jws.Verify(h.JSONWebKey)
	if err != nil {
		return "", errors.New("dpopcheck: bad signature")
	}
	var cl claims
	if err := json.Unmarshal(payload, &cl); err != nil {
		return "", errors.New("dpopcheck: claims are not JSON")
	}
	if cl.JTI == "" || cl.IAT == nil {
		return "", errors.New("dpopcheck: jti and iat are required")
	}
	if cl.HTM != r.Method {
		return "", fmt.Errorf("dpopcheck: htm %q != %q", cl.HTM, r.Method)
	}
	if want := htu(r.URL); cl.HTU != want {
		return "", fmt.Errorf("dpopcheck: htu %q != %q", cl.HTU, want)
	}
	iat := time.Unix(*cl.IAT, 0)
	if iat.Before(now.Add(-window)) || iat.After(now.Add(window)) {
		return "", errors.New("dpopcheck: iat outside the window")
	}
	if r.Nonce != "" && subtle.ConstantTimeCompare([]byte(cl.Nonce), []byte(r.Nonce)) != 1 {
		return "", ErrNonce
	}
	if r.AccessToken != "" {
		sum := sha256.Sum256([]byte(r.AccessToken))
		if subtle.ConstantTimeCompare([]byte(cl.ATH), []byte(base64.RawURLEncoding.EncodeToString(sum[:]))) != 1 {
			return "", errors.New("dpopcheck: ath does not match the access token")
		}
	} else if cl.ATH != "" {
		return "", errors.New("dpopcheck: ath without an access token")
	}
	tp, err := h.JSONWebKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", errors.New("dpopcheck: thumbprint")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]time.Time{}
	}
	for k, t := range c.seen {
		if now.Sub(t) > 2*window {
			delete(c.seen, k)
		}
	}
	if _, dup := c.seen[cl.JTI]; dup {
		return "", errors.New("dpopcheck: jti replayed")
	}
	c.seen[cl.JTI] = now
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

// htu normalises a request URL independently of the SDK: no query, no fragment, lower-case scheme and host.
func htu(u *url.URL) string {
	v := url.URL{Scheme: strings.ToLower(u.Scheme), Host: strings.ToLower(u.Host), Path: u.Path, RawPath: u.RawPath}
	if v.Path == "" {
		v.Path = "/"
	}
	if port := v.Port(); (v.Scheme == "https" && port == "443") || (v.Scheme == "http" && port == "80") {
		v.Host = v.Hostname()
		if strings.Contains(v.Host, ":") {
			v.Host = "[" + v.Host + "]"
		}
	}
	return v.String()
}

// Actor is a verified RFC 8693 actor token.
type Actor struct {
	Agent string // sub
	JKT   string // the thumbprint of the key that signed it (= cnf.jkt)
}

type actorClaims struct {
	Sub string `json:"sub"`
	Aud string `json:"aud"`
	IAT *int64 `json:"iat"`
	Exp *int64 `json:"exp"`
	JTI string `json:"jti"`
	Cnf *struct {
		JKT string `json:"jkt"`
	} `json:"cnf"`
}

// CheckActor validates an actor token the way the gateway's token exchange does (05 Act chains): one JWS, typ
// kelso-actor+jwt, a public jwk and no kid, a valid signature, cnf.jkt the signing key's thumbprint, an agt_ subject,
// aud the token endpoint, a jti, and an expiry in the future at most 60 s away and at most 60 s after iat.
func (c *Checker) CheckActor(token, aud string) (Actor, error) {
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	if strings.Count(token, ".") != 2 {
		return Actor{}, errors.New("dpopcheck: actor: not a compact JWS")
	}
	jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA})
	if err != nil || len(jws.Signatures) != 1 {
		return Actor{}, errors.New("dpopcheck: actor: parse")
	}
	h := jws.Signatures[0].Protected
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != "kelso-actor+jwt" {
		return Actor{}, errors.New("dpopcheck: actor: typ is not kelso-actor+jwt")
	}
	if h.KeyID != "" || h.JSONWebKey == nil || !h.JSONWebKey.Valid() || !h.JSONWebKey.IsPublic() {
		return Actor{}, errors.New("dpopcheck: actor: needs a public jwk and no kid")
	}
	payload, err := jws.Verify(h.JSONWebKey)
	if err != nil {
		return Actor{}, errors.New("dpopcheck: actor: bad signature")
	}
	var cl actorClaims
	if err := json.Unmarshal(payload, &cl); err != nil {
		return Actor{}, errors.New("dpopcheck: actor: claims are not JSON")
	}
	tp, err := h.JSONWebKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return Actor{}, errors.New("dpopcheck: actor: thumbprint")
	}
	jkt := base64.RawURLEncoding.EncodeToString(tp)
	switch {
	case cl.Cnf == nil || cl.Cnf.JKT != jkt:
		return Actor{}, errors.New("dpopcheck: actor: cnf.jkt is not the signing key")
	case !strings.HasPrefix(cl.Sub, "agt_"):
		return Actor{}, errors.New("dpopcheck: actor: sub is not an agent")
	case cl.Aud != aud:
		return Actor{}, fmt.Errorf("dpopcheck: actor: aud %q != %q", cl.Aud, aud)
	case cl.JTI == "" || cl.IAT == nil || cl.Exp == nil:
		return Actor{}, errors.New("dpopcheck: actor: jti, iat and exp are required")
	}
	exp, iat := time.Unix(*cl.Exp, 0), time.Unix(*cl.IAT, 0)
	if !exp.After(now) || exp.Sub(now) > time.Minute || exp.Sub(iat) > time.Minute {
		return Actor{}, errors.New("dpopcheck: actor: expiry outside 60 s")
	}
	return Actor{Agent: cl.Sub, JKT: jkt}, nil
}
