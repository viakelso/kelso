package evidence

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"slices"
	"strings"
	"time"
)

// The JOSE subset an upstream evidence needs (ADR-0027 §2.4, §5): a compact JWS ID token, verified with a provider
// key in JWK form as the audit log recorded it (upstream.key_seen). Only the algorithms ADR-0027 allows are known
// here; `none`, HMAC and every other algorithm are refused before any key is touched.

// Upstream JWS algorithms (ADR-0027 §2.4: RS256, PS256, ES256, EdDSA only).
const (
	JWSRS256 = "RS256"
	JWSPS256 = "PS256"
	JWSES256 = "ES256"
	JWSEdDSA = "EdDSA"
)

// UpstreamAlgorithms is the allow-list of ID token signature algorithms.
var UpstreamAlgorithms = []string{JWSRS256, JWSPS256, JWSES256, JWSEdDSA}

// MaxIDTokenBytes bounds the compact ID token an evidence carries, and MaxJWKBytes a provider key: both are parsed
// from untrusted input before anything verifies them (a safety bound, far above what providers issue).
const (
	MaxIDTokenBytes = 32 << 10
	MaxJWKBytes     = 16 << 10
)

// MaxRSABits bounds a provider's RSA modulus: providers sign with 2048 to 4096 bits, and a larger key only makes each
// verification cost more (a 16 KiB JWK could hold a 96000-bit modulus).
const MaxRSABits = 8192

// UpstreamKey is a provider's public signing key, parsed from its JWK (RFC 7517) as upstream.key_seen records it.
type UpstreamKey struct {
	KTY string // RSA, EC or OKP
	Kid string // may be empty
	Alg string // the JWK's alg member, may be empty
	pub crypto.PublicKey
	tp  string // RFC 7638 thumbprint, base64url
}

// Thumbprint returns the key's RFC 7638 SHA-256 thumbprint, base64url without padding.
func (k UpstreamKey) Thumbprint() string { return k.tp }

type jwk struct {
	KTY    string   `json:"kty"`
	Kid    string   `json:"kid,omitempty"`
	Alg    string   `json:"alg,omitempty"`
	Use    string   `json:"use,omitempty"`
	KeyOps []string `json:"key_ops,omitempty"`
	N      string   `json:"n,omitempty"`
	E      string   `json:"e,omitempty"`
	Crv    string   `json:"crv,omitempty"`
	X      string   `json:"x,omitempty"`
	Y      string   `json:"y,omitempty"`
}

// jwkPrivate are the JWK members of private keys (RFC 7518 §6.2.2, §6.3.2, RFC 8037 §2): a recorded provider key
// holding any of them is refused.
var jwkPrivate = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// ParseUpstreamKey parses a public JWK: RSA (MinRSABits to MaxRSABits, odd exponent), EC P-256 (a point on the curve) or
// OKP Ed25519. A private key, an unknown key type or curve, a use other than sig, key_ops without verify, an alg
// outside UpstreamAlgorithms, or a duplicate member is refused.
func ParseUpstreamKey(raw []byte) (UpstreamKey, error) {
	bad := func(reason string) (UpstreamKey, error) {
		return UpstreamKey{}, upstreamErr(ReasonKey, reason)
	}
	if len(raw) > MaxJWKBytes {
		return bad("jwk too large")
	}
	keys, err := objectMembers(raw)
	if err != nil {
		return bad("jwk is not a JSON object")
	}
	for _, m := range jwkPrivate {
		if slices.Contains(keys, m) {
			return bad("jwk holds a private key")
		}
	}
	var j jwk
	if err := json.Unmarshal(raw, &j); err != nil {
		return bad("jwk members")
	}
	if j.Use != "" && j.Use != "sig" {
		return bad("jwk use is not sig")
	}
	if j.KeyOps != nil && !slices.Contains(j.KeyOps, "verify") {
		return bad("jwk key_ops lacks verify")
	}
	if j.Alg != "" && !slices.Contains(UpstreamAlgorithms, j.Alg) {
		return bad("jwk alg not allowed")
	}
	k := UpstreamKey{KTY: j.KTY, Kid: j.Kid, Alg: j.Alg}
	var canon string
	switch j.KTY {
	case "RSA":
		n, err1 := b64(j.N)
		e, err2 := b64(j.E)
		if err1 != nil || err2 != nil || len(n) == 0 || n[0] == 0 || len(e) == 0 || len(e) > 4 || e[0] == 0 {
			return bad("rsa members")
		}
		N := new(big.Int).SetBytes(n)
		E := new(big.Int).SetBytes(e)
		if N.BitLen() < MinRSABits || N.BitLen() > MaxRSABits || E.Int64() < 3 || E.Bit(0) == 0 || E.Int64() > math.MaxInt32 {
			return bad("rsa key too small or bad exponent")
		}
		k.pub = &rsa.PublicKey{N: N, E: int(E.Int64())}
		canon = `{"e":"` + j.E + `","kty":"RSA","n":"` + j.N + `"}`
	case "EC":
		x, err1 := b64(j.X)
		y, err2 := b64(j.Y)
		if j.Crv != "P-256" || err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return bad("ec members")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return bad("ec point not on the curve")
		}
		k.pub = pub
		canon = `{"crv":"P-256","kty":"EC","x":"` + j.X + `","y":"` + j.Y + `"}`
	case "OKP":
		x, err := b64(j.X)
		if j.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return bad("okp members")
		}
		k.pub = ed25519.PublicKey(x)
		canon = `{"crv":"Ed25519","kty":"OKP","x":"` + j.X + `"}`
	default:
		return bad("jwk kty not supported")
	}
	sum := sha256.Sum256([]byte(canon))
	k.tp = base64.RawURLEncoding.EncodeToString(sum[:])
	return k, nil
}

// Fits reports whether alg may be verified with k: the key's type matches the algorithm and its alg member, when
// present, names it. A relying party picking a key for a token uses it.
func (k UpstreamKey) Fits(alg string) bool { return k.fits(alg) }

// fits reports whether alg may be verified with k.
func (k UpstreamKey) fits(alg string) bool {
	if k.Alg != "" && k.Alg != alg {
		return false
	}
	switch alg {
	case JWSRS256, JWSPS256:
		return k.KTY == "RSA"
	case JWSES256:
		return k.KTY == "EC"
	case JWSEdDSA:
		return k.KTY == "OKP"
	}
	return false
}

// verify checks sig over the JWS signing input with k under alg.
func (k UpstreamKey) verify(alg string, input, sig []byte) bool {
	switch alg {
	case JWSRS256, JWSPS256:
		pub, ok := k.pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		d := sha256.Sum256(input)
		if alg == JWSRS256 {
			return rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig) == nil
		}
		return rsa.VerifyPSS(pub, crypto.SHA256, d[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case JWSES256:
		pub, ok := k.pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return false
		}
		d := sha256.Sum256(input)
		return ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	case JWSEdDSA:
		pub, ok := k.pub.(ed25519.PublicKey)
		return ok && ed25519.Verify(pub, input, sig)
	}
	return false
}

// IDToken is a parsed, not yet verified, compact JWS ID token.
type IDToken struct {
	Alg    string
	Kid    string
	Claims IDTokenClaims
	input  []byte // header.payload, the signing input
	sig    []byte
}

// IDTokenClaims are the ID token claims an upstream evidence is checked on (OpenID Connect Core §2).
type IDTokenClaims struct {
	Iss      string
	Sub      string
	Aud      []string
	Azp      string
	Nonce    string
	Exp      time.Time
	Iat      time.Time
	AuthTime time.Time // zero when absent
	ACR      string
	AMR      []string
}

// jwsHeaderMembers are the protected header members an ID token may carry. Anything else, crit among them (no
// extension is understood, RFC 7515 §4.1.11), is refused.
var jwsHeaderMembers = []string{"alg", "kid", "typ", "cty", "jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256"}

// ParseIDToken parses a compact JWS ID token strictly: three base64url parts without padding, a JSON header with an
// allowed alg and no crit, a JSON claims object without duplicate members whose registered claims have their types.
// It verifies nothing; VerifyUpstream does.
func ParseIDToken(compact string) (IDToken, error) {
	var t IDToken
	if len(compact) > MaxIDTokenBytes {
		return t, upstreamErr(ReasonFormat, "id token too large")
	}
	j, pb, err := parseCompact(compact, "id token")
	if err != nil {
		return t, err
	}
	c, err := parseClaims(pb)
	if err != nil {
		return t, err
	}
	t.Alg, t.Kid, t.Claims, t.sig, t.input = j.Alg, j.Kid, c, j.sig, j.input
	return t, nil
}

// JWS is a compact JWS whose payload isn't read as ID token claims: a provider's signed event (ADR-0027 §8). Its
// header is held to the rules of an ID token's.
type JWS struct {
	Alg     string
	Kid     string
	Typ     string // the protected header's typ, as it is ("" when absent)
	Payload []byte
	input   []byte
	sig     []byte
}

// ParseJWS parses a compact JWS strictly, as ParseIDToken does its header (an allowed alg, no crit, no member it
// doesn't understand); the payload is returned as it is.
func ParseJWS(compact string) (JWS, error) {
	j, pb, err := parseCompact(compact, "jws")
	j.Payload = pb
	return j, err
}

// VerifySignature checks the JWS's signature with k, as IDToken.VerifySignature does.
func (j JWS) VerifySignature(k UpstreamKey) error {
	return IDToken{Alg: j.Alg, Kid: j.Kid, input: j.input, sig: j.sig}.VerifySignature(k)
}

// parseCompact splits and decodes a compact JWS (what names it in errors) and checks its header; it returns the
// payload's bytes.
func parseCompact(compact, what string) (JWS, []byte, error) {
	var j JWS
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return j, nil, upstreamErr(ReasonFormat, what+" is not a compact JWS")
	}
	hb, err1 := b64(parts[0])
	pb, err2 := b64(parts[1])
	sig, err3 := b64(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) == 0 {
		return j, nil, upstreamErr(ReasonFormat, what+" encoding")
	}
	hk, err := objectMembers(hb)
	if err != nil {
		return j, nil, upstreamErr(ReasonFormat, what+" header")
	}
	for _, k := range hk {
		if !slices.Contains(jwsHeaderMembers, k) {
			return j, nil, upstreamErr(ReasonFormat, what+" header member not understood")
		}
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return j, nil, upstreamErr(ReasonFormat, what+" header")
	}
	if !slices.Contains(UpstreamAlgorithms, h.Alg) {
		return j, nil, upstreamErr(ReasonAlg, "algorithm not allowed")
	}
	j.Alg, j.Kid, j.Typ, j.sig, j.input = h.Alg, h.Kid, h.Typ, sig, []byte(parts[0]+"."+parts[1])
	return j, pb, nil
}

// VerifySignature checks the token's signature with k: the algorithm must fit the key, and a kid on both sides
// must match.
func (t IDToken) VerifySignature(k UpstreamKey) error {
	if !k.fits(t.Alg) {
		return upstreamErr(ReasonAlg, "algorithm doesn't fit the key")
	}
	if t.Kid != "" && k.Kid != "" && t.Kid != k.Kid {
		return upstreamErr(ReasonKey, "key id differs")
	}
	if !k.verify(t.Alg, t.input, t.sig) {
		return upstreamErr(ReasonSignature, "signature doesn't verify")
	}
	return nil
}

func parseClaims(pb []byte) (IDTokenClaims, error) {
	var c IDTokenClaims
	bad := func(what string) (IDTokenClaims, error) { return c, upstreamErr(ReasonFormat, "id token claim "+what) }
	if _, err := objectMembers(pb); err != nil {
		return bad("set")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(pb, &raw); err != nil {
		return bad("set")
	}
	str := func(name string, dst *string) bool {
		v, ok := raw[name]
		return !ok || json.Unmarshal(v, dst) == nil
	}
	if !str("iss", &c.Iss) || !str("sub", &c.Sub) || !str("azp", &c.Azp) || !str("nonce", &c.Nonce) || !str("acr", &c.ACR) {
		return bad("type")
	}
	if v, ok := raw["aud"]; ok {
		var one string
		if json.Unmarshal(v, &one) == nil {
			c.Aud = []string{one}
		} else if json.Unmarshal(v, &c.Aud) != nil || len(c.Aud) == 0 {
			return bad("aud")
		}
	}
	if v, ok := raw["amr"]; ok && json.Unmarshal(v, &c.AMR) != nil {
		return bad("amr")
	}
	var err error
	for _, d := range []struct {
		name string
		dst  *time.Time
	}{{"exp", &c.Exp}, {"iat", &c.Iat}, {"auth_time", &c.AuthTime}} {
		v, ok := raw[d.name]
		if !ok {
			continue
		}
		if *d.dst, err = numericDate(v); err != nil {
			return bad(d.name)
		}
	}
	return c, nil
}

// maxNumericDate bounds a NumericDate (year 9999): later values can't be a time.
const maxNumericDate = 253402300799

// numericDate decodes an RFC 7519 NumericDate: a JSON number of seconds since the epoch, possibly fractional. A
// quoted number is refused: encoding/json would decode it into a json.Number.
func numericDate(v json.RawMessage) (time.Time, error) {
	if len(v) == 0 || v[0] == '"' {
		return time.Time{}, errors.New("not a number")
	}
	var n json.Number
	d := json.NewDecoder(bytes.NewReader(v))
	d.UseNumber()
	if err := d.Decode(&n); err != nil {
		return time.Time{}, err
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || f < 1 || f > maxNumericDate {
		return time.Time{}, errors.New("out of range")
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
}

// b64 decodes base64url without padding, strictly.
func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// objectMembers returns the member names of a JSON object, refusing anything else, duplicate names, and trailing
// data. encoding/json keeps the last of duplicate members and matches names case-insensitively, so a duplicate
// could make two readers see two values.
func objectMembers(b []byte) ([]string, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	var keys []string
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		k, ok := tok.(string)
		if !ok {
			return nil, errors.New("bad member name")
		}
		for _, seen := range keys {
			if strings.EqualFold(seen, k) {
				return nil, fmt.Errorf("duplicate member")
			}
		}
		keys = append(keys, k)
		var skip json.RawMessage
		if err := d.Decode(&skip); err != nil {
			return nil, err
		}
	}
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return keys, nil
}
