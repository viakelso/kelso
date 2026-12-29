package tokens

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"strings"
)

// This file is the package's minimal JOSE: compact JWS (RFC 7515) with exactly two algorithms, EdDSA over Ed25519
// (RFC 8037) and ES256 (RFC 7518 §3.4), public JWKs of those two key types (RFC 7517) and their RFC 7638
// thumbprints. Nothing else is accepted: no "none", no HMAC, no RSA, no "crit", no detached or JSON serializations,
// no keys or certificate URLs fetched from headers. The algorithm comes from the key the verifier already trusts and
// must equal the header's; a header can never pick a weaker one (RFC 8725 §3.1).

// Algorithms.
const (
	AlgEdDSA = "EdDSA"
	AlgES256 = "ES256"
)

// Limits on untrusted input.
const (
	maxJWSLen = 8 << 10 // access tokens, DPoP proofs and actor tokens are far smaller
)

var (
	errJWSFormat  = errors.New("tokens: malformed JWS")
	errJWSAlg     = errors.New("tokens: unsupported JWS algorithm")
	errJWSSig     = errors.New("tokens: JWS signature does not verify")
	errJWKInvalid = errors.New("tokens: invalid JWK")
)

var b64 = base64.RawURLEncoding.Strict()

// jwsHeader is the protected header. Unknown members are ignored except crit, which is refused.
type jwsHeader struct {
	Alg  string          `json:"alg"`
	Typ  string          `json:"typ,omitempty"`
	Kid  string          `json:"kid,omitempty"`
	JWK  json.RawMessage `json:"jwk,omitempty"`
	Crit json.RawMessage `json:"crit,omitempty"`
	// Members that would point a verifier at a key it doesn't hold. Their presence is refused.
	JKU json.RawMessage `json:"jku,omitempty"`
	X5U json.RawMessage `json:"x5u,omitempty"`
	X5C json.RawMessage `json:"x5c,omitempty"`
}

// jws is a parsed, not yet verified compact JWS.
type jws struct {
	header       jwsHeader
	payload      []byte
	signingInput []byte
	sig          []byte
}

// parseJWS splits and decodes a compact JWS. It checks the shape only; the signature is checked by verify.
func parseJWS(token string) (*jws, error) {
	if len(token) == 0 || len(token) > maxJWSLen {
		return nil, errJWSFormat
	}
	first := strings.IndexByte(token, '.')
	last := strings.LastIndexByte(token, '.')
	if first <= 0 || last == first || last == len(token)-1 || strings.Count(token, ".") != 2 {
		return nil, errJWSFormat
	}
	rawHeader, err := b64.DecodeString(token[:first])
	if err != nil {
		return nil, errJWSFormat
	}
	payload, err := b64.DecodeString(token[first+1 : last])
	if err != nil {
		return nil, errJWSFormat
	}
	sig, err := b64.DecodeString(token[last+1:])
	if err != nil {
		return nil, errJWSFormat
	}
	var h jwsHeader
	if err := strictJSON(rawHeader, &h); err != nil {
		return nil, errJWSFormat
	}
	if h.Crit != nil || h.JKU != nil || h.X5U != nil || h.X5C != nil {
		return nil, errJWSFormat
	}
	if h.Alg != AlgEdDSA && h.Alg != AlgES256 {
		return nil, errJWSAlg
	}
	return &jws{header: h, payload: payload, signingInput: []byte(token[:last]), sig: sig}, nil
}

// strictJSON decodes one JSON object and refuses trailing data. Unknown members are allowed (JOSE headers and JWT
// claims are open sets); duplicate members are refused, because two parsers could read different values.
func strictJSON(data []byte, v any) error {
	if err := noDuplicateKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errJWSFormat
	}
	if _, err := dec.Token(); err == nil {
		return errJWSFormat
	}
	return nil
}

// noDuplicateKeys walks a JSON document and refuses an object with a repeated member name, at any depth (bounded
// by maxJSONDepth).
func noDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		obj    bool
		keys   map[string]struct{}
		expect bool // in an object: the next string token is a key
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			if len(stack) == 0 && errors.Is(err, io.EOF) {
				return nil
			}
			return errJWSFormat
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if len(stack) >= maxJSONDepth {
					return errJWSFormat
				}
				if top != nil && top.obj {
					top.expect = true
				}
				stack = append(stack, &frame{obj: t == '{', keys: map[string]struct{}{}, expect: t == '{'})
			case '}', ']':
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].obj {
					stack[len(stack)-1].expect = true
				}
			}
		case string:
			if top != nil && top.obj && top.expect {
				// encoding/json matches member names case-insensitively (with Unicode simple folding), so "sub" and
				// "SUB" are the same member to it: compare folded names.
				name := strings.ToLower(strings.ToUpper(t))
				if _, dup := top.keys[name]; dup {
					return errJWSFormat
				}
				top.keys[name] = struct{}{}
				top.expect = false
				continue
			}
			if top != nil && top.obj {
				top.expect = true
			}
		default:
			if top != nil && top.obj {
				top.expect = true
			}
		}
	}
}

// maxJSONDepth bounds nesting in headers, claims and constraint documents.
const maxJSONDepth = 16

// verify checks the signature with pub. The header's alg must be the algorithm of pub's key type.
func (j *jws) verify(pub crypto.PublicKey) error {
	alg, err := algFor(pub)
	if err != nil {
		return err
	}
	if alg != j.header.Alg {
		return errJWSAlg
	}
	return verifySig(pub, j.signingInput, j.sig)
}

func verifySig(pub crypto.PublicKey, msg, sig []byte) error {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || !ed25519.Verify(k, msg, sig) {
			return errJWSSig
		}
		return nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() || len(sig) != 64 {
			return errJWSSig
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			return errJWSSig
		}
		h := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(k, h[:], der) {
			return errJWSSig
		}
		return nil
	}
	return errJWSAlg
}

// algFor returns the JWS algorithm for a public key.
func algFor(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return AlgEdDSA, nil
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			return AlgES256, nil
		}
	}
	return "", errJWSAlg
}

// encodeJWS builds a compact JWS from a header and claims, signing with sign (which receives the signing input). An
// ES256 signature in ASN.1 DER form (as crypto.Signer returns it) is converted to the fixed-size r||s form.
func encodeJWS(header, claims any, pub crypto.PublicKey, sign func([]byte) ([]byte, error)) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sig, err := sign([]byte(input))
	if err != nil {
		return "", err
	}
	if k, ok := pub.(*ecdsa.PublicKey); ok && len(sig) != 64 {
		if sig, err = derToRaw(k, sig); err != nil {
			return "", err
		}
	}
	return input + "." + b64.EncodeToString(sig), nil
}

func derToRaw(k *ecdsa.PublicKey, der []byte) ([]byte, error) {
	var rs struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &rs)
	if err != nil || len(rest) != 0 || rs.R == nil || rs.S == nil || k.Curve != elliptic.P256() {
		return nil, errJWSSig
	}
	out := make([]byte, 64)
	if rs.R.Sign() <= 0 || rs.S.Sign() <= 0 || rs.R.BitLen() > 256 || rs.S.BitLen() > 256 {
		return nil, errJWSSig
	}
	rs.R.FillBytes(out[:32])
	rs.S.FillBytes(out[32:])
	return out, nil
}

// jwk is a public JSON Web Key of one of the two supported types.
type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
	D   string `json:"d,omitempty"` // must be absent: a private key in a header is refused
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
}

// ParseJWK parses a public JWK (OKP Ed25519 or EC P-256). Private members, other key types and points off the
// curve are refused.
func ParseJWK(raw []byte) (crypto.PublicKey, error) {
	if len(raw) == 0 || len(raw) > 2048 {
		return nil, errJWKInvalid
	}
	var k jwk
	if err := strictJSON(raw, &k); err != nil {
		return nil, errJWKInvalid
	}
	if k.D != "" {
		return nil, errJWKInvalid
	}
	x, err := b64.DecodeString(k.X)
	if err != nil {
		return nil, errJWKInvalid
	}
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519" && k.Y == "":
		if len(x) != ed25519.PublicKeySize {
			return nil, errJWKInvalid
		}
		return ed25519.PublicKey(x), nil
	case k.Kty == "EC" && k.Crv == "P-256":
		y, err := b64.DecodeString(k.Y)
		if err != nil || len(x) != 32 || len(y) != 32 {
			return nil, errJWKInvalid
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, errJWKInvalid
		}
		return pub, nil
	}
	return nil, errJWKInvalid
}

// publicJWK returns the JWK members of a public key in RFC 7638 order (only the required members).
func publicJWK(pub crypto.PublicKey) (map[string]string, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return nil, errJWKInvalid
		}
		return map[string]string{"crv": "Ed25519", "kty": "OKP", "x": b64.EncodeToString(k)}, nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, errJWKInvalid
		}
		b, err := k.Bytes()
		if err != nil || len(b) != 65 {
			return nil, errJWKInvalid
		}
		return map[string]string{"crv": "P-256", "kty": "EC", "x": b64.EncodeToString(b[1:33]), "y": b64.EncodeToString(b[33:])}, nil
	}
	return nil, errJWKInvalid
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of a public key, base64url without padding (the jkt of
// RFC 9449).
func Thumbprint(pub crypto.PublicKey) (string, error) {
	m, err := publicJWK(pub)
	if err != nil {
		return "", err
	}
	// RFC 7638 §3: the required members in lexicographic order, no whitespace. json.Marshal sorts map keys.
	canon, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return b64.EncodeToString(sum[:]), nil
}

// validJKT reports whether s has the shape of a SHA-256 thumbprint (43 base64url characters).
func validJKT(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := b64.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}
