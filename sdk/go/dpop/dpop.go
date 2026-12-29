// Package dpop implements the client side of OAuth 2.0 Demonstrating Proof of Possession (RFC 9449) for kelso's
// own clients (05 DPoP): an ES256 key pair, its RFC 7638 thumbprint and per-request proofs.
//
// The private key is held behind crypto.Signer, so a backend that never exports the key (a TPM, a platform
// keystore) can sign proofs. Keys generated here are P-256 ECDSA keys; their PKCS#8 encoding is what the CLI stores
// in the OS keychain or in a 0600 file.
package dpop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
)

// Alg is the JWS algorithm of every proof this package makes.
const Alg = "ES256"

// Typ is the JOSE header type of a DPoP proof.
const Typ = "dpop+jwt"

var b64 = base64.RawURLEncoding

// Key is a DPoP key pair. The zero value is not usable; use Generate, ParsePKCS8 or FromSigner.
type Key struct {
	signer crypto.Signer
	pub    *ecdsa.PublicKey
	jwk    JWK // computed once, so a proof can never carry a malformed key
}

func newKey(s crypto.Signer, pub *ecdsa.PublicKey) (*Key, error) {
	// The byte form avoids the deprecated big.Int fields of ecdsa.PublicKey.
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 65 {
		return nil, ErrKey
	}
	return &Key{signer: s, pub: pub, jwk: JWK{
		Crv: "P-256", Kty: "EC",
		X: b64.EncodeToString(raw[1:33]),
		Y: b64.EncodeToString(raw[33:65]),
	}}, nil
}

// ErrKey is returned for a key that is not a P-256 ECDSA key.
var ErrKey = errors.New("dpop: key must be ECDSA P-256")

// Generate returns a fresh P-256 key from crypto/rand.
func Generate() (*Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("dpop: generate: %w", err)
	}
	return newKey(priv, &priv.PublicKey)
}

// FromSigner wraps a signer whose public key is a P-256 ECDSA key (for keys held by a hardware or OS backend).
func FromSigner(s crypto.Signer) (*Key, error) {
	pub, ok := s.Public().(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, ErrKey
	}
	return newKey(s, pub)
}

// ParsePKCS8 decodes a PKCS#8 DER private key. Errors never include the key bytes.
func ParsePKCS8(der []byte) (*Key, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("dpop: malformed private key")
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, ErrKey
	}
	return FromSigner(priv)
}

// MarshalPKCS8 encodes the private key as PKCS#8 DER. It fails for keys held by a backend that doesn't export them.
func (k *Key) MarshalPKCS8() ([]byte, error) {
	priv, ok := k.signer.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("dpop: key is not exportable")
	}
	return x509.MarshalPKCS8PrivateKey(priv)
}

// JWK is the public key as a JSON Web Key (RFC 7517), with the members RFC 7638 requires for EC keys.
type JWK struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// PublicJWK returns the public key as a JWK.
func (k *Key) PublicJWK() JWK { return k.jwk }

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of the public key, base64url without padding (the `jkt` of
// tokens bound to this key).
func (k *Key) Thumbprint() string {
	j := k.PublicJWK()
	// RFC 7638: the required members in lexicographic order, no whitespace. JWK's field order is already sorted and
	// the values are base64url strings, so encoding/json gives the canonical form.
	b, _ := json.Marshal(j)
	sum := sha256.Sum256(b)
	return b64.EncodeToString(sum[:])
}

// HTU returns the htu claim for a request URL: scheme, host and path, without query and fragment (RFC 9449 4.2),
// with the scheme and host lower-cased and a default port removed.
func HTU(u *url.URL) string {
	host := strings.ToLower(u.Host)
	scheme := strings.ToLower(u.Scheme)
	if p := u.Port(); (scheme == "https" && p == "443") || (scheme == "http" && p == "80") {
		host = strings.ToLower(u.Hostname())
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}

// ATH returns the ath claim for an access token: base64url(SHA-256(token)).
func ATH(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return b64.EncodeToString(sum[:])
}

type header struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
	JWK JWK    `json:"jwk"`
}

// Claims are the claims of a proof.
type Claims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   int64  `json:"iat"`
	ATH   string `json:"ath,omitempty"`
	Nonce string `json:"nonce,omitempty"`
}

// Proof returns a DPoP proof JWT for one request. accessToken is empty for token-endpoint requests and set for
// resource requests (it becomes the ath claim); nonce is the last DPoP-Nonce the server sent, or empty.
func (k *Key) Proof(method string, u *url.URL, accessToken, nonce string, now time.Time) (string, error) {
	var jti [16]byte
	_, _ = rand.Read(jti[:]) // crypto/rand.Read never fails (Go 1.24+)
	c := Claims{
		JTI:   b64.EncodeToString(jti[:]),
		HTM:   strings.ToUpper(method),
		HTU:   HTU(u),
		IAT:   now.Unix(),
		Nonce: nonce,
	}
	if accessToken != "" {
		c.ATH = ATH(accessToken)
	}
	h, err := json.Marshal(header{Typ: Typ, Alg: Alg, JWK: k.PublicJWK()})
	if err != nil {
		return "", fmt.Errorf("dpop: header: %w", err)
	}
	p, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("dpop: claims: %w", err)
	}
	return k.sign(b64.EncodeToString(h) + "." + b64.EncodeToString(p))
}

// SignJWT returns a compact ES256 JWS of claims with the key's public JWK in the header and the given typ, for other
// JWTs the key proves, such as an RFC 8693 actor token. The header carries no kid.
func (k *Key) SignJWT(typ string, claims any) (string, error) {
	if typ == "" {
		return "", errors.New("dpop: a JWT needs a typ")
	}
	h, err := json.Marshal(header{Typ: typ, Alg: Alg, JWK: k.PublicJWK()})
	if err != nil {
		return "", fmt.Errorf("dpop: header: %w", err)
	}
	p, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("dpop: claims: %w", err)
	}
	return k.sign(b64.EncodeToString(h) + "." + b64.EncodeToString(p))
}

// sign appends the ES256 signature of the JWS signing input.
func (k *Key) sign(input string) (string, error) {
	digest := sha256.Sum256([]byte(input))
	der, err := k.signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("dpop: sign: %w", err)
	}
	sig, err := rawSignature(der)
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// rawSignature converts an ASN.1 ECDSA signature to the JWS form r ‖ s (32 bytes each).
func rawSignature(der []byte) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil || sig.R == nil || sig.S == nil {
		return nil, errors.New("dpop: malformed signature from signer")
	}
	if sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > 256 || sig.S.BitLen() > 256 {
		return nil, errors.New("dpop: malformed signature from signer")
	}
	out := make([]byte, 64)
	sig.R.FillBytes(out[:32])
	sig.S.FillBytes(out[32:])
	return out, nil
}
