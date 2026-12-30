package managed

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// B64 is the encoding of JWTs and JWKs.
var B64 = base64.RawURLEncoding

// JWK is an ES256 or Ed25519 key. D is empty in a public one.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
	D   string `json:"d,omitempty"`
	Kid string `json:"kid,omitempty"`
}

// Key is a private key with its public JWK.
type Key struct {
	Public JWK
	Alg    string // ES256 or EdDSA
	signer crypto.Signer
}

// NewKey makes a key for alg, ES256 or EdDSA.
func NewKey(kid, alg string) (*Key, error) {
	if alg == "EdDSA" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &Key{Public: JWK{Kty: "OKP", Crv: "Ed25519", X: B64.EncodeToString(pub), Kid: kid}, Alg: alg, signer: priv}, nil
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return ecKey(kid, priv)
}

func ecKey(kid string, priv *ecdsa.PrivateKey) (*Key, error) {
	pt, err := priv.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	return &Key{Public: JWK{Kty: "EC", Crv: "P-256", X: B64.EncodeToString(pt[1:33]), Y: B64.EncodeToString(pt[33:]), Kid: kid},
		Alg: "ES256", signer: priv}, nil
}

// Private returns the key with its private part, for a product's test configuration.
func (k *Key) Private() (JWK, error) {
	j := k.Public
	switch p := k.signer.(type) {
	case ed25519.PrivateKey:
		j.D = B64.EncodeToString(p.Seed())
	case *ecdsa.PrivateKey:
		d, err := p.Bytes()
		if err != nil {
			return j, err
		}
		j.D = B64.EncodeToString(d)
	}
	return j, nil
}

// ParseKey reads a private JWK.
func ParseKey(j JWK) (*Key, error) {
	d, err := B64.DecodeString(j.D)
	if err != nil || len(d) != 32 {
		return nil, errors.New("not a private JWK")
	}
	if j.Crv == "Ed25519" {
		j.D = ""
		return &Key{Public: j, Alg: "EdDSA", signer: ed25519.NewKeyFromSeed(d)}, nil
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d)
	if err != nil {
		return nil, err
	}
	return ecKey(j.Kid, priv)
}

// Thumbprint is the RFC 7638 thumbprint.
func (j JWK) Thumbprint() string {
	s := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, j.Crv, j.Kty, j.X, j.Y)
	if j.Kty == "OKP" {
		s = fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q}`, j.Crv, j.Kty, j.X)
	}
	return Hash(s)
}

// Hash is SHA-256 in B64, as in ath and jkt.
func Hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return B64.EncodeToString(h[:])
}

// Sign makes a compact JWS. The header says what the caller wants, so that a suite can send wrong ones.
func (k *Key) Sign(header, claims map[string]any) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := B64.EncodeToString(h) + "." + B64.EncodeToString(c)
	if k.Alg == "EdDSA" {
		sig, err := k.signer.Sign(nil, []byte(input), crypto.Hash(0))
		return input + "." + B64.EncodeToString(sig), err
	}
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k.signer.(*ecdsa.PrivateKey), sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + B64.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)), nil
}

// JWS is a parsed, not yet verified compact JWS.
type JWS struct {
	Header, Claims map[string]any
	input          string
	sig            []byte
}

// ParseJWS splits and decodes. A member that appears twice is refused: two readers could each take another one.
func ParseJWS(s string) (*JWS, error) {
	p := strings.Split(s, ".")
	if len(p) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	j := &JWS{input: p[0] + "." + p[1]}
	for i, into := range []*map[string]any{&j.Header, &j.Claims} {
		raw, err := B64.DecodeString(p[i])
		if err != nil {
			return nil, err
		}
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.UseNumber()
		if err := d.Decode(into); err != nil || *into == nil || d.More() {
			return nil, errors.New("not a JSON object")
		}
		if err := unique(raw); err != nil {
			return nil, err
		}
	}
	var err error
	j.sig, err = B64.DecodeString(p[2])
	return j, err
}

// unique refuses an object with a repeated member at its top level.
func unique(raw []byte) error {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	if _, err := d.Token(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return err
		}
		k, _ := t.(string)
		if seen[k] {
			return fmt.Errorf("member %q twice", k)
		}
		seen[k] = true
		var skip json.RawMessage
		if err := d.Decode(&skip); err != nil {
			return err
		}
	}
	return nil
}

// Verified says whether the signature is k's and alg is the one of k's type.
func (j *JWS) Verified(k JWK) bool {
	x, err := B64.DecodeString(k.X)
	if err != nil {
		return false
	}
	switch {
	case k.Crv == "Ed25519" && j.Header["alg"] == "EdDSA":
		return len(x) == ed25519.PublicKeySize && ed25519.Verify(x, []byte(j.input), j.sig)
	case k.Crv == "P-256" && j.Header["alg"] == "ES256":
		y, err := B64.DecodeString(k.Y)
		if err != nil || len(j.sig) != 64 {
			return false
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
		sum := sha256.Sum256([]byte(j.input))
		return err == nil && ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(j.sig[:32]), new(big.Int).SetBytes(j.sig[32:]))
	}
	return false
}

// Text returns a claim that is a string, else "".
func (j *JWS) Text(claim string) string { s, _ := j.Claims[claim].(string); return s }

// Seconds returns a claim that is a whole number, else 0.
func (j *JWS) Seconds(claim string) int64 {
	n, _ := j.Claims[claim].(json.Number)
	v, err := n.Int64()
	if err != nil {
		return 0
	}
	return v
}

// Random returns n random characters of a-z2-7, as in kelso's ids.
func Random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = "abcdefghijklmnopqrstuvwxyz234567"[b[i]&31]
	}
	return string(b)
}
