// Package passkey verifies WebAuthn assertions against a registered passkey's public key: the client data, the
// authenticator data and the signature (WebAuthn §7.2, the parts a relying party checks after it has the challenge
// it expects). It parses assertions only, never attestations, and knows nothing about what the challenge commits
// to: pkg/evidence (approval statements) and the broker's owner confirmations (26 Owner-confirmed connections)
// compute their challenges and call Verify.
//
// It is the one WebAuthn parser in the broker's TCB (ADR-0038). Keep it small: no extensions are interpreted, three
// algorithms are accepted, and every failure is structural and never quotes the input.
package passkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/grant/jcs"
)

// Limits on the parts of an assertion.
const (
	MaxClientDataBytes = 16 << 10
	MaxAuthDataBytes   = 16 << 10
	MaxCOSEKeyBytes    = 2 << 10
	MaxSignatureBytes  = 1 << 10
	MaxCredentialID    = 1023 // WebAuthn §5.8.3: at most 1023 bytes
	MinRSABits         = 2048
)

// COSE algorithms accepted for passkeys.
const (
	AlgES256   = -7
	AlgEdDSA   = -8
	AlgEd25519 = -19
	AlgRS256   = -257
)

// Authenticator data flags (WebAuthn §6.1).
const (
	FlagUP = 0x01 // user present
	FlagUV = 0x04 // user verified
	FlagBE = 0x08 // backup eligible
	FlagBS = 0x10 // backed up
	FlagAT = 0x40 // attested credential data included
	FlagED = 0x80 // extension data included
)

// ErrAssertion is wrapped by every Verify failure. The wrapped reason is structural and never quotes the input.
var ErrAssertion = errors.New("passkey: assertion invalid")

func fail(reason string) error { return errors.Join(ErrAssertion, errors.New(reason)) }

// Key is the registered passkey an assertion is verified against.
type Key struct {
	CredentialID []byte // the registered credential id
	COSEKey      []byte // credential public key as COSE_Key
	Alg          int    // registered COSE algorithm; 0 means "take it from the COSE_Key"
	RPID         string // the WebAuthn relying party id
	Origin       string // the web origin the client data must carry
}

// Assertion holds the raw parts of a WebAuthn assertion.
type Assertion struct {
	Cred []byte // the credential id the authenticator used
	AD   []byte // authenticatorData
	CDJ  []byte // clientDataJSON
	Sig  []byte
}

// AuthenticatorData is the parsed fixed part of WebAuthn authenticator data.
type AuthenticatorData struct {
	RPIDHash  [32]byte
	Flags     byte
	SignCount uint32
}

// Verify checks an assertion against k for the expected challenge: the credential id matches, the client data has
// type webauthn.get, the challenge, k's origin and no cross-origin flag; the authenticator data has k's RP ID hash,
// UP and UV, and no attested credential data; the signature over authenticatorData || SHA-256(clientDataJSON)
// verifies with k's key. Sign counters are advisory and only returned.
func Verify(a Assertion, challenge []byte, k Key) (AuthenticatorData, error) {
	var none AuthenticatorData
	if len(k.CredentialID) == 0 || k.RPID == "" || k.Origin == "" || len(challenge) == 0 {
		return none, fail("incomplete key")
	}
	if len(a.Cred) > MaxCredentialID || subtle.ConstantTimeCompare(a.Cred, k.CredentialID) != 1 {
		return none, fail("credential id mismatch")
	}
	if len(a.Sig) == 0 || len(a.Sig) > MaxSignatureBytes {
		return none, fail("signature size")
	}
	pub, alg, err := ParsePublicKey(k.COSEKey)
	if err != nil {
		return none, errors.Join(ErrAssertion, err)
	}
	if k.Alg != 0 && !sameAlg(k.Alg, alg) {
		return none, fail("algorithm differs from the registered one")
	}
	if err := CheckClientData(a.CDJ, challenge, k.Origin); err != nil {
		return none, err
	}
	ad, err := ParseAuthenticatorData(a.AD)
	if err != nil {
		return none, errors.Join(ErrAssertion, err)
	}
	rp := sha256.Sum256([]byte(k.RPID))
	if subtle.ConstantTimeCompare(ad.RPIDHash[:], rp[:]) != 1 {
		return none, fail("rpIdHash mismatch")
	}
	if ad.Flags&FlagUP == 0 || ad.Flags&FlagUV == 0 {
		return none, fail("user presence and verification required")
	}
	cdh := sha256.Sum256(a.CDJ)
	signed := make([]byte, 0, len(a.AD)+len(cdh))
	signed = append(append(signed, a.AD...), cdh[:]...)
	if !VerifySignature(pub, alg, signed, a.Sig) {
		return none, fail("signature invalid")
	}
	return ad, nil
}

func sameAlg(a, b int) bool {
	ed := func(x int) bool { return x == AlgEdDSA || x == AlgEd25519 }
	return a == b || (ed(a) && ed(b))
}

// clientDataMembers are the members read from clientDataJSON, by exact name.
var clientDataMembers = []string{"type", "challenge", "origin", "crossOrigin"}

// CheckClientData reads clientDataJSON by exact member names (WebAuthn §5.8.1) and checks type webauthn.get, the
// challenge, the origin and no cross-origin flag. It refuses duplicate members and any member whose name differs
// from a known one only by case, so every verifier (Go, TypeScript, the offline audit verifier) reads the same
// values. Failures wrap ErrAssertion.
func CheckClientData(cdj, challenge []byte, origin string) error {
	if len(cdj) == 0 || len(cdj) > MaxClientDataBytes {
		return fail("client data size")
	}
	// Strict JSON first: no duplicate members, valid UTF-8.
	if err := jcs.Valid(cdj); err != nil {
		return fail("client data is not strict JSON")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(cdj, &m); err != nil {
		return fail("client data is not an object")
	}
	for name := range m {
		for _, known := range clientDataMembers {
			if name != known && strings.EqualFold(name, known) {
				return fail("client data member differs from a known one only by case")
			}
		}
	}
	str := func(name string) (string, bool) {
		raw, ok := m[name]
		var v string
		if !ok || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &v) != nil {
			return "", false
		}
		return v, true
	}
	typ, ok1 := str("type")
	ch, ok2 := str("challenge")
	org, ok3 := str("origin")
	if !ok1 || !ok2 || !ok3 {
		return fail("client data shape")
	}
	if typ != "webauthn.get" {
		return fail("client data type")
	}
	got, err := base64.RawURLEncoding.Strict().DecodeString(ch)
	if err != nil || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return fail("challenge mismatch")
	}
	if subtle.ConstantTimeCompare([]byte(org), []byte(origin)) != 1 {
		return fail("origin mismatch")
	}
	if raw, ok := m["crossOrigin"]; ok {
		switch string(raw) {
		case "false":
		case "true":
			return fail("cross-origin assertion")
		default:
			return fail("client data crossOrigin is not a boolean")
		}
	}
	return nil
}

// ParseAuthenticatorData parses assertion authenticator data: rpIdHash, flags, signCount, and, if the ED flag is
// set, exactly one well-formed CBOR extensions map. Attested credential data (AT) is not accepted here.
func ParseAuthenticatorData(ad []byte) (AuthenticatorData, error) {
	var a AuthenticatorData
	if len(ad) < 37 || len(ad) > MaxAuthDataBytes {
		return a, errors.New("passkey: authenticator data size")
	}
	copy(a.RPIDHash[:], ad[:32])
	a.Flags = ad[32]
	a.SignCount = binary.BigEndian.Uint32(ad[33:37])
	rest := ad[37:]
	switch {
	case a.Flags&FlagAT != 0:
		return a, errors.New("passkey: attested credential data in an assertion")
	case a.Flags&FlagED != 0:
		if len(rest) == 0 || dcbor.Valid(rest) != nil {
			return a, errors.New("passkey: malformed extension data")
		}
		var ext map[string]cbor.RawMessage
		if err := cbor.Unmarshal(rest, &ext); err != nil {
			return a, errors.New("passkey: extension data is not a map")
		}
	case len(rest) != 0:
		return a, errors.New("passkey: trailing authenticator data")
	}
	return a, nil
}

// ParsePublicKey parses a COSE_Key (RFC 9053) for a passkey: EC2 P-256 with ES256, OKP Ed25519 with EdDSA or
// Ed25519, or RSA with RS256 (at least MinRSABits). It returns the key and its COSE algorithm.
func ParsePublicKey(coseKey []byte) (crypto.PublicKey, int, error) {
	if len(coseKey) == 0 || len(coseKey) > MaxCOSEKeyBytes || dcbor.Valid(coseKey) != nil {
		return nil, 0, errors.New("passkey: malformed COSE key")
	}
	var m map[int]cbor.RawMessage
	if err := cbor.Unmarshal(coseKey, &m); err != nil {
		return nil, 0, errors.New("passkey: COSE key is not an integer-keyed map")
	}
	kty, ok1 := intParam(m, 1)
	alg, ok3 := intParam(m, 3)
	if !ok1 || !ok3 {
		return nil, 0, errors.New("passkey: COSE key without kty or alg")
	}
	switch {
	case kty == 2 && alg == AlgES256:
		crv, ok := intParam(m, -1)
		x, okx := bytesParam(m, -2)
		y, oky := bytesParam(m, -3)
		if !ok || crv != 1 || !okx || !oky || len(x) != 32 || len(y) != 32 {
			return nil, 0, errors.New("passkey: bad EC2 key")
		}
		pt := append(append([]byte{4}, x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pt)
		if err != nil {
			return nil, 0, errors.New("passkey: EC2 point not on P-256")
		}
		return pub, alg, nil
	case kty == 1 && (alg == AlgEdDSA || alg == AlgEd25519):
		crv, ok := intParam(m, -1)
		x, okx := bytesParam(m, -2)
		if !ok || crv != 6 || !okx || len(x) != ed25519.PublicKeySize {
			return nil, 0, errors.New("passkey: bad OKP key")
		}
		return ed25519.PublicKey(bytes.Clone(x)), alg, nil
	case kty == 3 && alg == AlgRS256:
		n, okn := bytesParam(m, -1)
		e, oke := bytesParam(m, -2)
		if !okn || !oke || len(e) == 0 || len(e) > 4 || len(n) == 0 || n[0] == 0 {
			return nil, 0, errors.New("passkey: bad RSA key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n)}
		ev := new(big.Int).SetBytes(e)
		if !ev.IsInt64() || ev.Int64() < 3 || ev.Int64()%2 == 0 || ev.Int64() > 1<<31-1 {
			return nil, 0, errors.New("passkey: bad RSA exponent")
		}
		pub.E = int(ev.Int64())
		if pub.N.BitLen() < MinRSABits {
			return nil, 0, errors.New("passkey: RSA key too small")
		}
		return pub, alg, nil
	}
	return nil, 0, errors.New("passkey: unsupported COSE key type or algorithm")
}

func intParam(m map[int]cbor.RawMessage, k int) (int, bool) {
	raw, ok := m[k]
	if !ok {
		return 0, false
	}
	var v int
	if err := cbor.Unmarshal(raw, &v); err != nil {
		return 0, false
	}
	return v, true
}

func bytesParam(m map[int]cbor.RawMessage, k int) ([]byte, bool) {
	raw, ok := m[k]
	if !ok {
		return nil, false
	}
	var v []byte
	if err := cbor.Unmarshal(raw, &v); err != nil || v == nil {
		return nil, false
	}
	return v, true
}

// VerifySignature verifies a passkey signature over msg with a key from ParsePublicKey and its algorithm.
func VerifySignature(pub crypto.PublicKey, alg int, msg, sig []byte) bool {
	switch alg {
	case AlgES256:
		k, ok := pub.(*ecdsa.PublicKey)
		h := sha256.Sum256(msg)
		return ok && ecdsa.VerifyASN1(k, h[:], sig)
	case AlgEdDSA, AlgEd25519:
		k, ok := pub.(ed25519.PublicKey)
		return ok && len(sig) == ed25519.SignatureSize && ed25519.Verify(k, msg, sig)
	case AlgRS256:
		k, ok := pub.(*rsa.PublicKey)
		h := sha256.Sum256(msg)
		return ok && rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
	}
	return false
}
