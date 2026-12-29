// Package gatewayid implements the gateway identity key's two signed statements and their verification
// (06 Gateway identity and TLS, ADR-0025):
//
//   - the TLS binding, in which the long-lived gateway identity key (Ed25519) lists the SHA-256 hashes of the TLS
//     SubjectPublicKeyInfos the gateway may present, so brokers and the CLI can pin the identity key and accept TLS
//     key renewals without any action;
//   - the identity rotation statement, in which an old identity key vouches for its successor, and the chain of
//     these statements that /.well-known/kelso publishes.
//
// Both are COSE_Sign1 (pkg/grant/cose profile: alg Ed25519, a content type of their own, empty unprotected header)
// over a deterministic-CBOR payload (api/cddl/gatewayid.cddl). The protected header's kid is the signing identity
// public key itself (32 bytes), so a verifier that pins only the fingerprint gid = SHA-256(identity_pub) can still
// check a rotation statement: it hashes the kid, compares it with prev and verifies with it.
//
// Clients (the CLI, the broker) fetch /.well-known/kelso over the same TLS connection they will use, without
// following redirects, and call Discovery.Verify with their pinned gid, the origin they dialled and the SHA-256 of
// the SPKI that connection presented. They send nothing else on a connection that fails it. Errors never contain key
// material; they name what failed.
package gatewayid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

// Version is the v field of both statements.
const Version = 1

// COSE content types. They keep a binding, a rotation statement and every other kelso COSE format apart, so a
// signature made for one can never be read as another.
const (
	BindingContentType  = "application/kelso-tls-binding+cbor"
	RotationContentType = "application/kelso-identity-rotation+cbor"
)

// Limits.
const (
	// MaxBindingLifetime bounds exp − iat of a TLS binding. The gateway re-signs daily.
	MaxBindingLifetime = 30 * 24 * time.Hour
	// ClockSkew is how far a binding's iat may lie in the future of the verifier's clock. The gateway serves a
	// binding the moment it signs it, so a client whose clock is slightly behind would otherwise refuse it. exp has
	// no tolerance.
	ClockSkew = 5 * time.Minute
	// MaxSPKI is the most TLS keys one binding lists (current and next, plus room for several instances' keys).
	MaxSPKI = 8
	// MaxChain is the most rotation statements an identity chain may hold.
	MaxChain = 64
	// MaxStatement bounds one encoded binding or rotation statement.
	MaxStatement = 4 << 10
	// FingerprintPrefix starts the printed form of a gid.
	FingerprintPrefix = "kelso-gw:"
)

// maxTime is 9999-12-31T23:59:59Z, the largest iat or exp accepted.
const maxTime = 253402300799

// Errors. Verification failures wrap one of them with a short reason (never key bytes).
var (
	// ErrBindingMissing: no valid binding by the pinned identity covers the presented TLS key (wrong signer,
	// malformed, another origin, or the key isn't listed). Maps to the API error code tls_binding_missing.
	ErrBindingMissing = errors.New("gatewayid: no TLS binding by the gateway identity covers this TLS key")
	// ErrBindingExpired: the binding verified but is outside iat ≤ now < exp (also reported as tls_binding_missing).
	ErrBindingExpired = errors.New("gatewayid: the TLS binding has expired or is not valid yet")
	// ErrChain: the gateway presents an identity key that no unbroken rotation chain links to the pinned one.
	ErrChain = errors.New("gatewayid: no valid rotation chain from the pinned gateway identity")
	// ErrInvalid: a statement to sign, or an argument, is malformed.
	ErrInvalid = errors.New("gatewayid: invalid input")
)

// Binding is the TLS binding payload (api/cddl/gatewayid.cddl, tls-binding).
type Binding struct {
	V      uint     `cbor:"v"`
	Origin string   `cbor:"origin"` // canonical origin, e.g. "https://kelso.example.org"
	SPKI   [][]byte `cbor:"spki"`   // SHA-256 of each SubjectPublicKeyInfo the gateway's TLS may present
	Iat    uint64   `cbor:"iat"`
	Exp    uint64   `cbor:"exp"`
}

// Rotation is the identity rotation payload (api/cddl/gatewayid.cddl, identity-rotation), signed by the old key.
type Rotation struct {
	V    uint   `cbor:"v"`
	Prev []byte `cbor:"prev"` // gid of the old (signing) identity key
	Next []byte `cbor:"next"` // the new identity public key (Ed25519, 32 bytes)
	Iat  uint64 `cbor:"iat"`
}

// GID returns the gateway identity hash: SHA-256 of the Ed25519 identity public key.
func GID(identityPub ed25519.PublicKey) []byte {
	sum := sha256.Sum256(identityPub)
	return sum[:]
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Fingerprint prints a gid as "kelso-gw:" plus lower-case base32 (RFC 4648, no padding) of all 32 bytes.
func Fingerprint(gid []byte) string {
	return FingerprintPrefix + strings.ToLower(b32.EncodeToString(gid))
}

// ParseFingerprint reads a fingerprint a person typed or pasted: the prefix, case and surrounding space don't
// matter, and the prefix may be left out. It returns the 32-byte gid.
func ParseFingerprint(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) >= len(FingerprintPrefix) && strings.EqualFold(s[:len(FingerprintPrefix)], FingerprintPrefix) {
		s = s[len(FingerprintPrefix):]
	}
	gid, err := b32.DecodeString(strings.ToUpper(s))
	// Re-encoding refuses the spellings that differ only in the unused trailing bits.
	if err != nil || len(gid) != sha256.Size || !strings.EqualFold(b32.EncodeToString(gid), s) {
		return nil, fmt.Errorf("%w: not a gateway identity fingerprint (kelso-gw:…)", ErrInvalid)
	}
	return gid, nil
}

// EqualGID compares two gids in constant time; a value of the wrong length is never equal.
func EqualGID(a, b []byte) bool {
	return len(a) == sha256.Size && len(b) == sha256.Size && subtle.ConstantTimeCompare(a, b) == 1
}

// CanonicalOrigin returns the origin a binding names for a gateway URL: https only, lower-case host, no default
// port, no user info, query or fragment, and no path beyond "/". Bindings carry the canonical form, and
// verification compares canonical forms, so "https://Kelso.Example.org:443/" matches "https://kelso.example.org".
func CanonicalOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("%w: origin must be an https origin", ErrInvalid)
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if strings.Contains(host, ":") {
		// An IPv6 literal: it must parse, and is printed in brackets.
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil || strings.Contains(host, "%") {
			return "", fmt.Errorf("%w: origin host is not valid", ErrInvalid)
		}
	} else if !validHostname(host) {
		return "", fmt.Errorf("%w: origin host is not valid", ErrInvalid)
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", fmt.Errorf("%w: origin port is not valid", ErrInvalid)
		}
	}
	if port == "" || port == "443" {
		port = "443"
	}
	hp := net.JoinHostPort(host, port)
	if port == "443" {
		hp = strings.TrimSuffix(hp, ":443")
	}
	return "https://" + hp, nil
}

// validHostname accepts ASCII DNS names and IPv4 literals (letters, digits, '-' and '.'; internationalised names
// in their A-label form).
func validHostname(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// validBinding checks the structure every binding must have, before signing and after decoding.
func validBinding(b Binding) error {
	switch {
	case b.V != Version:
		return fmt.Errorf("%w: binding version", ErrInvalid)
	case b.Iat >= b.Exp || b.Exp > maxTime:
		return fmt.Errorf("%w: binding needs iat < exp", ErrInvalid)
	case b.Exp-b.Iat > uint64(MaxBindingLifetime/time.Second):
		return fmt.Errorf("%w: binding lifetime exceeds 30 days", ErrInvalid)
	case len(b.SPKI) == 0 || len(b.SPKI) > MaxSPKI:
		return fmt.Errorf("%w: binding must list 1 to %d TLS keys", ErrInvalid, MaxSPKI)
	}
	if o, err := CanonicalOrigin(b.Origin); err != nil || o != b.Origin {
		return fmt.Errorf("%w: binding origin is not a canonical https origin", ErrInvalid)
	}
	for i, h := range b.SPKI {
		if len(h) != sha256.Size {
			return fmt.Errorf("%w: binding SPKI hash of the wrong size", ErrInvalid)
		}
		for _, prev := range b.SPKI[:i] {
			if bytes.Equal(prev, h) {
				return fmt.Errorf("%w: binding lists a TLS key twice", ErrInvalid)
			}
		}
	}
	return nil
}

func validRotation(r Rotation) error {
	switch {
	case r.V != Version:
		return fmt.Errorf("%w: rotation version", ErrInvalid)
	case len(r.Prev) != sha256.Size || len(r.Next) != ed25519.PublicKeySize:
		return fmt.Errorf("%w: rotation keys of the wrong size", ErrInvalid)
	case r.Iat > maxTime:
		return fmt.Errorf("%w: rotation iat out of range", ErrInvalid)
	case EqualGID(GID(r.Next), r.Prev):
		return fmt.Errorf("%w: rotation to the same key", ErrInvalid)
	}
	return nil
}

// BindingMessage returns the deterministic CBOR payload of b, the bytes inside the COSE_Sign1 that SignBinding
// produces. It doesn't validate b; SignBinding does.
func BindingMessage(b Binding) []byte {
	if b.SPKI == nil {
		b.SPKI = [][]byte{}
	}
	out, err := dcbor.Marshal(b)
	if err != nil {
		return nil // unreachable: the struct holds only CBOR-encodable fields
	}
	return out
}

// RotationMessage returns the deterministic CBOR payload of r.
func RotationMessage(r Rotation) []byte {
	out, err := dcbor.Marshal(r)
	if err != nil {
		return nil // unreachable: the struct holds only CBOR-encodable fields
	}
	return out
}

// Signer is an identity key signer: its KeyID must be the raw 32-byte Ed25519 identity public key. NewSigner and
// KeyWrapperSigner build one.
type Signer = cose.Signer

// NewSigner returns a Signer for an in-process identity private key (tests, tools).
func NewSigner(priv ed25519.PrivateKey) Signer {
	pub, _ := priv.Public().(ed25519.PublicKey)
	return cose.Ed25519Signer{Kid: string(pub), Priv: priv}
}

// KeyWrapperSigner returns a Signer for the gateway identity key held by a keywrap.Signer (a KeyWrapper, or a
// non-exporting backend; purpose gateway-identity, workspace wsp_deployment) and its public key. The kid of what it
// signs is the public key itself (ADR-0025).
func KeyWrapperSigner(ctx context.Context, kw keywrap.Signer, ref keywrap.KeyRef) (Signer, ed25519.PublicKey, error) {
	if ref.Purpose != keywrap.PurposeGatewayIdentity {
		return nil, nil, fmt.Errorf("%w: key purpose is not %s", ErrInvalid, keywrap.PurposeGatewayIdentity)
	}
	pk, err := kw.Public(ctx, ref)
	if err != nil {
		return nil, nil, fmt.Errorf("gatewayid: identity public key: %w", err)
	}
	pub, ok := pk.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("%w: the identity key is not Ed25519", ErrInvalid)
	}
	return kwSigner{kw: kw, ref: ref, pub: pub}, pub, nil
}

type kwSigner struct {
	kw  keywrap.Signer
	ref keywrap.KeyRef
	pub ed25519.PublicKey
}

func (s kwSigner) KeyID() string { return string(s.pub) }
func (s kwSigner) Sign(ctx context.Context, m []byte) ([]byte, error) {
	return s.kw.Sign(ctx, s.ref, m)
}

func signerPub(s Signer) (ed25519.PublicKey, error) {
	kid := s.KeyID()
	if len(kid) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: the signer's key id must be its identity public key", ErrInvalid)
	}
	return ed25519.PublicKey(kid), nil
}

// SignBinding validates b and returns its COSE_Sign1, signed by the identity key s.
func SignBinding(ctx context.Context, s Signer, b Binding) ([]byte, error) {
	if _, err := signerPub(s); err != nil {
		return nil, err
	}
	if err := validBinding(b); err != nil {
		return nil, err
	}
	return cose.Sign(ctx, s, BindingContentType, BindingMessage(b))
}

// SignRotation validates r and returns its COSE_Sign1, signed by the old identity key s, whose gid must be r.Prev.
func SignRotation(ctx context.Context, s Signer, r Rotation) ([]byte, error) {
	pub, err := signerPub(s)
	if err != nil {
		return nil, err
	}
	if err := validRotation(r); err != nil {
		return nil, err
	}
	if !EqualGID(GID(pub), r.Prev) {
		return nil, fmt.Errorf("%w: prev is not the signing key's gid", ErrInvalid)
	}
	return cose.Sign(ctx, s, RotationContentType, RotationMessage(r))
}

// parseSigned checks the COSE structure and content type, returns the 32-byte key in kid and the payload. It does
// not verify the signature.
func parseSigned(b []byte, contentType string) (*cose.Message, ed25519.PublicKey, error) {
	if len(b) > MaxStatement {
		return nil, nil, errors.New("statement too large")
	}
	m, err := cose.Parse(b, contentType)
	if err != nil {
		return nil, nil, err
	}
	if len(m.Header.Kid) != ed25519.PublicKeySize {
		return nil, nil, errors.New("key id is not an identity public key")
	}
	return m, ed25519.PublicKey(m.Header.Kid), nil
}

// InspectBinding decodes a binding without verifying its signature or time window, for display and for the
// gateway's own refresh decisions. Never use its result to trust a connection; use VerifyBinding.
func InspectBinding(coseBytes []byte) (Binding, error) {
	m, _, err := parseSigned(coseBytes, BindingContentType)
	if err != nil {
		return Binding{}, fmt.Errorf("%w: %w", ErrBindingMissing, err)
	}
	var b Binding
	if err := dcbor.Unmarshal(m.Payload, &b); err != nil {
		return Binding{}, fmt.Errorf("%w: payload: %w", ErrBindingMissing, err)
	}
	if err := validBinding(b); err != nil {
		return Binding{}, fmt.Errorf("%w: %w", ErrBindingMissing, err)
	}
	return b, nil
}

// VerifyBinding checks that coseBytes is a TLS binding signed by identityPub for origin (compared in canonical
// form) whose spki list contains presentedSPKISHA256, with iat ≤ now (+ClockSkew) < exp and exp − iat ≤ 30 days. It
// returns nil, or an error wrapping ErrBindingMissing or ErrBindingExpired.
func VerifyBinding(identityPub ed25519.PublicKey, coseBytes []byte, origin string, presentedSPKISHA256 []byte, now time.Time) error {
	if len(identityPub) != ed25519.PublicKeySize || len(presentedSPKISHA256) != sha256.Size || now.IsZero() {
		return fmt.Errorf("%w: %w", ErrBindingMissing, ErrInvalid)
	}
	want, err := CanonicalOrigin(origin)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBindingMissing, err)
	}
	m, kid, err := parseSigned(coseBytes, BindingContentType)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBindingMissing, err)
	}
	if subtle.ConstantTimeCompare(kid, identityPub) != 1 {
		return fmt.Errorf("%w: signed by another identity key", ErrBindingMissing)
	}
	if err := m.Verify(identityPub); err != nil {
		return fmt.Errorf("%w: %w", ErrBindingMissing, err)
	}
	var b Binding
	if err := dcbor.Unmarshal(m.Payload, &b); err != nil {
		return fmt.Errorf("%w: payload: %w", ErrBindingMissing, err)
	}
	if err := validBinding(b); err != nil {
		return fmt.Errorf("%w: %w", ErrBindingMissing, err)
	}
	if b.Origin != want {
		return fmt.Errorf("%w: the binding is for another origin", ErrBindingMissing)
	}
	t := now.Unix()
	if t < 0 || b.Iat > uint64(t)+uint64(ClockSkew/time.Second) || uint64(t) >= b.Exp {
		return ErrBindingExpired
	}
	listed := 0
	for _, h := range b.SPKI {
		listed |= subtle.ConstantTimeCompare(h, presentedSPKISHA256)
	}
	if listed != 1 {
		return fmt.Errorf("%w: the presented TLS key is not listed", ErrBindingMissing)
	}
	return nil
}

// decodeRotation verifies one statement on its own: structure, that SHA-256(kid) is prev, and the signature by kid.
func decodeRotation(b []byte) (Rotation, error) {
	m, kid, err := parseSigned(b, RotationContentType)
	if err != nil {
		return Rotation{}, err
	}
	var r Rotation
	if err := dcbor.Unmarshal(m.Payload, &r); err != nil {
		return Rotation{}, fmt.Errorf("payload: %w", err)
	}
	if err := validRotation(r); err != nil {
		return Rotation{}, err
	}
	if !EqualGID(GID(kid), r.Prev) {
		return Rotation{}, errors.New("not signed by the key named in prev")
	}
	if err := m.Verify(kid); err != nil {
		return Rotation{}, err
	}
	return r, nil
}

// VerifyChain reports whether currentPub is reachable from the pinned gid through chain, the rotation statements
// /.well-known/kelso publishes from the first identity key on. It returns nil at once if currentPub is the pinned
// key. Otherwise every statement must verify on its own (signed by the key whose gid is its prev), each statement's
// prev must be the gid of the previous statement's next, no key may appear twice, iat must not decrease, the
// pinned gid must be the prev of some statement and the last statement's next must be currentPub. Any other chain
// fails with ErrChain, and the caller must not trust currentPub (a local re-pin is then the only way forward).
//
// Statement iat is not compared with the clock: a chain is authenticated by its signatures alone, and a statement
// dated in the future only forces later statements to be dated no earlier. That is intended (the gateway's clock
// is not trusted, and the binding's own iat/exp carry freshness).
//
// The same check answers whether a broker's join_gid is an ancestor of the pinned identity: VerifyChain(join_gid,
// chain, pinnedPub).
func VerifyChain(pinnedGID []byte, chain [][]byte, currentPub ed25519.PublicKey) error {
	if len(pinnedGID) != sha256.Size || len(currentPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: %w", ErrChain, ErrInvalid)
	}
	cur := GID(currentPub)
	if EqualGID(cur, pinnedGID) {
		return nil
	}
	if len(chain) == 0 || len(chain) > MaxChain {
		return fmt.Errorf("%w: no chain, or one longer than %d", ErrChain, MaxChain)
	}
	seen := make([][]byte, 0, len(chain)+1)
	pinnedAt := -1
	var last Rotation
	for i, stmt := range chain {
		r, err := decodeRotation(stmt)
		if err != nil {
			return fmt.Errorf("%w: statement %d: %w", ErrChain, i, err)
		}
		if i > 0 {
			if !EqualGID(r.Prev, GID(last.Next)) {
				return fmt.Errorf("%w: statement %d does not continue from the one before", ErrChain, i)
			}
			if r.Iat < last.Iat {
				return fmt.Errorf("%w: statement %d is older than the one before", ErrChain, i)
			}
		} else {
			seen = append(seen, r.Prev)
		}
		next := GID(r.Next)
		for _, g := range seen {
			if EqualGID(g, next) {
				return fmt.Errorf("%w: statement %d returns to an earlier key", ErrChain, i)
			}
		}
		seen = append(seen, next)
		if pinnedAt < 0 && EqualGID(r.Prev, pinnedGID) {
			pinnedAt = i
		}
		last = r
	}
	if pinnedAt < 0 {
		return fmt.Errorf("%w: the pinned identity is not on the chain", ErrChain)
	}
	if !EqualGID(GID(last.Next), cur) {
		return fmt.Errorf("%w: the chain does not end at the gateway's current identity", ErrChain)
	}
	return nil
}
