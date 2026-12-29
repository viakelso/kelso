package gatewayid

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"

	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// The audit keys statement (api/cddl/gatewayid.cddl, audit-keys): the gateway identity key vouches for the workspace's
// audit log origin and log keys, with the window of checkpoint sizes each may sign. A client that pinned the
// identity (`kelso login --gateway-identity`, or the fingerprint shown at its first login) pins the log keys
// through it, so the separate first-use confirmation of the log keys is needed only where there is no pinned
// identity (a loopback http gateway) or no statement (an older gateway). /.well-known/kelso serves it as
// audit_keys_statement.

// AuditKeysContentType is the COSE content type of the statement.
const AuditKeysContentType = "application/kelso-audit-keys+cbor"

// MaxAuditKeys bounds the keys one statement lists (the API's public_keys.audit_log).
const MaxAuditKeys = 64

// maxAuditStatement bounds an encoded statement: 64 keys of at most 1024 bytes each, and the rest.
const maxAuditStatement = 80 << 10

// AuditKey is one log key: a C2SP note verifier key and its window of checkpoint sizes (Until 0: still in use).
type AuditKey struct {
	VKey  string `cbor:"vkey"`
	From  uint64 `cbor:"from"`
	Until uint64 `cbor:"until"`
}

// AuditKeys is the statement's payload.
type AuditKeys struct {
	V      uint       `cbor:"v"`
	Origin string     `cbor:"origin"` // the gateway's canonical origin
	Log    string     `cbor:"log"`    // the workspace audit log's checkpoint origin
	Keys   []AuditKey `cbor:"keys"`
	Iat    uint64     `cbor:"iat"`
}

func validAuditKeys(a AuditKeys) error {
	switch {
	case a.V != Version:
		return fmt.Errorf("%w: audit keys version", ErrInvalid)
	case a.Log == "" || len(a.Log) > 256 || strings.ContainsAny(a.Log, "\n\x00"):
		return fmt.Errorf("%w: audit log origin", ErrInvalid)
	case len(a.Keys) == 0 || len(a.Keys) > MaxAuditKeys:
		return fmt.Errorf("%w: audit keys must list 1 to %d keys", ErrInvalid, MaxAuditKeys)
	case a.Iat > maxTime:
		return fmt.Errorf("%w: audit keys iat out of range", ErrInvalid)
	}
	if o, err := CanonicalOrigin(a.Origin); err != nil || o != a.Origin {
		return fmt.Errorf("%w: audit keys origin is not a canonical https origin", ErrInvalid)
	}
	seen := map[string]bool{}
	for _, k := range a.Keys {
		if k.VKey == "" || len(k.VKey) > 1024 || seen[k.VKey] || (k.Until != 0 && k.Until < k.From) {
			return fmt.Errorf("%w: audit key entry", ErrInvalid)
		}
		seen[k.VKey] = true
	}
	return nil
}

// SignAuditKeys validates a and returns its COSE_Sign1, signed by the identity key s.
func SignAuditKeys(ctx context.Context, s Signer, a AuditKeys) ([]byte, error) {
	if _, err := signerPub(s); err != nil {
		return nil, err
	}
	if err := validAuditKeys(a); err != nil {
		return nil, err
	}
	b, err := dcbor.Marshal(a)
	if err != nil {
		return nil, err
	}
	return cose.Sign(ctx, s, AuditKeysContentType, b)
}

// ErrAuditKeys is returned for an audit keys statement that doesn't verify.
var ErrAuditKeys = errors.New("gatewayid: the audit keys statement doesn't verify")

// VerifyAuditKeys checks that coseBytes is an audit keys statement signed by the identity key whose gid is
// pinnedGID, for origin (compared in canonical form), and returns it. Errors wrap ErrAuditKeys.
func VerifyAuditKeys(pinnedGID []byte, coseBytes []byte, origin string) (AuditKeys, error) {
	return verifyAuditKeys(pinnedGID, nil, nil, coseBytes, origin)
}

// VerifyAuditKeysChain is VerifyAuditKeys after an identity rotation. current is the identity key this connection
// verified (gwtrust), and the statement must be signed by exactly that key: an older key on a served prefix of the
// chain may have been rotated away because it leaked. When current is not the pinned key, chain (the gateway's
// rotation statements, /.well-known/kelso identity_chain) must lead from pinnedGID to it (VerifyChain).
func VerifyAuditKeysChain(pinnedGID []byte, chain [][]byte, current ed25519.PublicKey, coseBytes []byte, origin string) (AuditKeys, error) {
	if len(current) != ed25519.PublicKeySize {
		return AuditKeys{}, fmt.Errorf("%w: no verified current identity", ErrAuditKeys)
	}
	return verifyAuditKeys(pinnedGID, chain, current, coseBytes, origin)
}

func verifyAuditKeys(pinnedGID []byte, chain [][]byte, current ed25519.PublicKey, coseBytes []byte, origin string) (AuditKeys, error) {
	if len(pinnedGID) != 32 {
		return AuditKeys{}, fmt.Errorf("%w: %w", ErrAuditKeys, ErrInvalid)
	}
	want, err := CanonicalOrigin(origin)
	if err != nil {
		return AuditKeys{}, fmt.Errorf("%w: %w", ErrAuditKeys, err)
	}
	if len(coseBytes) > maxAuditStatement {
		return AuditKeys{}, fmt.Errorf("%w: too large", ErrAuditKeys)
	}
	m, err := cose.Parse(coseBytes, AuditKeysContentType)
	if err != nil {
		return AuditKeys{}, fmt.Errorf("%w: %w", ErrAuditKeys, err)
	}
	if len(m.Header.Kid) != ed25519.PublicKeySize {
		return AuditKeys{}, fmt.Errorf("%w: key id is not an identity public key", ErrAuditKeys)
	}
	kid := ed25519.PublicKey(m.Header.Kid)
	switch {
	case current == nil:
		if !EqualGID(GID(kid), pinnedGID) {
			return AuditKeys{}, fmt.Errorf("%w: signed by another identity key", ErrAuditKeys)
		}
	case !kid.Equal(current):
		return AuditKeys{}, fmt.Errorf("%w: not signed by the gateway's current identity key", ErrAuditKeys)
	default:
		if err := VerifyChain(pinnedGID, chain, current); err != nil {
			return AuditKeys{}, fmt.Errorf("%w: signed by another identity key: %w", ErrAuditKeys, err)
		}
	}
	if err := m.Verify(kid); err != nil {
		return AuditKeys{}, fmt.Errorf("%w: %w", ErrAuditKeys, err)
	}
	var a AuditKeys
	if err := dcbor.Unmarshal(m.Payload, &a); err != nil {
		return AuditKeys{}, fmt.Errorf("%w: payload: %w", ErrAuditKeys, err)
	}
	if err := validAuditKeys(a); err != nil {
		return AuditKeys{}, fmt.Errorf("%w: %w", ErrAuditKeys, err)
	}
	if a.Origin != want {
		return AuditKeys{}, fmt.Errorf("%w: the statement is for another gateway", ErrAuditKeys)
	}
	return a, nil
}
