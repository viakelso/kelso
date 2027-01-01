package grant

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

// Content types of the other signed formats in this package.
const (
	KeysetContentType  = "application/kelso-keyset+cbor"
	ReceiptContentType = "application/kelso-receipt+cbor"
)

// Size limits for signed objects.
const (
	MaxGrantBytes   = 64 << 10
	MaxKeysetBytes  = 64 << 10
	MaxReceiptBytes = 16 << 10
	// MaxTimeoutMillis is the largest lim.tmo (06 Failure behaviour and versioning).
	MaxTimeoutMillis = 120_000
)

// Error is a verification failure with the broker refusal code it maps to (06 Verification order). Error strings
// carry the code and a structural reason, never content from the grant.
type Error struct {
	Code   string // one of the Refusal* constants
	Reason string
	err    error
}

func (e *Error) Error() string { return "grant: " + e.Code + ": " + e.Reason }

// Unwrap returns the underlying cause, if any.
func (e *Error) Unwrap() error { return e.err }

// Is matches another *Error with the same code, so errors.Is(err, &Error{Code: RefusalUnknownKid}) works.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code && t.Reason == ""
}

func refuse(code, reason string, cause error) error {
	return &Error{Code: code, Reason: reason, err: cause}
}

// RefusalCode returns the refusal code carried by err, or RefusalGrantInvalid for any other non-nil error.
func RefusalCode(err error) string {
	if err == nil {
		return ""
	}
	var ge *Error
	if errors.As(err, &ge) {
		return ge.Code
	}
	return RefusalGrantInvalid
}

// Signer signs grants, keysets and receipts (pure Ed25519). See KeyWrapperSigner and cose.Ed25519Signer.
type Signer = cose.Signer

// KeyWrapperSigner adapts a key of a keywrap.Signer (grant-sign, or the broker identity key) to a Signer with key id
// kid. Any KeyWrapper is a keywrap.Signer, and so is a non-exporting backend (ADR-0047).
func KeyWrapperSigner(kw keywrap.Signer, ref keywrap.KeyRef, kid string) Signer {
	return kwSigner{kw: kw, ref: ref, kid: kid}
}

type kwSigner struct {
	kw  keywrap.Signer
	ref keywrap.KeyRef
	kid string
}

func (s kwSigner) KeyID() string { return s.kid }
func (s kwSigner) Sign(ctx context.Context, m []byte) ([]byte, error) {
	return s.kw.Sign(ctx, s.ref, m)
}

// Encode returns the deterministic CBOR payload of g after validating it.
func Encode(g Grant) ([]byte, error) {
	if err := Validate(g); err != nil {
		return nil, err
	}
	return dcbor.Marshal(g)
}

// Decode strictly decodes a grant payload (not the COSE envelope) and validates it. It does not verify anything.
func Decode(payload []byte) (Grant, error) {
	var g Grant
	if len(payload) > MaxGrantBytes {
		return Grant{}, refuse(RefusalGrantInvalid, "payload too large", nil)
	}
	if err := dcbor.Unmarshal(payload, &g); err != nil {
		return Grant{}, refuse(RefusalGrantInvalid, "payload is not a canonical grant", err)
	}
	if err := Validate(g); err != nil {
		return Grant{}, err
	}
	return g, nil
}

// Sign validates g, sets g.Kid to the signer's key id (or checks it, if set) and returns the COSE_Sign1 grant.
func Sign(ctx context.Context, s Signer, g Grant) ([]byte, error) {
	switch {
	case g.Kid == "":
		g.Kid = s.KeyID()
	case g.Kid != s.KeyID():
		return nil, errors.New("grant: kid does not match the signer")
	}
	payload, err := Encode(g)
	if err != nil {
		return nil, err
	}
	return cose.Sign(ctx, s, ContentType, payload)
}

// Verify is step 1 of the broker's verification order (06 Verification order): the COSE structure, the algorithm,
// the kid in the pinned keyset, the key's validity at the grant's iat, and the signature. It then decodes and
// validates the payload. Errors are *Error with code unknown_kid or grant_invalid. Steps 2 to 3 are CheckClaims;
// replay (step 4) and everything after belong to the broker.
//
// The header alg (-19 or -8) is not cross-checked against the keyset key's alg: both denote the same Ed25519
// verification. Grant.Appr items are kept as raw CBOR and are not canonicalised here; before evidence is ever used
// (later, broker-verified approvals), decode each item strictly with pkg/evidence.
func Verify(b []byte, ks Keyset) (Grant, error) {
	if len(b) > MaxGrantBytes {
		return Grant{}, refuse(RefusalGrantInvalid, "grant too large", nil)
	}
	m, err := cose.Parse(b, ContentType)
	if err != nil {
		return Grant{}, refuse(RefusalGrantInvalid, "malformed COSE_Sign1", err)
	}
	key, ok := ks.key(m.Header.Kid)
	if !ok {
		return Grant{}, refuse(RefusalUnknownKid, "kid not in the pinned keyset", nil)
	}
	if err := m.Verify(ed25519.PublicKey(key.Pub)); err != nil {
		return Grant{}, refuse(RefusalGrantInvalid, "signature invalid", err)
	}
	g, err := Decode(m.Payload)
	if err != nil {
		return Grant{}, err
	}
	if g.Kid != m.Header.Kid {
		return Grant{}, refuse(RefusalGrantInvalid, "payload kid differs from the header kid", nil)
	}
	if g.Iat < key.Nbf || (key.Exp != nil && g.Iat >= *key.Exp) {
		return Grant{}, refuse(RefusalGrantInvalid, "grant key not valid at iat", nil)
	}
	return g, nil
}

// Expect holds what a broker checks a verified grant's claims against.
type Expect struct {
	Audience  string    // this broker's id
	Workspace string    // this broker's workspace
	Now       time.Time // current time
	Boot      time.Time // when the broker process started; grants issued earlier are refused
}

// CheckClaims is steps 2 and 3 of the verification order: audience and workspace (wrong_audience), then the time
// window with ClockSkewSeconds of skew, the maximum lifetime and the boot time (grant_expired).
//
// Every field of Expect is required: a zero Now or Boot, or an empty Audience or Workspace, is an error (refusal code
// grant_invalid), never a skipped check. The boot check is what makes an in-memory replay cache (step 4) enough.
func CheckClaims(g Grant, e Expect) error {
	if e.Audience == "" || e.Workspace == "" || e.Now.IsZero() || e.Boot.IsZero() {
		return refuse(RefusalGrantInvalid, "CheckClaims needs audience, workspace, now and boot time", nil)
	}
	if subtle.ConstantTimeCompare([]byte(g.Aud), []byte(e.Audience)) != 1 ||
		subtle.ConstantTimeCompare([]byte(g.Wsp), []byte(e.Workspace)) != 1 {
		return refuse(RefusalWrongAudience, "audience or workspace differs", nil)
	}
	now := e.Now.Unix()
	iat, exp := int64(g.Iat), int64(g.Exp) //nolint:gosec // Validate bounds both far below MaxInt64
	switch {
	case iat > now+ClockSkewSeconds:
		return refuse(RefusalGrantExpired, "issued in the future", nil)
	case exp < now-ClockSkewSeconds:
		return refuse(RefusalGrantExpired, "expired", nil)
	case exp-iat > MaxLifetimeSeconds || exp < iat:
		return refuse(RefusalGrantExpired, "lifetime too long", nil)
	case iat < e.Boot.Unix():
		return refuse(RefusalGrantExpired, "issued before the broker started", nil)
	}
	return nil
}

// maxTime bounds iat and exp (year 9999), so int64 conversions never overflow.
const maxTime = 253402300799

var (
	effects     = []Effect{EffectOutward, EffectMoney, EffectCost, EffectDestructive, EffectSecurity, EffectIrreversible}
	credOps     = []string{"put", "rotate", "delete", "disable", "check", "oauth.begin", "oauth.complete", "destroy", OpStagingBegin, OpStagingStage, OpStagingActivate, OpStagingDrop}
	slotCredOps = []string{"put", "rotate", "oauth.begin", "oauth.complete", "destroy", OpStagingBegin, OpStagingStage, OpStagingActivate, OpStagingDrop}
)

func invalid(reason string) error { return refuse(RefusalGrantInvalid, reason, nil) }

// Validate checks g against api/cddl/grant.cddl beyond what the CBOR types express: version, sizes, the
// discriminated action union, enumerations, the lifetime and the limits.
func Validate(g Grant) error {
	switch {
	case g.V != Version:
		return invalid("unsupported version")
	case g.Kid == "" || g.Iss == "" || g.Aud == "" || g.Wsp == "" || g.Call == "" || g.Con == "":
		return invalid("missing identifier")
	case len(g.Gid) != 16:
		return invalid("gid must be 16 bytes")
	case g.Iat > maxTime || g.Exp > maxTime || g.Exp < g.Iat || g.Exp-g.Iat > MaxLifetimeSeconds:
		return invalid("bad lifetime")
	case g.Appr != nil && len(g.Appr) == 0:
		return invalid("appr must not be empty when present")
	}
	if err := validateAction(g.Act); err != nil {
		return err
	}
	if err := validateXfer(g); err != nil {
		return err
	}
	if g.Cls.Kind != "read" && g.Cls.Kind != "write" {
		return invalid("bad class kind")
	}
	for i, e := range g.Cls.Eff {
		if !slices.Contains(effects, e) || slices.Contains(g.Cls.Eff[:i], e) {
			return invalid("bad or repeated effect")
		}
	}
	if g.Chain.Root == "" || g.Chain.Leaf == "" || len(g.Chain.H) != 32 {
		return invalid("bad chain")
	}
	if !slices.Contains([]string{"allow", "ask", "ask_judge"}, g.Dec.Out) || len(g.Dec.PV) != 32 {
		return invalid("bad decision")
	}
	if g.Lim != nil && g.Lim.Tmo != nil && *g.Lim.Tmo > MaxTimeoutMillis {
		return invalid("timeout above the maximum")
	}
	return nil
}

func validateAction(a Action) error {
	present := func(fields ...any) []bool {
		out := make([]bool, len(fields))
		for i, f := range fields {
			switch v := f.(type) {
			case string:
				out[i] = v != ""
			case []byte:
				out[i] = v != nil
			case uint64:
				out[i] = v != 0
			}
		}
		return out
	}
	if a.Consumer != "" && !validConsumer(a.Consumer) { // on every kind
		return invalid("bad consumer")
	}
	if a.Use != "" && a.Use != UseAgent && a.Use != UseWithoutAgent {
		return invalid("bad use")
	}
	if a.Reply != nil && (a.K != ActionMCP || len(a.Reply) != 32) {
		return invalid("bad MCP reply hash")
	}
	// Order: Op, Slot, RH, DH, Srv, Tool, TDH, AH, Egress, Change, SH, Kind, Verb, Gen.
	has := present(a.Op, a.Slot, a.RH, a.DH, a.Srv, a.Tool, a.TDH, a.AH, a.Egress, a.Change, a.SH, a.Kind, a.Verb, a.Gen, a.StagingHash)
	allowed := func(idx ...int) bool {
		for i, h := range has {
			if h && !slices.Contains(idx, i) {
				return false
			}
		}
		return true
	}
	const (
		iOp = iota
		iSlot
		iRH
		iDH
		iSrv
		iTool
		iTDH
		iAH
		iEgress
		iChange
		iSH
		iKind
		iVerb
		iGen
		iStagingHash
	)
	switch a.K {
	case ActionHTTP:
		if !allowed(iOp, iSlot, iRH, iDH) || a.Op == "" || a.Slot == "" || len(a.RH) != 32 ||
			(a.DH != nil && len(a.DH) != 32) {
			return invalid("bad http action")
		}
	case ActionMCP:
		// An op's call has no pinned definition: the broker checks the tool against the op's manifest entry.
		pinned := a.Op == "" && a.DH == nil && len(a.TDH) == 32
		ofOp := a.Op != "" && a.TDH == nil && (a.DH == nil || len(a.DH) == 32)
		if !allowed(iOp, iDH, iSrv, iTool, iTDH, iAH, iEgress) || !pinned && !ofOp || a.Srv == "" || a.Tool == "" ||
			len(a.AH) != 32 || (a.Egress != "read" && a.Egress != "write") {
			return invalid("bad mcp action")
		}
	case ActionCredential:
		if !allowed(iOp, iSlot, iChange, iSH, iGen, iStagingHash) || !slices.Contains(credOps, a.Op) ||
			(slices.Contains(slotCredOps, a.Op) && a.Slot == "") ||
			((a.Op == "put" || a.Op == "rotate") != (a.Change != "")) ||
			(a.Op != OpStagingDrop && ((a.Op == "destroy" || IsStaging(a.Op) && a.Op != OpStagingBegin) != (a.Gen != 0))) ||
			(a.Op == "oauth.complete" && a.SH == nil) || (a.Op != "oauth.complete" && a.Op != OpStagingStage && a.SH != nil) || (a.SH != nil && len(a.SH) != 32) {
			return invalid("bad credential action")
		}
		if IsStaging(a.Op) != (a.StagingHash != nil) || a.StagingHash != nil && len(a.StagingHash) != 32 {
			return invalid("bad staging action")
		}

	case ActionStream:
		if !allowed(iOp, iKind) || (a.Op != "start" && a.Op != "stop") || a.Kind == "" {
			return invalid("bad stream action")
		}
	case ActionMail:
		// Xfer and Up (mail file steps, mail.go) are checked by validateXfer.
		if !allowed(iOp, iSlot, iRH, iDH, iVerb) || a.Op == "" || a.Slot == "" || a.Verb == "" || len(a.RH) != 32 ||
			(a.DH != nil && len(a.DH) != 32) {
			return invalid("bad mail action")
		}
	default:
		return invalid("unknown action kind")
	}
	return nil
}

func validConsumer(c string) bool {
	if c == ConsumerKelso || c == ConsumerPrograms {
		return true
	}
	id, ok := strings.CutPrefix(c, "app_")
	return ok && id != "" && len(c) <= 64 && !strings.ContainsFunc(id, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
	})
}

// key returns the keyset key with kid.
func (ks Keyset) key(kid string) (KeysetKey, bool) {
	for _, k := range ks.Keys {
		if k.Kid == kid && len(k.Pub) == ed25519.PublicKeySize && (k.Alg == AlgEd25519 || k.Alg == AlgEdDSA) {
			return k, true
		}
	}
	return KeysetKey{}, false
}

// ValidateKeyset checks a keyset's shape: version, at least one key, unique kids, Ed25519 keys and algorithms.
func ValidateKeyset(ks Keyset) error {
	if ks.V != 1 || ks.Wsp == "" || len(ks.Keys) == 0 {
		return errors.New("grant: invalid keyset")
	}
	seen := map[string]bool{}
	for _, k := range ks.Keys {
		if k.Kid == "" || seen[k.Kid] || len(k.Pub) != ed25519.PublicKeySize ||
			(k.Alg != AlgEd25519 && k.Alg != AlgEdDSA) || (k.Exp != nil && *k.Exp <= k.Nbf) {
			return errors.New("grant: invalid keyset key")
		}
		seen[k.Kid] = true
	}
	return nil
}

// SignKeyset returns the COSE_Sign1 of ks signed by s (the previous grant key, 06 Gateway keys).
func SignKeyset(ctx context.Context, s Signer, ks Keyset) ([]byte, error) {
	if err := ValidateKeyset(ks); err != nil {
		return nil, err
	}
	payload, err := dcbor.Marshal(ks)
	if err != nil {
		return nil, err
	}
	return cose.Sign(ctx, s, KeysetContentType, payload)
}

// DecodeKeyset parses a signed keyset without verifying its signature. Use it only for a keyset authenticated some
// other way: the one inside a trust bundle whose hash the join token or the local operator pinned.
func DecodeKeyset(b []byte) (Keyset, error) {
	if len(b) > MaxKeysetBytes {
		return Keyset{}, errors.New("grant: keyset too large")
	}
	m, err := cose.Parse(b, KeysetContentType)
	if err != nil {
		return Keyset{}, fmt.Errorf("grant: keyset: %w", err)
	}
	var ks Keyset
	if err := dcbor.Unmarshal(m.Payload, &ks); err != nil {
		return Keyset{}, fmt.Errorf("grant: keyset: %w", err)
	}
	if err := ValidateKeyset(ks); err != nil {
		return Keyset{}, err
	}
	return ks, nil
}

// VerifyKeyset accepts a new keyset only if (06 Gateway keys):
//
//   - a key of the pinned keyset signed it, and that key was valid at the new keyset's iat (nbf ≤ iat < exp), so a
//     retired grant key keeps no power to roll the keyset;
//   - it is for the same workspace, its seq is strictly greater and its iat is not earlier than the pinned keyset's;
//   - its iat is not later than now plus ClockSkewSeconds.
//
// Revoked keys and alerts for off-schedule rotation are broker policy.
func VerifyKeyset(b []byte, pinned Keyset, now time.Time) (Keyset, error) {
	if now.IsZero() {
		return Keyset{}, errors.New("grant: VerifyKeyset needs the current time")
	}
	if len(b) > MaxKeysetBytes {
		return Keyset{}, errors.New("grant: keyset too large")
	}
	m, err := cose.Parse(b, KeysetContentType)
	if err != nil {
		return Keyset{}, fmt.Errorf("grant: keyset: %w", err)
	}
	key, ok := pinned.key(m.Header.Kid)
	if !ok {
		return Keyset{}, errors.New("grant: keyset signed by a key that is not pinned")
	}
	if err := m.Verify(ed25519.PublicKey(key.Pub)); err != nil {
		return Keyset{}, fmt.Errorf("grant: keyset: %w", err)
	}
	var ks Keyset
	if err := dcbor.Unmarshal(m.Payload, &ks); err != nil {
		return Keyset{}, fmt.Errorf("grant: keyset: %w", err)
	}
	if err := ValidateKeyset(ks); err != nil {
		return Keyset{}, err
	}
	switch {
	case ks.Wsp != pinned.Wsp || ks.Seq <= pinned.Seq:
		return Keyset{}, errors.New("grant: keyset is for another workspace or not newer")
	case ks.Iat < pinned.Iat:
		return Keyset{}, errors.New("grant: keyset issued before the pinned keyset")
	case ks.Iat > maxTime || int64(ks.Iat) > now.Unix()+ClockSkewSeconds:
		return Keyset{}, errors.New("grant: keyset issued in the future")
	case ks.Iat < key.Nbf || (key.Exp != nil && ks.Iat >= *key.Exp):
		return Keyset{}, errors.New("grant: keyset signed by a key that was not valid at its iat")
	}
	return ks, nil
}

// EncodeTrustBundle returns the deterministic encoding of tb; TrustBundleHash of these bytes goes into the join
// token.
func EncodeTrustBundle(tb TrustBundle) ([]byte, error) {
	if tb.V != 1 || tb.Wsp == "" || len(tb.Keyset) == 0 || len(tb.BrokerCA) == 0 || len(tb.GatewayIdentity) != 32 {
		return nil, errors.New("grant: invalid trust bundle")
	}
	return dcbor.Marshal(tb)
}

// DecodeTrustBundle strictly decodes a trust bundle and checks that it hashes to wantHash (constant time) and that
// its keyset parses and is for the bundle's workspace.
func DecodeTrustBundle(b, wantHash []byte) (TrustBundle, Keyset, error) {
	h := TrustBundleHash(b)
	if subtle.ConstantTimeCompare(h[:], wantHash) != 1 {
		return TrustBundle{}, Keyset{}, errors.New("grant: trust bundle hash mismatch")
	}
	var tb TrustBundle
	if err := dcbor.Unmarshal(b, &tb); err != nil {
		return TrustBundle{}, Keyset{}, fmt.Errorf("grant: trust bundle: %w", err)
	}
	if _, err := EncodeTrustBundle(tb); err != nil {
		return TrustBundle{}, Keyset{}, err
	}
	ks, err := DecodeKeyset(tb.Keyset)
	if err != nil {
		return TrustBundle{}, Keyset{}, err
	}
	if ks.Wsp != tb.Wsp {
		return TrustBundle{}, Keyset{}, errors.New("grant: trust bundle keyset is for another workspace")
	}
	return tb, ks, nil
}

// ValidateReceipt checks a receipt against api/cddl/receipt.cddl: version 1, or version 2 with op and con (and
// src only on a poll's receipt, whose call is "poll"), version 3 (receipt_v3.go), or version 4 (receipt_v4.go). Only v3 carries hosts.
func ValidateReceipt(r Receipt) error {
	if r.V == ReceiptV4 {
		return validateReceiptV4(r)
	}
	if r.C != nil || r.File || r.Empty || r.Consumer != "" {
		return errors.New("grant: receipt with a later version's fields")
	}
	if r.V == ReceiptV3 {
		return validateReceiptV3(r)
	}
	switch {
	case r.Hosts != nil:
		return errors.New("grant: v1 or v2 receipt with hosts")
	case (r.V != ReceiptV1 && r.V != ReceiptV2) || r.Brk == "" || r.Call == "":
		return errors.New("grant: invalid receipt")
	case r.V == ReceiptV1 && (r.Op != "" || r.Con != "" || r.Src != ""):
		return errors.New("grant: v1 receipt with v2 fields")
	case r.V == ReceiptV2 && (r.Op == "" || r.Con == ""):
		return errors.New("grant: v2 receipt without op or con")
	case r.Src != "" && (r.Call != ReceiptCallPoll || r.Aid != ""):
		return errors.New("grant: poll receipt must have call \"poll\" and no approval")
	case r.Src == "" && r.Call == ReceiptCallPoll:
		return errors.New("grant: poll receipt without a source")
	case len(r.Gid) != 16 || len(r.RH) != 32 || len(r.RespD) != 32:
		return errors.New("grant: invalid receipt hash sizes")
	case !slices.Contains([]string{"ok", "refused", "failed", "unknown"}, r.Out):
		return errors.New("grant: invalid receipt outcome")
	case r.Out == "refused" && r.Ref == "":
		return errors.New("grant: refused receipt without a refusal code")
	case r.Out == "ok" && r.Ref != "":
		return errors.New("grant: ok receipt with a refusal code")
	case r.T1 < r.T0:
		return errors.New("grant: receipt ends before it starts")
	}
	return nil
}

// SignReceipt returns the COSE_Sign1 receipt signed with the broker identity key (kid = broker id).
func SignReceipt(ctx context.Context, s Signer, r Receipt) ([]byte, error) {
	if err := ValidateReceipt(r); err != nil {
		return nil, err
	}
	if s.KeyID() != r.Brk {
		return nil, errors.New("grant: receipt signer kid must be the broker id")
	}
	payload, err := dcbor.Marshal(r)
	if err != nil {
		return nil, err
	}
	return cose.Sign(ctx, s, ReceiptContentType, payload)
}

// BrokerID derives a broker id from its Ed25519 identity public key: brk_<base32(SHA-256(pub))[:26]>, lower case
// (06 Registration).
func BrokerID(identityPub ed25519.PublicKey) string {
	sum := sha256.Sum256(identityPub)
	return "brk_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))[:26]
}

// VerifyReceipt verifies a receipt against the broker identity public key and returns it. The broker id in the
// receipt (and the COSE kid) must be the id derived from that key (BrokerID), so a key can only vouch for its own
// broker's receipts.
func VerifyReceipt(b []byte, brokerPub ed25519.PublicKey) (Receipt, error) {
	if len(b) > MaxReceiptBytes {
		return Receipt{}, errors.New("grant: receipt too large")
	}
	if len(brokerPub) != ed25519.PublicKeySize {
		return Receipt{}, errors.New("grant: invalid broker public key")
	}
	m, err := cose.Parse(b, ReceiptContentType)
	if err != nil {
		return Receipt{}, fmt.Errorf("grant: receipt: %w", err)
	}
	if err := m.Verify(brokerPub); err != nil {
		return Receipt{}, fmt.Errorf("grant: receipt: %w", err)
	}
	if err := checkReceiptVersion(m.Payload); err != nil {
		return Receipt{}, err
	}
	var r Receipt
	if err := dcbor.Unmarshal(m.Payload, &r); err != nil {
		return Receipt{}, fmt.Errorf("grant: receipt: %w", err)
	}
	if err := ValidateReceipt(r); err != nil {
		return Receipt{}, err
	}
	id := BrokerID(brokerPub)
	if subtle.ConstantTimeCompare([]byte(r.Brk), []byte(id)) != 1 || r.Brk != m.Header.Kid {
		return Receipt{}, errors.New("grant: receipt broker id does not match the signing key")
	}
	return r, nil
}

// EqualHash reports whether two 32-byte hashes (rh, dh, ah, …) are equal, in constant time. It is false unless
// both are exactly 32 bytes.
func EqualHash(a, b []byte) bool {
	return len(a) == 32 && len(b) == 32 && subtle.ConstantTimeCompare(a, b) == 1
}
