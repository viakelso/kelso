package brokerlocal

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/passkey"
)

// Owner confirmations (26 Owner-confirmed connections): a connection whose fence takes config on a host that isn't
// well-known is created over the tunnel only with a passkey assertion, by an approver the broker pinned, over a
// statement that carries the exact connection record of the CREATE proposal. CDDL: api/cddl/broker-local.cddl
// connection-statement, connection-evidence, approver-set.

// Refusal codes of a CREATE with a confirmation (ChangeOutcome.code).
const (
	// CodeApproversUnpinned: the broker pins no approver, so it can't accept a confirmation.
	CodeApproversUnpinned = "approvers_unpinned"
	// CodeConfirmationInvalid: the statement or the assertion doesn't verify, or doesn't match the proposal.
	CodeConfirmationInvalid = "confirmation_invalid"
)

// ApproversID is the change-log id of a change to the pinned approvers (kind "settings", local operator only),
// logged like a trust-bundle pin: prev_digest and new_digest are SHA-256 of the encoded sets.
const ApproversID = "approvers"

// Confirmation constants.
const (
	ConfirmationTag         = "kelso-connection-v1" // challenge = SHA-256(ConfirmationTag || statement)
	MaxConfirmationLifetime = 600 * time.Second     // exp - iat
	ConfirmationSkew        = 30 * time.Second      // iat may run this far ahead of the verifier's clock
	MaxApprovers            = 64
	MaxApproverNameBytes    = 128
)

// ErrConfirmation is wrapped by every VerifyConfirmation failure; the reason is structural and never quotes input.
var ErrConfirmation = errors.New("brokerlocal: confirmation invalid")

func confirmationFail(reason string) error { return errors.Join(ErrConfirmation, errors.New(reason)) }

// ConnectionStatement is what an owner confirms with a passkey.
type ConnectionStatement struct {
	V     uint   `cbor:"v"`
	Wsp   string `cbor:"ten"`
	Brk   string `cbor:"brk"`
	Rec   []byte `cbor:"rec"`   // the exact dCBOR connection-record of the CREATE proposal
	Label string `cbor:"label"` // the gateway's label, shown to the person; the broker doesn't read it
	Iat   uint64 `cbor:"iat"`   // unix seconds
	Exp   uint64 `cbor:"exp"`
}

// ConnectionEvidence is the WebAuthn assertion over ConfirmationChallenge(statement).
type ConnectionEvidence struct {
	Cred []byte `cbor:"cred"`
	AD   []byte `cbor:"ad"`
	CDJ  []byte `cbor:"cdj"`
	Sig  []byte `cbor:"sig"`
}

// ApproverSet is the set of approvers a broker pins, with the relying party their passkeys belong to.
type ApproverSet struct {
	V         uint       `cbor:"v"`
	RPID      string     `cbor:"rp_id"`
	Origin    string     `cbor:"origin"`
	Approvers []Approver `cbor:"approvers"`
}

// Approver is one pinned passkey of an owner.
type Approver struct {
	User string `cbor:"user"`           // "usr_…"
	Cred []byte `cbor:"cred"`           // credential id
	Key  []byte `cbor:"key"`            // COSE_Key
	Name string `cbor:"name,omitempty"` // the passkey's name, display only
}

// ConfirmationChallenge is the WebAuthn challenge over a statement's exact bytes.
func ConfirmationChallenge(st []byte) []byte {
	h := sha256.New()
	h.Write([]byte(ConfirmationTag))
	h.Write(st)
	return h.Sum(nil)
}

// checkCodeTag separates the check code's hash from every other use of a confirmation challenge.
const checkCodeTag = "kelso connection check\x00"

// ConfirmationCheckCode is the short code that ties a confirmation page to the terminal that asked for it (28 Owner
// confirmations from the CLI): the first six base32 characters of SHA-256("kelso connection check\0" ‖ challenge),
// as XXX-XXX. The CLI shows it; the page asks the person to type it and compares it with the code of the statement
// it decoded itself.
func ConfirmationCheckCode(challenge []byte) string {
	h := sha256.Sum256(append([]byte(checkCodeTag), challenge...))
	c := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:])[:6]
	return c[:3] + "-" + c[3:]
}

// MarshalStatement validates and encodes a statement.
func MarshalStatement(s ConnectionStatement) ([]byte, error) {
	if err := validStatement(s); err != nil {
		return nil, err
	}
	return Marshal(s)
}

// DecodeStatement decodes a statement strictly and checks its shape (not its time window: VerifyConfirmation).
func DecodeStatement(b []byte) (ConnectionStatement, error) {
	var s ConnectionStatement
	if err := decodeStrict(b, &s); err != nil {
		return ConnectionStatement{}, err
	}
	return s, validStatement(s)
}

func validStatement(s ConnectionStatement) error {
	switch {
	case s.V != Version:
		return invalid("v", "must be %d", Version)
	case s.Wsp == "" || len(s.Wsp) > 64 || s.Brk == "" || len(s.Brk) > 64:
		return invalid("ten, brk", "required, at most 64 bytes")
	case len(s.Rec) == 0:
		return invalid("rec", "required")
	case !ValidLabel(s.Label):
		return invalid("label", "a connection label")
	case s.Exp <= s.Iat || s.Exp-s.Iat > uint64(MaxConfirmationLifetime/time.Second):
		return invalid("exp", "after iat, at most %s later", MaxConfirmationLifetime)
	}
	return nil
}

// MarshalEvidence encodes evidence.
func MarshalEvidence(e ConnectionEvidence) ([]byte, error) {
	if err := validEvidence(e); err != nil {
		return nil, err
	}
	return Marshal(e)
}

// DecodeEvidence decodes evidence strictly.
func DecodeEvidence(b []byte) (ConnectionEvidence, error) {
	var e ConnectionEvidence
	if err := decodeStrict(b, &e); err != nil {
		return ConnectionEvidence{}, err
	}
	return e, validEvidence(e)
}

func validEvidence(e ConnectionEvidence) error {
	switch {
	case len(e.Cred) == 0 || len(e.Cred) > passkey.MaxCredentialID:
		return invalid("cred", "1 to %d bytes", passkey.MaxCredentialID)
	case len(e.AD) == 0 || len(e.AD) > passkey.MaxAuthDataBytes:
		return invalid("ad", "1 to %d bytes", passkey.MaxAuthDataBytes)
	case len(e.CDJ) == 0 || len(e.CDJ) > passkey.MaxClientDataBytes:
		return invalid("cdj", "1 to %d bytes", passkey.MaxClientDataBytes)
	case len(e.Sig) == 0 || len(e.Sig) > passkey.MaxSignatureBytes:
		return invalid("sig", "1 to %d bytes", passkey.MaxSignatureBytes)
	}
	return nil
}

// MarshalApproverSet validates and encodes an approver set.
func MarshalApproverSet(a ApproverSet) ([]byte, error) {
	if err := ValidateApproverSet(a); err != nil {
		return nil, err
	}
	return Marshal(a)
}

// DecodeApproverSet decodes an approver set strictly and validates it, keys included.
func DecodeApproverSet(b []byte) (ApproverSet, error) {
	var a ApproverSet
	if err := decodeStrict(b, &a); err != nil {
		return ApproverSet{}, err
	}
	return a, ValidateApproverSet(a)
}

// ValidateApproverSet checks an approver set: version, an RP ID that the origin's host is or ends with, an https
// origin without path, unique credential ids, user ids, and keys that pkg/passkey accepts. An empty set is valid
// (nothing pinned).
func ValidateApproverSet(a ApproverSet) error {
	if a.V != Version {
		return invalid("v", "must be %d", Version)
	}
	if len(a.Approvers) == 0 && a.RPID == "" && a.Origin == "" {
		return nil
	}
	u, err := url.Parse(a.Origin)
	switch {
	case err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" ||
		u.User != nil || a.Origin != u.Scheme+"://"+u.Host:
		return invalid("origin", "an https origin")
	case a.RPID == "" || len(a.RPID) > 253 || (u.Hostname() != a.RPID && !strings.HasSuffix(u.Hostname(), "."+a.RPID)):
		return invalid("rp_id", "the origin's host or a parent domain of it")
	case len(a.Approvers) > MaxApprovers:
		return invalid("approvers", "at most %d", MaxApprovers)
	}
	for i, ap := range a.Approvers {
		switch {
		case !strings.HasPrefix(ap.User, "usr_") || len(ap.User) > 64:
			return invalid("approvers.user", "a user id")
		case len(ap.Cred) == 0 || len(ap.Cred) > passkey.MaxCredentialID:
			return invalid("approvers.cred", "1 to %d bytes", passkey.MaxCredentialID)
		case len(ap.Name) > MaxApproverNameBytes:
			return invalid("approvers.name", "at most %d bytes", MaxApproverNameBytes)
		case slices.ContainsFunc(a.Approvers[:i], func(o Approver) bool { return bytes.Equal(o.Cred, ap.Cred) }):
			return invalid("approvers.cred", "unique")
		}
		if _, _, err := passkey.ParsePublicKey(ap.Key); err != nil {
			return invalid("approvers.key", "a passkey public key")
		}
	}
	return nil
}

// Fingerprint is a short, stable display form of an approver's public key, for comparing pins on the broker host
// with the passkeys the admin lists: the first 8 bytes of SHA-256(COSE_Key), hex, in groups of four.
func Fingerprint(key []byte) string {
	h := sha256.Sum256(key)
	x := hex.EncodeToString(h[:8])
	return x[0:4] + "-" + x[4:8] + "-" + x[8:12] + "-" + x[12:16]
}

// ApproverSetDigest names one exact approver set (site, origin, every passkey and its name) for the local operator:
// `kelso-broker approvers show` prints it and `approvers pin --expect` pins only the set it names, so the gateway
// can't swap the offer between the look and the pin. The first 16 bytes of SHA-256(the set's dCBOR), hex, in groups
// of four.
func ApproverSetDigest(a ApproverSet) (string, error) {
	b, err := MarshalApproverSet(a)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	x := hex.EncodeToString(h[:16])
	parts := make([]string, 0, 8)
	for i := 0; i < len(x); i += 4 {
		parts = append(parts, x[i:i+4])
	}
	return strings.Join(parts, "-"), nil
}

// Expect is what a confirmation must match at the verifier.
type Expect struct {
	Workspace string
	Broker    string
	Object    []byte    // the exact record bytes of the CREATE proposal
	Now       time.Time // the verifier's clock
}

// VerifyConfirmation verifies a statement and its evidence (26 Broker checks, steps 3 and 4) against the pinned
// approvers: the statement decodes strictly and names the expected workspace and broker, its record is byte-equal to
// the proposal's object, iat ≤ now + skew, now ≤ exp, exp - iat ≤ MaxConfirmationLifetime; the evidence names a
// pinned credential and the assertion over ConfirmationChallenge(statement) verifies against that credential's
// pinned key, RP ID and origin, with UP and UV. It returns the statement and the approver.
func VerifyConfirmation(st, ev []byte, want Expect, pins ApproverSet) (ConnectionStatement, Approver, error) {
	s, err := DecodeStatement(st)
	if err != nil {
		return ConnectionStatement{}, Approver{}, confirmationFail("statement")
	}
	switch {
	case subtle.ConstantTimeCompare([]byte(s.Wsp), []byte(want.Workspace)) != 1 ||
		subtle.ConstantTimeCompare([]byte(s.Brk), []byte(want.Broker)) != 1:
		return s, Approver{}, confirmationFail("statement for another workspace or broker")
	case !bytes.Equal(s.Rec, want.Object):
		return s, Approver{}, confirmationFail("statement for another record")
	case time.Unix(int64(s.Iat), 0).After(want.Now.Add(ConfirmationSkew)): //nolint:gosec // G115: bounded by Exp checks
		return s, Approver{}, confirmationFail("statement from the future")
	case want.Now.After(time.Unix(int64(s.Exp), 0)): //nolint:gosec // G115: as above
		return s, Approver{}, confirmationFail("statement expired")
	}
	e, err := DecodeEvidence(ev)
	if err != nil {
		return s, Approver{}, confirmationFail("evidence")
	}
	i := slices.IndexFunc(pins.Approvers, func(a Approver) bool { return subtle.ConstantTimeCompare(a.Cred, e.Cred) == 1 })
	if i < 0 {
		return s, Approver{}, confirmationFail("credential not pinned")
	}
	ap := pins.Approvers[i]
	_, err = passkey.Verify(passkey.Assertion{Cred: e.Cred, AD: e.AD, CDJ: e.CDJ, Sig: e.Sig}, ConfirmationChallenge(st),
		passkey.Key{CredentialID: ap.Cred, COSEKey: ap.Key, RPID: pins.RPID, Origin: pins.Origin})
	if err != nil {
		return s, Approver{}, errors.Join(ErrConfirmation, err)
	}
	return s, ap, nil
}
