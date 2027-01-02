package tokens

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// A client's signed approval decision (docs/design/35-client-approvals.md): a registered app whose admin turned on
// signed_approval_decisions approves or rejects a held call for the person it acts for with a compact JWS signed by
// a key of its registered JWKS, the same keys as its private_key_jwt assertions. The JWS binds the approval, the hash
// of kelso's statement, the decision, the person and the step-up the client did; kelso keeps its jti until exp.
//
// As for client assertions, parsing and verification are split: ParseClientDecision checks the shape and returns the
// claimed client (iss), VerifySignature checks the signature with that client's keys, and Check the claims against
// the request and the clock. Nothing is trusted before both return nil.

// ClientDecisionType is the decision's typ (explicit typing, RFC 8725 §3.11): a client assertion, an ID token or a
// DPoP proof never passes as a decision.
const ClientDecisionType = "kelso-approval+jwt"

// Decisions a client signs.
const (
	ClientApprove = "approve"
	ClientAnswer  = "answer" // the response to a service's own question that the statement names
	ClientReject  = "reject"
)

// Step-up methods a client reports in amr (core.StepUpMethods).
const (
	AMRPasskey  = core.StepUpPasskey
	AMRTOTP     = core.StepUpTOTP
	AMRPassword = core.StepUpPassword
	AMRNone     = core.StepUpNone
)

// AMRMethods lists the step-up methods.
var AMRMethods = core.StepUpMethods

// ClientDecisionSkew is how far in the future iat and auth_time may be: the allowance kelso gives every proof.
const ClientDecisionSkew = proofFutureMax

// maxDecisionJTI bounds the decision's jti.
const maxDecisionJTI = 128

// decisionJTITag separates a decision's jti from the client's assertion jtis in the per-client replay table.
const decisionJTITag = "kelso-approval-decision\x00"

// Errors of a client decision. They name the failing check (the API's detail), never a value from the JWS.
var (
	// ErrDecisionSignature is every refusal of the JWS's shape, header or signature.
	ErrDecisionSignature = errors.New("signature")
	// ErrDecisionClaims is a claim missing, malformed or naming another client, audience, person or approval.
	ErrDecisionClaims = errors.New("claims")
	// ErrDecisionExpired is a decision past exp, signed in the future, older than the client's approval_max_age, or
	// valid for longer than it.
	ErrDecisionExpired = errors.New("expired")
	// ErrDecisionStepUpStale is a step-up (auth_time) after the decision was signed or older than approval_max_age.
	ErrDecisionStepUpStale = errors.New("step_up_stale")
)

// ClientDecision is a parsed, not yet verified, client decision.
type ClientDecision struct {
	// ClientID is the claimed client (iss). It is a lookup key only until VerifySignature returns nil.
	ClientID string
	// KeyID is the header's kid ("" when absent).
	KeyID string

	j      *jws
	claims decisionClaims
	stHash []byte
	key    crypto.PublicKey // set by VerifySignature
}

type decisionClaims struct {
	Iss      string          `json:"iss"`
	Aud      json.RawMessage `json:"aud"`
	Sub      string          `json:"sub"`
	Aid      string          `json:"aid"`
	StHash   *string         `json:"st_hash"`
	Decision string          `json:"decision"`
	AMR      []string        `json:"amr"`
	AuthTime *int64          `json:"auth_time"`
	Iat      *int64          `json:"iat"`
	Exp      *int64          `json:"exp"`
	Jti      string          `json:"jti"`
}

// ParseClientDecision checks a decision's shape: a compact JWS in ES256 or EdDSA with typ kelso-approval+jwt and no
// key-locating header, whose claims are exactly the decision's members, each well formed. It verifies nothing
// against keys, the request or the clock.
func ParseClientDecision(compact string) (*ClientDecision, error) {
	j, err := parseJWS(compact)
	if err != nil || j.header.JWK != nil || j.header.Typ != ClientDecisionType {
		return nil, ErrDecisionSignature
	}
	if j.header.Kid != "" && !clientIdent(j.header.Kid) {
		return nil, ErrDecisionSignature
	}
	var c decisionClaims
	if err := strictJSON(j.payload, &json.RawMessage{}); err != nil {
		return nil, ErrDecisionClaims
	}
	dec := json.NewDecoder(bytes.NewReader(j.payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, ErrDecisionClaims
	}
	var st []byte
	if c.StHash != nil {
		if st, err = b64.DecodeString(*c.StHash); err != nil || len(st) != sha256.Size {
			return nil, ErrDecisionClaims
		}
	}
	switch {
	case !clientIdent(c.Iss) || c.Aud == nil || c.Sub == "" || c.Aid == "":
		return nil, ErrDecisionClaims
	case st == nil && c.Decision != ClientReject: // a reject may name no statement: kelso builds none for a request too large to approve
		return nil, ErrDecisionClaims
	case c.Decision != ClientApprove && c.Decision != ClientAnswer && c.Decision != ClientReject:
		return nil, ErrDecisionClaims
	case !clientIdent(c.Jti) || len(c.Jti) > maxDecisionJTI || c.Iat == nil || c.Exp == nil:
		return nil, ErrDecisionClaims
	case !validAMR(c.AMR):
		return nil, ErrDecisionClaims
	case c.AuthTime == nil && !slices.Equal(c.AMR, []string{AMRNone}):
		return nil, ErrDecisionClaims
	}
	return &ClientDecision{ClientID: c.Iss, KeyID: j.header.Kid, j: j, claims: c, stHash: st}, nil
}

// validAMR accepts 1 to len(AMRMethods) distinct known methods, with none only alone.
func validAMR(amr []string) bool {
	if len(amr) == 0 || len(amr) > len(AMRMethods) {
		return false
	}
	for i, m := range amr {
		if !slices.Contains(AMRMethods, m) || slices.Contains(amr[:i], m) || (m == AMRNone && len(amr) != 1) {
			return false
		}
	}
	return true
}

// VerifySignature checks the signature with the client's keys. ErrClientKeyUnknown means the kid isn't in keys (a
// client with a JWKS URL may refetch it once); any other failure is ErrDecisionSignature.
func (d *ClientDecision) VerifySignature(keys ClientKeys) error {
	pub, ok := keys.lookup(d.KeyID)
	if !ok {
		return ErrClientKeyUnknown
	}
	if err := d.j.verify(pub); err != nil {
		return ErrDecisionSignature
	}
	d.key = pub
	return nil
}

// DecisionCheck is what a decision's claims must say.
type DecisionCheck struct {
	Issuer   string        // kelso's issuer identifier: the only audience
	Client   string        // the client id of the caller's token
	Subject  string        // the person the caller's token acts for
	Approval string        // the approval the request names
	MaxAge   time.Duration // the client's approval_max_age
	Now      time.Time
}

// Check checks the claims after VerifySignature: iss, aud, sub and aid as c says (ErrDecisionClaims); exp in the
// future, iat not in the future and at most MaxAge old, and exp at most MaxAge after iat (ErrDecisionExpired); and
// auth_time, unless the step-up was none, not after iat and at most MaxAge old (ErrDecisionStepUpStale).
func (d *ClientDecision) Check(c DecisionCheck) error {
	if d.key == nil {
		return ErrDecisionSignature
	}
	cl := d.claims
	if c.Issuer == "" || c.MaxAge <= 0 || cl.Iss != c.Client || !audienceIs(cl.Aud, c.Issuer) || cl.Sub != c.Subject ||
		cl.Aid != c.Approval {
		return ErrDecisionClaims
	}
	iat, exp := time.Unix(*cl.Iat, 0), time.Unix(*cl.Exp, 0)
	if !c.Now.Before(exp) || iat.After(c.Now.Add(ClientDecisionSkew)) || c.Now.Sub(iat) > c.MaxAge ||
		exp.Sub(iat) > c.MaxAge {
		return ErrDecisionExpired
	}
	if at, ok := d.AuthTime(); ok {
		if at.After(iat.Add(ClientDecisionSkew)) || c.Now.Sub(at) > c.MaxAge {
			return ErrDecisionStepUpStale
		}
	}
	return nil
}

// Decision is approve or reject.
func (d *ClientDecision) Decision() string { return d.claims.Decision }

// Subject is the person the decision is for (sub).
func (d *ClientDecision) Subject() string { return d.claims.Sub }

// Approval is the approval the decision names (aid).
func (d *ClientDecision) Approval() string { return d.claims.Aid }

// StatementHash is SHA-256 of the statement bytes the decision binds (st_hash, decoded); nil for a reject without one.
func (d *ClientDecision) StatementHash() []byte { return bytes.Clone(d.stHash) }

// AMR is the step-up methods the client reported.
func (d *ClientDecision) AMR() []string { return slices.Clone(d.claims.AMR) }

// AuthTime is the step-up's time; ok is false for a step-up of none, whose auth_time is ignored.
func (d *ClientDecision) AuthTime() (time.Time, bool) {
	if d.claims.AuthTime == nil || slices.Equal(d.claims.AMR, []string{AMRNone}) {
		return time.Time{}, false
	}
	return time.Unix(*d.claims.AuthTime, 0), true
}

// Expiry is the decision's exp: until when its jti must be remembered.
func (d *ClientDecision) Expiry() time.Time { return time.Unix(*d.claims.Exp, 0) }

// JTIHash is the replay record's key: SHA-256 of a tag and the jti, so a decision's jti never collides with the
// same client's assertion jtis kept in the same table.
func (d *ClientDecision) JTIHash() []byte {
	h := sha256.Sum256([]byte(decisionJTITag + d.claims.Jti))
	return h[:]
}

// KeyThumbprint is the RFC 7638 thumbprint of the key that verified the signature ("" before VerifySignature).
func (d *ClientDecision) KeyThumbprint() string {
	if d.key == nil {
		return ""
	}
	tp, err := Thumbprint(d.key)
	if err != nil {
		return ""
	}
	return tp
}

// KeyJWK is the public JWK (RFC 7517) of the key that verified the signature, without kid: nil before
// VerifySignature.
func (d *ClientDecision) KeyJWK() map[string]string {
	if d.key == nil {
		return nil
	}
	j, err := publicJWK(d.key)
	if err != nil {
		return nil
	}
	return j
}

// MeetsStepUp reports whether the reported methods include one of want; an empty want accepts any.
func MeetsStepUp(amr, want []string) bool {
	return len(want) == 0 || slices.ContainsFunc(amr, func(m string) bool { return slices.Contains(want, m) })
}
