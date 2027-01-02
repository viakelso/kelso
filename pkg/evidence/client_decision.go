package evidence

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A client decision (docs/design/35-client-approvals.md): a registered app's decision on an approval for the person
// it acts for, a compact JWS signed with the app's registered key over kelso's statement. approval.decided records
// the JWS and the public JWK that verified it (client_key.jwk), so the decision verifies offline: the signature with
// that key, and the statement hash against the statement the entry records. The step-up it reports (amr,
// auth_time) is the app's claim; nothing offline can check it.

// ClientDecisionType is the JWS typ of a client decision.
const ClientDecisionType = "kelso-approval+jwt"

// ClientDecisionAlgorithms are the algorithms of the client keys kelso registers.
var ClientDecisionAlgorithms = []string{JWSES256, JWSEdDSA}

// ErrClientDecision wraps every VerifyClientDecision failure.
var ErrClientDecision = errors.New("evidence: client decision invalid")

func clientErr(what string) error { return fmt.Errorf("%w: %s", ErrClientDecision, what) }

// ClientDecision is a verified client decision's content.
type ClientDecision struct {
	Kid      string
	Iss      string // the app's client id
	Sub      string // the person
	Aid      string // the approval
	STHash   []byte // SHA-256 of the statement bytes; nil for a reject that names no statement
	Decision string // approve or reject
	AMR      []string
	AuthTime time.Time // zero for ["none"]
	Iat, Exp time.Time
	Jti      string
	// Thumbprint is the RFC 7638 thumbprint of the key that verified the signature.
	Thumbprint string
}

// clientHeaderMembers are the header members a client decision may carry; a key or key URL in the header (jwk,
// jku, x5u, x5c) and crit are refused: the key is the one recorded.
var clientHeaderMembers = []string{"alg", "kid", "typ"}

// VerifyClientDecision checks a compact client decision against the public JWK that verified it when it was made:
// the header (typ, an allowed alg that fits the key, a kid matching the key's when both have one), the signature,
// and the claims' shape. It checks no time and no binding: VerifyClientDecisionFor does.
func VerifyClientDecision(compact string, jwkRaw []byte) (ClientDecision, error) {
	var d ClientDecision
	if len(compact) > MaxIDTokenBytes {
		return d, clientErr("too large")
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return d, clientErr("not a compact JWS")
	}
	hb, err1 := b64(parts[0])
	pb, err2 := b64(parts[1])
	sig, err3 := b64(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(sig) == 0 {
		return d, clientErr("encoding")
	}
	hk, err := objectMembers(hb)
	if err != nil {
		return d, clientErr("header")
	}
	for _, k := range hk {
		if !slices.Contains(clientHeaderMembers, k) {
			return d, clientErr("header member " + k)
		}
	}
	var h struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(hb, &h); err != nil || h.Typ != ClientDecisionType || !slices.Contains(ClientDecisionAlgorithms, h.Alg) {
		return d, clientErr("header")
	}
	k, err := ParseUpstreamKey(jwkRaw)
	if err != nil {
		return d, fmt.Errorf("%w: key: %w", ErrClientDecision, err)
	}
	if !k.fits(h.Alg) || h.Kid != "" && k.Kid != "" && h.Kid != k.Kid {
		return d, clientErr("the key doesn't fit")
	}
	if !k.verify(h.Alg, []byte(parts[0]+"."+parts[1]), sig) {
		return d, clientErr("signature")
	}
	if _, err := objectMembers(pb); err != nil {
		return d, clientErr("claims")
	}
	var c struct {
		Iss      string   `json:"iss"`
		Sub      string   `json:"sub"`
		Aid      string   `json:"aid"`
		STHash   *string  `json:"st_hash"`
		Decision string   `json:"decision"`
		AMR      []string `json:"amr"`
		AuthTime *int64   `json:"auth_time"`
		Iat      *int64   `json:"iat"`
		Exp      *int64   `json:"exp"`
		Jti      string   `json:"jti"`
	}
	if err := json.Unmarshal(pb, &c); err != nil || c.Iat == nil || c.Exp == nil || len(c.AMR) == 0 ||
		(c.Decision != DecisionApprove && c.Decision != DecisionAnswer && c.Decision != "reject") {
		return d, clientErr("claims")
	}
	var st []byte
	if c.STHash != nil {
		st, err = base64.RawURLEncoding.DecodeString(*c.STHash)
	}
	if err != nil || len(st) != sha256.Size && (c.STHash != nil || c.Decision != "reject") {
		return d, clientErr("st_hash")
	}
	d = ClientDecision{Kid: h.Kid, Iss: c.Iss, Sub: c.Sub, Aid: c.Aid, STHash: st, Decision: c.Decision,
		AMR: c.AMR, Iat: time.Unix(*c.Iat, 0).UTC(), Exp: time.Unix(*c.Exp, 0).UTC(), Jti: c.Jti, Thumbprint: k.Thumbprint()}
	if c.AuthTime != nil && !slices.Equal(c.AMR, []string{"none"}) {
		d.AuthTime = time.Unix(*c.AuthTime, 0).UTC()
	}
	return d, nil
}

// ClientDecisionWant is what an approval.decided entry says a client decision is.
type ClientDecisionWant struct {
	App       string // the entry's app: the decision's issuer
	Decider   string // the entry's decider: the decision's subject
	Approval  string
	Decision  string // the entry's decision: approve, answer or deny
	Statement []byte // the entry's statement bytes; none for a reject that names no statement
	JKT       string // the entry's client_key.jkt
	At        time.Time
}

// VerifyClientDecisionFor verifies a client decision as VerifyClientDecision does and checks that it is the one the
// entry records: issued by the entry's app for its decider, naming its approval, with its verdict (reject is the
// entry's deny), over SHA-256 of its statement (a reject may name none; then the entry has none), verified by the key whose thumbprint it records, and valid when the
// entry was written.
func VerifyClientDecisionFor(compact string, jwkRaw []byte, w ClientDecisionWant) (ClientDecision, error) {
	d, err := VerifyClientDecision(compact, jwkRaw)
	if err != nil {
		return d, err
	}
	verdict := d.Decision
	if verdict == "reject" {
		verdict = "deny"
	}
	sum := sha256.Sum256(w.Statement)
	switch {
	case d.Thumbprint != w.JKT:
		return d, clientErr("the key isn't the one the entry names")
	case d.Iss != w.App || d.Sub != w.Decider || d.Aid != w.Approval || verdict != w.Decision:
		return d, clientErr("the decision isn't the entry's")
	case d.STHash == nil && len(w.Statement) != 0:
		return d, clientErr("the entry records a statement that the decision doesn't sign")
	case d.STHash != nil && subtle.ConstantTimeCompare(sum[:], d.STHash) != 1:
		return d, clientErr("the decision signs another statement than the entry records")
	case !w.At.IsZero() && (w.At.Before(d.Iat.Add(-5*time.Second)) || !w.At.Before(d.Exp)):
		return d, clientErr("the entry was written outside the decision's validity")
	}
	return d, nil
}
