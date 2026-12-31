package evidence

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

// Upstream evidence (ADR-0027 §2 and §5): the encoding of upstream-evidence and of a
// decision's evidence set (api/cddl/approval.cddl), the derived nonce, and the offline verification of an upstream
// confirmation against the provider key and the link the audit log recorded.

// UpstreamPurposeApproval is the confirmation purpose of an approval statement or batch (confirm_challenges.purpose,
// the gateway's core.ConfirmApproval): the purpose an approval decision's nonce is derived under.
const UpstreamPurposeApproval = "approval"

// UpstreamMaxSkew is the clock skew offline verification allows: ADR-0027 §2.4 caps a workspace's skew at 120 s, so
// no token the gateway could have accepted is refused here, and nothing more lenient is.
const UpstreamMaxSkew = 120 * time.Second

// ErrUpstream is wrapped by every upstream evidence failure (an *UpstreamError says why).
var ErrUpstream = errors.New("evidence: upstream evidence invalid")

// UpstreamReason names why an upstream evidence was refused. The values are stable: tools match on them.
type UpstreamReason string

// Reasons of VerifyUpstream and the offline verifier (cli/cmd/audit) that builds on it.
const (
	ReasonFormat              UpstreamReason = "format"               // the evidence or its ID token is malformed
	ReasonStatement           UpstreamReason = "statement"            // st isn't a valid statement or batch, or i is out of range
	ReasonAlg                 UpstreamReason = "alg"                  // an algorithm outside the allow-list, or one the key doesn't fit
	ReasonKey                 UpstreamReason = "key"                  // the recorded key is unusable, or its id differs from the token's
	ReasonSignature           UpstreamReason = "signature"            // the ID token's signature doesn't verify
	ReasonIssuer              UpstreamReason = "iss"                  // the token's issuer isn't the link's
	ReasonAudience            UpstreamReason = "aud"                  // the token isn't for the client (aud, azp)
	ReasonNonce               UpstreamReason = "nonce"                // the nonce wasn't derived for this statement and challenge
	ReasonExpired             UpstreamReason = "exp"                  // the token had expired at the decision
	ReasonIssuedAt            UpstreamReason = "iat"                  // the token was issued after the decision
	ReasonAuthTimeMissing     UpstreamReason = "auth_time_missing"    // the token carries no auth_time
	ReasonAuthTimeChallenge   UpstreamReason = "auth_time_challenge"  // the sign-in is older than the challenge
	ReasonAuthTimeStatement   UpstreamReason = "auth_time_statement"  // the sign-in is older than the statement
	ReasonAuthTimeFuture      UpstreamReason = "auth_time_future"     // the sign-in is later than the token or the decision
	ReasonSubject             UpstreamReason = "sub"                  // the token's or the evidence's subject isn't the link's
	ReasonKeyUnknown          UpstreamReason = "key_unknown"          // no upstream.key_seen entry before the decision holds the key
	ReasonLinkUnknown         UpstreamReason = "link_unknown"         // no upstream.linked entry of the decider before the decision
	ReasonClientUnknown       UpstreamReason = "client_unknown"       // no client id recorded for the provider before the decision
	ReasonFloorEvidence       UpstreamReason = "floor_evidence"       // a floor decision under floor_passkey lacks one of its two evidences
	ReasonDecisionMismatch    UpstreamReason = "decision_mismatch"    // the evidence differs from its decision entry (statement, decider, challenge)
	ReasonChallengeUnrecorded UpstreamReason = "challenge_unrecorded" // the decision entry doesn't record the challenge's creation
	ReasonMethod              UpstreamReason = "method_mismatch"      // the evidence isn't of the method the workspace was in at the decision
	ReasonAuthTimeReplay      UpstreamReason = "auth_time_replay"     // an earlier decision on the link used the same token or auth_time
	ReasonChallengeReused     UpstreamReason = "challenge_reused"     // the challenge was spent before for another statement
	ReasonStatementReused     UpstreamReason = "statement_reused"     // an earlier approve entry confirmed the same statement item
	ReasonStatementExpired    UpstreamReason = "statement_expired"    // the decision was logged after the statement's exp (plus the skew)
)

// UpstreamError is an upstream evidence failure with its reason. Its message never quotes the evidence.
type UpstreamError struct {
	Reason UpstreamReason
	Detail string
}

func (e *UpstreamError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("%s: %s", ErrUpstream, e.Reason)
	}
	return fmt.Sprintf("%s: %s: %s", ErrUpstream, e.Reason, e.Detail)
}

// Is makes errors.Is(err, ErrUpstream) hold.
func (e *UpstreamError) Is(target error) bool { return target == ErrUpstream }

func upstreamErr(r UpstreamReason, detail string) error {
	return &UpstreamError{Reason: r, Detail: detail}
}

// UpstreamReasonOf returns the reason of an upstream evidence failure, or "" when err isn't one.
func UpstreamReasonOf(err error) UpstreamReason {
	var ue *UpstreamError
	if errors.As(err, &ue) {
		return ue.Reason
	}
	return ""
}

// UpstreamNonce derives the OIDC nonce of a confirmation (ADR-0027 §2.2):
// base64url(SHA-256("kelso-upstream-confirm-v1" ‖ lp(purpose) ‖ lp(challengeID) ‖ bound)), where lp is a 4-byte
// big-endian length prefix and bound the 32-byte value the passkey would have signed. Anyone holding the audit log
// can recompute it.
func UpstreamNonce(purpose, challengeID string, bound []byte) string {
	h := sha256.New()
	h.Write([]byte(UpstreamNonceTag))
	h.Write(lp(purpose))
	h.Write(lp(challengeID))
	h.Write(bound)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func lp(s string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...) // #nosec G115 -- ids and purposes are short
}

// Encode returns the deterministic CBOR of the upstream evidence after checking its shape.
func (e UpstreamEvidence) Encode() ([]byte, error) {
	if err := e.check(); err != nil {
		return nil, err
	}
	return dcbor.Marshal(e)
}

func (e UpstreamEvidence) check() error {
	switch {
	case e.V != UpstreamVersion || e.Kind != KindUpstream:
		return upstreamErr(ReasonFormat, "version or kind")
	case len(e.ST) == 0 || len(e.ST) > MaxStatementBytes:
		return upstreamErr(ReasonFormat, "statement bytes")
	case e.Who == "" || e.Iss == "" || e.Sub == "" || e.IDT == "":
		return upstreamErr(ReasonFormat, "missing member")
	case !strings.HasPrefix(e.CID, "cch_") || len(e.CID) > 64:
		return upstreamErr(ReasonFormat, "challenge id")
	case len(e.IDT) > MaxIDTokenBytes:
		return upstreamErr(ReasonFormat, "id token too large")
	}
	return nil
}

// maxUpstreamEvidenceBytes bounds an encoded upstream evidence: its statement, its token and small members.
const maxUpstreamEvidenceBytes = MaxStatementBytes + MaxIDTokenBytes + 1024

// DecodeUpstreamEvidence strictly decodes an encoded upstream evidence. It doesn't verify it; see VerifyUpstream.
func DecodeUpstreamEvidence(b []byte) (UpstreamEvidence, error) {
	var e UpstreamEvidence
	if len(b) > maxUpstreamEvidenceBytes {
		return UpstreamEvidence{}, upstreamErr(ReasonFormat, "evidence too large")
	}
	if err := dcbor.Unmarshal(b, &e); err != nil {
		return UpstreamEvidence{}, upstreamErr(ReasonFormat, "evidence encoding")
	}
	if err := e.check(); err != nil {
		return UpstreamEvidence{}, err
	}
	return e, nil
}

// MaxDecisionEvidence is the most evidences a decision carries: one of each kind (ADR-0027 §7).
const MaxDecisionEvidence = 2

// Encode returns the deterministic CBOR of a decision's evidence set (decision-evidence): the single WebAuthn
// evidence map for a set of one WebAuthn evidence, so a passkey decision has the encoding it has without upstream
// evidence, else an array of the items in order. Each item must hold exactly one evidence, no kind may repeat, and a
// set of both kinds is [upstream-evidence, webauthn-evidence] (ADR-0027 §7), so a set has one encoding.
func (d DecisionEvidence) Encode() ([]byte, error) {
	if len(d) == 0 || len(d) > MaxDecisionEvidence {
		return nil, upstreamErr(ReasonFormat, "evidence count")
	}
	if len(d) == 2 && d[0].Kind() == KindWebAuthn {
		return nil, upstreamErr(ReasonFormat, "evidence order: the upstream evidence comes first")
	}
	if len(d) == 1 && d[0].Kind() == KindWebAuthn {
		return d[0].WebAuthn.Encode()
	}
	items := make([]cbor.RawMessage, 0, len(d))
	seen := map[Kind]bool{}
	for _, it := range d {
		k := it.Kind()
		if k == "" || seen[k] {
			return nil, upstreamErr(ReasonFormat, "evidence item kind")
		}
		seen[k] = true
		var (
			b   []byte
			err error
		)
		if k == KindWebAuthn {
			b, err = it.WebAuthn.Encode()
		} else {
			b, err = it.Upstream.Encode()
		}
		if err != nil {
			return nil, err
		}
		items = append(items, b)
	}
	return dcbor.Marshal(items)
}

// Statement returns the exact statement or batch bytes the decision's first evidence confirms. Whoever relies on it
// for a set of two checks that the other evidence confirms the same bytes.
func (d DecisionEvidence) Statement() []byte {
	switch {
	case len(d) == 0:
		return nil
	case d[0].WebAuthn != nil:
		return d[0].WebAuthn.ST
	case d[0].Upstream != nil:
		return d[0].Upstream.ST
	}
	return nil
}

// DecodeDecisionEvidence strictly decodes a decision's evidence set: the single WebAuthn evidence map, or an array
// of one upstream evidence or of an upstream and a WebAuthn evidence in that order. Only the encoding Encode produces
// is accepted: an array of a lone WebAuthn evidence, or the two kinds in the other order, is refused, so one set
// never has two encodings. It verifies nothing.
func DecodeDecisionEvidence(b []byte) (DecisionEvidence, error) {
	if len(b) == 0 || len(b) > MaxDecisionEvidence*maxUpstreamEvidenceBytes {
		return nil, upstreamErr(ReasonFormat, "evidence size")
	}
	if b[0]>>5 == 5 { // a map: the single WebAuthn evidence
		ev, err := DecodeEvidence(b)
		if err != nil {
			return nil, upstreamErr(ReasonFormat, "webauthn evidence")
		}
		return DecisionEvidence{{WebAuthn: &ev}}, nil
	}
	var items []cbor.RawMessage
	if err := dcbor.Unmarshal(b, &items); err != nil {
		return nil, upstreamErr(ReasonFormat, "evidence set encoding")
	}
	if len(items) == 0 || len(items) > MaxDecisionEvidence {
		return nil, upstreamErr(ReasonFormat, "evidence count")
	}
	out := make(DecisionEvidence, 0, len(items))
	seen := map[Kind]bool{}
	for _, raw := range items {
		var probe map[string]cbor.RawMessage
		if err := cbor.Unmarshal(raw, &probe); err != nil {
			return nil, upstreamErr(ReasonFormat, "evidence item")
		}
		var it EvidenceItem
		if _, upstream := probe["kind"]; upstream {
			u, err := DecodeUpstreamEvidence(raw)
			if err != nil {
				return nil, err
			}
			it.Upstream = &u
		} else {
			w, err := DecodeEvidence(raw)
			if err != nil {
				return nil, upstreamErr(ReasonFormat, "webauthn evidence")
			}
			it.WebAuthn = &w
		}
		if seen[it.Kind()] {
			return nil, upstreamErr(ReasonFormat, "evidence kind repeated")
		}
		seen[it.Kind()] = true
		out = append(out, it)
	}
	if out[0].Kind() != KindUpstream {
		// [webauthn] is the single map, and [webauthn, upstream] is [upstream, webauthn].
		return nil, upstreamErr(ReasonFormat, "evidence set not in its one encoding")
	}
	return out, nil
}

// UpstreamLink is the provider identity a decider's membership is linked to (upstream.linked), with the client the
// tokens must be issued to (the provider's client id when the decision was taken).
type UpstreamLink struct {
	Issuer   string
	Subject  string
	ClientID string
}

// UpstreamVerified is the result of a successful VerifyUpstream.
type UpstreamVerified struct {
	Statement Statement // the confirmed statement (the batch item for a batch evidence)
	Index     int
	InBatch   bool
	Batch     Batch
	// Who is the decider the evidence names. It isn't covered by the token: the caller checks that the link is
	// Who's and that Who may decide.
	Who        string
	Issuer     string
	Subject    string
	Kid        string
	Alg        string
	Thumbprint string
	AuthTime   time.Time
	IssuedAt   time.Time
	ExpiresAt  time.Time
	ACR        string
	AMR        []string
}

// VerifyUpstream verifies an upstream evidence of an approval decision offline (ADR-0027 §5): the statement or
// batch decodes; the ID token's JWS signature verifies with providerKey under an allowed algorithm; iss is the
// link's issuer and the evidence's; aud contains the link's client, azp is that client when present, and a token
// with several audiences carries azp; the nonce is the one derived for purpose approval, the evidence's challenge
// and SHA-256("kelso-approval-v2" ‖ st); exp and iat hold at decidedAt (the time of the approval.decided entry,
// never the verifier's clock), each within UpstreamMaxSkew; auth_time is present, not before
// challengeCreatedAt − skew, not before the statement's iat − skew, and not after the token's iat or decidedAt
// beyond the skew; sub is the link's subject and the evidence's. The first failure is returned as an *UpstreamError.
//
// It doesn't check that the link belongs to ev.Who, that the key was the provider's at the decision, or the
// approval the statement names: the caller does, from the audit log.
func VerifyUpstream(ev UpstreamEvidence, providerKey UpstreamKey, link UpstreamLink, decidedAt, challengeCreatedAt time.Time) (UpstreamVerified, error) {
	var v UpstreamVerified
	if err := ev.check(); err != nil {
		return v, err
	}
	if link.Issuer == "" || link.Subject == "" || link.ClientID == "" || decidedAt.IsZero() || challengeCreatedAt.IsZero() {
		return v, upstreamErr(ReasonFormat, "incomplete link or times")
	}
	if ev.I == nil {
		s, err := DecodeStatement(ev.ST)
		if err != nil {
			return v, upstreamErr(ReasonStatement, "statement")
		}
		v.Statement = s
	} else {
		b, err := DecodeBatch(ev.ST)
		if err != nil {
			return v, upstreamErr(ReasonStatement, "batch")
		}
		if *ev.I >= uint(len(b.Items)) {
			return v, upstreamErr(ReasonStatement, "batch index out of range")
		}
		v.InBatch, v.Batch, v.Index, v.Statement = true, b, int(*ev.I), b.Items[*ev.I] // #nosec G115 -- < MaxBatchItems
	}
	t, err := ParseIDToken(ev.IDT)
	if err != nil {
		return v, err
	}
	if err := t.VerifySignature(providerKey); err != nil {
		return v, err
	}
	c := t.Claims
	eq := func(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
	switch {
	case !eq(c.Iss, link.Issuer) || !eq(ev.Iss, link.Issuer):
		return v, upstreamErr(ReasonIssuer, "issuer isn't the link's")
	case !slices.Contains(c.Aud, link.ClientID):
		return v, upstreamErr(ReasonAudience, "audience lacks the client")
	case c.Azp != "" && c.Azp != link.ClientID:
		return v, upstreamErr(ReasonAudience, "azp isn't the client")
	case len(c.Aud) > 1 && c.Azp == "":
		return v, upstreamErr(ReasonAudience, "several audiences without azp")
	case !eq(c.Nonce, UpstreamNonce(UpstreamPurposeApproval, ev.CID, Challenge(ev.ST))):
		return v, upstreamErr(ReasonNonce, "nonce wasn't derived for this statement and challenge")
	case c.Exp.IsZero() || !decidedAt.Before(c.Exp.Add(UpstreamMaxSkew)):
		return v, upstreamErr(ReasonExpired, "token expired before the decision")
	case c.Iat.IsZero() || c.Iat.After(decidedAt.Add(UpstreamMaxSkew)):
		return v, upstreamErr(ReasonIssuedAt, "token issued after the decision")
	case c.AuthTime.IsZero():
		return v, upstreamErr(ReasonAuthTimeMissing, "")
	case c.AuthTime.Before(challengeCreatedAt.Add(-UpstreamMaxSkew)):
		return v, upstreamErr(ReasonAuthTimeChallenge, "sign-in before the challenge")
	case c.AuthTime.Before(unix(v.Statement.Iat).Add(-UpstreamMaxSkew)):
		return v, upstreamErr(ReasonAuthTimeStatement, "sign-in before the statement")
	case c.AuthTime.After(c.Iat.Add(UpstreamMaxSkew)) || c.AuthTime.After(decidedAt.Add(UpstreamMaxSkew)):
		return v, upstreamErr(ReasonAuthTimeFuture, "sign-in after the token or the decision")
	case !eq(c.Sub, link.Subject) || !eq(ev.Sub, link.Subject):
		return v, upstreamErr(ReasonSubject, "subject isn't the link's")
	}
	v.Who, v.Issuer, v.Subject, v.Kid, v.Alg = ev.Who, c.Iss, c.Sub, t.Kid, t.Alg
	v.Thumbprint, v.AuthTime, v.IssuedAt, v.ExpiresAt = providerKey.Thumbprint(), c.AuthTime, c.Iat, c.Exp
	v.ACR, v.AMR = c.ACR, c.AMR
	return v, nil
}

// unix converts a statement time; statements are validated, so the value is a real time.
func unix(s uint64) time.Time {
	if s > maxNumericDate {
		return time.Unix(maxNumericDate, 0).UTC()
	}
	return time.Unix(int64(s), 0).UTC() // #nosec G115 -- bounded above
}
