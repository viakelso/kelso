package approvals

import (
	"bytes"
	"context"
	"crypto/subtle"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
)

// Upstream evidence (ADR-0027 §2.5, §5): an approve confirmed by a fresh sign-in at the workspace's provider. The
// upstream callback verifies the ID token, spends the statement's challenge and calls DecideUpstream in the same
// transaction; the statement is the one stored for the challenge, never one the browser sent.

// UpstreamDecision is what the upstream callback accepted for an approval challenge.
type UpstreamDecision struct {
	Challenge          core.ConfirmChallengeID
	ChallengeCreatedAt time.Time
	Bound              []byte // the challenge's bound value: SHA-256("kelso-approval-v2" ‖ st)
	Reference          string // the approvals the statement names, comma-separated (Statement's Create)
	Issuer, Subject    string
	IDToken            string
	// Key and ClientID are the provider key that signed the token and the client it was issued to: the evidence is
	// verified offline-style (evidence.VerifyUpstream) before it is recorded.
	Key      evidence.UpstreamKey
	ClientID string
	// FloorPasskey is the floor passkey in effect (ADR-0027 §7): a statement of a floor action then needs Passkey, the
	// decider's WebAuthn evidence over the same statement (its st and i are set here per item), and both are recorded
	// ([upstream-evidence, webauthn-evidence]). A passkey evidence where none is needed is refused.
	FloorPasskey bool
	Passkey      *evidence.Evidence
	PasskeyKey   core.PasskeyKey // Passkey's key (EvidenceKey), looked up before the transaction
}

// PasskeyConfirmer returns the passkey Confirmer (approval challenges in the passkey method), for the confirmation
// service that chooses between the methods.
func (s *Service) PasskeyConfirmer() core.Confirmer { return passkeyConfirmer{s} }

// PasskeyVerifier returns the passkey evidence verifier (WebAuthn evidence only), for the same.
func (s *Service) PasskeyVerifier() core.EvidenceVerifier { return passkeyVerifier{s} }

// DecideUpstream records an approve of every item of the statement d binds, as p, in q's transaction: the same
// checks and records as a passkey approve (Decide), with an upstream-evidence (`[upstream-evidence]` as the decision's
// evidence set) instead of the WebAuthn assertion. The approval.decided entry also carries the challenge and its
// creation time, which offline verification checks auth_time against. It returns the approvals decided; call
// Decided once the transaction committed.
func (s *Service) DecideUpstream(ctx context.Context, q *store.Queries, p core.Principal, d UpstreamDecision) ([]core.ApprovalID, error) {
	dec, err := ResolveDecider(p)
	if err != nil {
		return nil, err
	}
	aids := strings.Split(d.Reference, ",")
	if d.Reference == "" || len(aids) > MaxBatch || len(d.Bound) == 0 {
		return nil, errBadEvidence()
	}
	now := s.now()
	wsp := dec.Principal.Workspace
	st, err := boundStatement(ctx, q, wsp, aids[0], d.Bound, now)
	if err != nil {
		return nil, err
	}
	var items []evidence.Statement
	inBatch := false
	if b, err := evidence.DecodeBatch(st); err == nil {
		items, inBatch = b.Items, true
	} else if one, err := evidence.DecodeStatement(st); err == nil {
		items = []evidence.Statement{one}
	} else {
		return nil, internal("decode statement", err)
	}
	if len(items) != len(aids) {
		return nil, errBadEvidence()
	}
	floor := false
	for _, it := range items {
		floor = floor || it.Floor
	}
	switch {
	case d.FloorPasskey && floor && d.Passkey == nil:
		return nil, kelso.New(problem.FloorPasskeyRequired, "this approval needs a passkey as well")
	case d.Passkey != nil && (!d.FloorPasskey || !floor):
		return nil, errBadEvidence()
	}
	out := make([]core.ApprovalID, len(items))
	for i, it := range items {
		if it.Aid != aids[i] {
			return nil, errBadEvidence()
		}
		ev := evidence.UpstreamEvidence{V: evidence.UpstreamVersion, Kind: evidence.KindUpstream, ST: st,
			Who: string(dec.User), CID: string(d.Challenge), Iss: d.Issuer, Sub: d.Subject, IDT: d.IDToken}
		if inBatch {
			u := uint(i)
			ev.I = &u
		}
		// The checks offline verification makes (ADR-0027 §5), at the decision time: the nonce for this statement
		// and challenge, the signature, aud, auth_time against the challenge and the statement's iat.
		if _, err := evidence.VerifyUpstream(ev, d.Key, evidence.UpstreamLink{Issuer: d.Issuer, Subject: d.Subject,
			ClientID: d.ClientID}, now, d.ChallengeCreatedAt); err != nil {
			return nil, kelso.Wrap(problem.UpstreamAuthFailed, err, "")
		}
		set := evidence.DecisionEvidence{{Upstream: &ev}}
		if d.Passkey != nil {
			wa := *d.Passkey
			wa.ST, wa.I = st, ev.I
			if err := checkWebAuthn(dec.Principal, wa, d.PasskeyKey); err != nil {
				return nil, err
			}
			set = append(set, evidence.EvidenceItem{WebAuthn: &wa})
		}
		if err := s.approveUpstream(ctx, q, dec, d, ev, set, it, now); err != nil {
			return nil, err
		}
		out[i] = core.ApprovalID(it.Aid)
	}
	return out, nil
}

// boundStatement returns the live statement of approval aid whose challenge is bound.
func boundStatement(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, aid string, bound []byte, now time.Time) ([]byte, error) {
	rows, err := q.ConfirmApprovalStatements(ctx, string(wsp), aid, now)
	if err != nil {
		return nil, internal("statements", err)
	}
	for _, st := range rows {
		if subtle.ConstantTimeCompare(evidence.Challenge(st), bound) == 1 {
			return st, nil
		}
	}
	return nil, kelso.New(problem.ApprovalExpired, "statement expired; confirm a new one")
}

// approveUpstream is approveOne with an upstream evidence.
func (s *Service) approveUpstream(ctx context.Context, q *store.Queries, dec Decider, d UpstreamDecision, ev evidence.UpstreamEvidence,
	set evidence.DecisionEvidence, item evidence.Statement, now time.Time) error {
	wsp := dec.Principal.Workspace
	rec, err := lockOpen(ctx, q, dec, core.ApprovalID(item.Aid), true)
	if err != nil {
		return err
	}
	if err := s.resolvedNow(ctx, q, dec, rec); err != nil { // the decider is one of the approvers now
		return err
	}
	switch {
	case rec.due(now) || rec.status() == core.ApprovalExpired:
		return kelso.New(problem.ApprovalExpired, item.Aid)
	case rec.status() == core.ApprovalApproved:
		live, err := q.ApprovalLiveStatement(ctx, string(wsp), item.Aid)
		if err != nil {
			return internal("live statement", err)
		}
		if len(live) > 0 && live[0].Exp.After(now) {
			return kelso.New(problem.ApprovalClosed, "already approved")
		}
	case rec.status() != core.ApprovalPending:
		return kelso.New(problem.ApprovalClosed, string(rec.status()))
	}
	if rec, err = s.serviceDecisionRecord(ctx, q, dec.Principal, rec, item, true); err != nil {
		return err
	}
	if !matches(item, rec) {
		return kelso.New(problem.Conflict, "the statement does not match the approval")
	}
	if err := approvable(ctx, q, rec); err != nil { // as in approveOne
		return err
	}
	rows, err := q.ApprovalGetStatement(ctx, string(wsp), item.Aid, item.Nonce)
	if err != nil {
		return internal("get statement", err)
	}
	if len(rows) == 0 || !bytes.Equal(rows[0].Statement, ev.ST) || rows[0].BrokerID != item.Brk {
		return kelso.New(problem.Conflict, "unknown statement")
	}
	switch row := rows[0]; {
	case row.ConsumedAt != nil:
		return kelso.New(problem.ApprovalClosed, "statement already used")
	case !row.Exp.After(now):
		return kelso.New(problem.ApprovalExpired, "statement expired; confirm a new one")
	}
	n, err := q.ApprovalConsumeStatement(ctx, now, string(wsp), item.Aid, item.Nonce)
	if err != nil {
		return internal("consume statement", err)
	}
	if n != 1 {
		return kelso.New(problem.ApprovalClosed, "statement already used")
	}
	enc, err := set.Encode()
	if err != nil {
		return internal("encode evidence", err)
	}
	if err := s.chooseServiceAnswer(ctx, q, rec, item.Nonce); err != nil {
		return err
	}
	if err := s.insertDecision(ctx, q, rec, dec, core.DecisionInput{Verdict: VerdictApprove}, ev.ST, enc, nil); err != nil {
		return err
	}
	brk := item.Brk
	if rec.status() == core.ApprovalPending {
		decs, err := q.ApprovalDecisions(ctx, string(wsp), item.Aid)
		if err != nil {
			return internal("decisions", err)
		}
		if rec.approvals(decs) >= int(rec.row.Quorum) { // distinct users among the resolved approvers
			if n, err := q.ApprovalApprove(ctx, now, &brk, string(wsp), item.Aid); err != nil || n != 1 {
				return internal("approve", errorOr(err, "no row"))
			}
		}
	} else if n, err := q.ApprovalRetouch(ctx, &brk, string(wsp), item.Aid); err != nil || n != 1 {
		return internal("retouch", errorOr(err, "no row"))
	}
	e := decidedEntry(rec, dec.User, VerdictApprove, ev.ST, enc, nil, now)
	// The verifier's members of an upstream decision: the challenge and its creation (auth_time is checked against it).
	e.Fields["challenge"] = string(d.Challenge)
	e.Fields["challenge_created_at"] = d.ChallengeCreatedAt.UTC().Format(time.RFC3339Nano)
	e.Fields["method"] = string(core.ConfirmUpstream) // the method the person confirmed in (ADR-0027 §1)
	if err := s.serviceDecisionAudit(ctx, q, rec, item.Nonce, &e); err != nil {
		return err
	}
	return s.appendDecision(ctx, q, e, ev.I != nil)
}

// Decided wakes the waiters of approvals decided in a committed transaction (DecideUpstream) and emits
// approval.decided as Decide does.
func (s *Service) Decided(ctx context.Context, wsp core.WorkspaceID, list []core.ApprovalID) {
	for _, id := range slices.Compact(slices.Clone(list)) {
		s.notify(id)
		if r, _, err := s.load(ctx, wsp, id); err == nil {
			s.emit(ctx, wsp, r.audience(), SystemDecided, id, map[string]any{"verdict": VerdictApprove})
		}
	}
}
