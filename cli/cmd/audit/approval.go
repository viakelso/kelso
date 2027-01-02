package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
	kelso "viakelso.com/kelso/sdk/go"
)

// ErrApproval wraps every failure of an approval's evidence. Its messages never quote entry bodies.
var ErrApproval = errors.New("audit: the approval's evidence doesn't verify")

// ErrApprovalPending is returned when an entry of the approval's evidence is newer than the checkpoint it comes
// with (or no checkpoint was signed yet): nothing is wrong, the gateway's next checkpoint covers it. Retry later.
var ErrApprovalPending = errors.New("audit: the approval's entries are newer than the latest checkpoint; try again in a minute")

// StatusPending is an approval whose evidence no checkpoint covers yet.
const StatusPending = "pending"

// uncovered reports whether an entry of the bundle is not in the tree of a checkpoint of size: not sequenced yet, or
// appended after the checkpoint. Such an entry has no inclusion proof to check yet.
func uncovered(b tlog.ApprovalBundle, size uint64) bool {
	for _, set := range [][]tlog.IncludedRecord{b.Decisions, b.Passkeys, b.AppKeys} {
		for _, r := range set {
			if r.Record.Seq == 0 || r.Record.Seq > size {
				return true
			}
		}
	}
	return false
}

// Decision is one verified approval decision, for display.
type Decision struct {
	Seq      uint64 `json:"seq"`
	Decider  string `json:"decider"`
	Decision string `json:"decision"`
	// ServiceAnswers is what an answer to a service's question says was chosen, one member for each question.
	ServiceAnswers []string `json:"service_answers,omitempty"`
	Method         string   `json:"method"`          // MethodPasskey, MethodUpstream, MethodBoth or MethodClient: what confirmed it
	Floor          bool     `json:"floor,omitempty"` // the decision entry marks a floor action
	Passkey        uint64   `json:"passkey_entry"`   // the passkey.registered entry the assertion verified against
	Credential     string   `json:"credential_id"`   // base64url
	UV             bool     `json:"user_verified"`
	SignCount      uint32   `json:"sign_count"`
	// Upstream is the upstream confirmation of an upstream decision (verified from an export).
	Upstream *UpstreamDecision `json:"upstream,omitempty"`
	// App, ClientKey (the verifying key's RFC 7638 thumbprint), AMR and AuthTime describe a client decision; AMR and
	// AuthTime are the app's claim.
	App       string     `json:"app,omitempty"`
	ClientKey string     `json:"client_key,omitempty"`
	AMR       []string   `json:"amr,omitempty"`
	AuthTime  *time.Time `json:"auth_time,omitempty"`
	// KeyReplacedBy is the app.keys_seen entry that replaced the client key's set before the decision (0: the key
	// was current): the decision verified with a set kelso still had cached, and is flagged.
	KeyReplacedBy uint64 `json:"key_replaced_by,omitempty"`
	InBatch       bool   `json:"in_batch,omitempty"`
	// What the statement says; absent for a deny that has none.
	Op         string    `json:"op,omitempty"`
	Connection string    `json:"connection,omitempty"`
	Broker     string    `json:"broker,omitempty"`
	Effects    []string  `json:"effects,omitempty"`
	IssuedAt   time.Time `json:"issued_at,omitzero"`
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
}

// ApprovalResult is a verified approval.
type ApprovalResult struct {
	Approval   string     `json:"approval"`
	Origin     string     `json:"origin"`
	Status     string     `json:"status"`     // StatusOK, or StatusPartial offline when not compared with the stored checkpoint
	Anchored   bool       `json:"anchored"`   // compared with the checkpoint verified before (or there was none)
	Checkpoint uint64     `json:"checkpoint"` // the size the inclusion proofs are against
	Previous   uint64     `json:"previous,omitempty"`
	Proven     bool       `json:"proven,omitempty"`
	Decisions  []Decision `json:"decisions"`
	Notes      []string   `json:"notes,omitempty"`
	OK         bool       `json:"ok"`
}

// VerifyApproval fetches an approval's evidence and verifies it (VerifyApprovalEvidence), after advancing the
// stored checkpoint to the evidence's checkpoint with a consistency proof (Advance). It returns the raw evidence
// document too, so the caller can save it to verify offline later. st is updated when the checkpoint advanced,
// even if the evidence then fails.
func VerifyApproval(ctx context.Context, src Source, log Log, st *config.AuditState, approval string) (ApprovalResult, []byte, error) {
	res := ApprovalResult{Approval: approval, Origin: log.Origin}
	raw, err := src.AuditApprovalEvidence(ctx, approval)
	if err != nil {
		return res, nil, fmt.Errorf("audit: approval evidence: %w", err)
	}
	b, err := kelso.ParseApprovalEvidence(raw, log.Workspace)
	if err != nil {
		return res, raw, fmt.Errorf("%w: %w", ErrApproval, err)
	}
	if b.Approval != approval {
		return res, raw, fmt.Errorf("%w: the gateway sent the evidence of another approval", ErrApproval)
	}
	if b.Checkpoint == "" {
		res.Status = StatusPending
		return res, raw, ErrApprovalPending
	}
	adv, err := Advance(ctx, src, log, st, b.Checkpoint)
	if err != nil {
		return res, raw, err
	}
	if uncovered(b, adv.Checkpoint.Size) {
		res.Status, res.Checkpoint = StatusPending, adv.Checkpoint.Size
		return res, raw, ErrApprovalPending
	}
	r, err := verifyBundle(b, log)
	r.Previous, r.Proven = adv.Previous, adv.Proven
	if !adv.HadPrevious {
		r.Notes = append(r.Notes, fmt.Sprintf("no checkpoint was verified before: this one (size %d) is now the anchor every later one must extend", adv.Checkpoint.Size))
	}
	return r, raw, err
}

// VerifyApprovalFile verifies an approval's evidence document saved earlier, offline. Its checkpoint must open
// under the pinned keys; it is compared with the checkpoint verified before (st, may be nil) when both have the
// same size. Otherwise it can't be compared offline (proving consistency needs the gateway), and a verified
// result is StatusPartial, not OK. approval, when not empty, must be the evidence's.
func VerifyApprovalFile(raw []byte, log Log, st *config.AuditState, approval string) (ApprovalResult, error) {
	res := ApprovalResult{Approval: approval, Origin: log.Origin}
	b, err := kelso.ParseApprovalEvidence(raw, log.Workspace)
	if err != nil {
		return res, fmt.Errorf("%w: %w", ErrApproval, err)
	}
	if approval != "" && b.Approval != approval {
		return res, fmt.Errorf("%w: the file holds the evidence of another approval", ErrApproval)
	}
	if b.Checkpoint == "" {
		res.Status = StatusPending
		return res, ErrApprovalPending
	}
	o, err := tlog.OpenPinned(b.Checkpoint, log.Keys)
	if err != nil {
		return res, fmt.Errorf("%w: checkpoint: %w", ErrApproval, err)
	}
	if uncovered(b, o.Size) {
		// Saved before a checkpoint covered it: fetch the evidence again (verify-approval --save) once one does.
		res.Status, res.Checkpoint = StatusPending, o.Size
		return res, ErrApprovalPending
	}
	compared, held, err := compareStored(log, st, o)
	if err != nil {
		return res, err
	}
	r, err := verifyBundle(b, log)
	switch {
	case err != nil:
	case !held:
		r.Notes = append(r.Notes, "no checkpoint verified before for this log: the evidence is checked against the log keys only")
	case !compared:
		r.Status, r.Anchored, r.OK = StatusPartial, false, false
		r.Notes = append(r.Notes, fmt.Sprintf("checkpoint %d can't be compared offline with the checkpoint verified before", o.Size))
	}
	return r, err
}

// verifyBundle runs tlog.VerifyApprovalBundle: checkpoint under the pinned keys, inclusion of every entry, the
// statement in each decision entry, and the WebAuthn assertion (evidence.VerifyAssertion) against the decider's
// passkey.registered entry.
func verifyBundle(b tlog.ApprovalBundle, log Log) (ApprovalResult, error) {
	res := ApprovalResult{Approval: b.Approval, Origin: log.Origin, Decisions: []Decision{}}
	if log.Workspace == "" {
		return res, fmt.Errorf("%w: the log origin %q names no workspace", ErrApproval, log.Origin)
	}
	if slices.ContainsFunc(b.Decisions, func(d tlog.IncludedRecord) bool { return d.Record.Redacted }) {
		return res, ErrEvidenceWithheld
	}
	if upstreamInBundle(b) {
		return res, fmt.Errorf("%w: %w", ErrApproval, ErrUpstreamNeedsExport)
	}
	ds, err := tlog.VerifyApprovalBundle(b, log.Keys)
	if err != nil {
		return res, fmt.Errorf("%w: %w", ErrApproval, err)
	}
	if o, err := tlog.OpenPinned(b.Checkpoint, log.Keys); err == nil {
		res.Checkpoint = o.Size
	}
	for _, d := range ds {
		v := d.Verified
		if d.Client != nil {
			dec := Decision{Seq: d.Seq, Decider: d.Decider, Decision: d.Decision, Method: MethodClient, App: d.App,
				ClientKey: d.Client.Thumbprint, AMR: d.Client.AMR}
			if d.Client.STHash != nil {
				dec.Op, dec.Connection, dec.Broker, dec.Effects = v.Statement.Op, v.Statement.Con, v.Statement.Brk, v.Statement.Eff
				dec.IssuedAt, dec.ExpiresAt = unix(v.Statement.Iat), unix(v.Statement.Exp)
			} else {
				res.Notes = append(res.Notes, noStatementNote(d.Seq))
			}
			if !d.Client.AuthTime.IsZero() {
				t := d.Client.AuthTime
				dec.AuthTime = &t
			}
			if d.KeyReplacedBy != 0 {
				dec.KeyReplacedBy = d.KeyReplacedBy
				res.Notes = append(res.Notes, rotatedNote(d.Seq, d.KeyReplacedBy))
			}
			res.Decisions = append(res.Decisions, dec)
			if !slices.Contains(res.Notes, clientNote) {
				res.Notes = append(res.Notes, clientNote)
			}
			continue
		}
		res.Decisions = append(res.Decisions, Decision{
			Seq: d.Seq, Decider: d.Decider, Decision: d.Decision, Method: MethodPasskey, Passkey: d.Passkey,
			Credential: credential(b, d.Seq), UV: v.Flags&evidence.FlagUV != 0, SignCount: v.SignCount, InBatch: v.InBatch,
			ServiceAnswers: v.Statement.ServiceAnswers(),
			Op:             v.Statement.Op, Connection: v.Statement.Con, Broker: v.Statement.Brk, Effects: v.Statement.Eff,
			IssuedAt: unix(v.Statement.Iat), ExpiresAt: unix(v.Statement.Exp),
		})
	}
	res.Status, res.Anchored, res.OK = StatusOK, true, true
	return res, nil
}

// ErrUpstreamNeedsExport: the approval was decided with an upstream confirmation, whose evidence relies on entries
// the approval's evidence document doesn't carry (the provider key, the link): it verifies from an audit export.
var ErrUpstreamNeedsExport = errors.New("audit: the approval was confirmed upstream; verify it from an audit export of the log (the gateway operator writes one with kelso-gateway admin audit-export --out FILE) with verify-approval --export FILE")

// ErrEvidenceWithheld: the gateway shows the caller the decision without what verifies it. It doesn't say why: the
// decision is about another member's personal connection, was confirmed at the identity provider and the caller is an
// agent or an app, or its statement is only for those who may decide the approval. Nothing was verified and nothing failed to verify, so it isn't an ErrApproval.
var ErrEvidenceWithheld = errors.New("audit: the gateway withholds this approval's evidence from you: only the owner of a personal connection reads it, an agent or app doesn't read one confirmed at the identity provider, some statements are only for who reads the whole log or may decide the approval, and nobody reads one while whoever the call is for may not use the connection's credential; nothing was verified")

// upstreamInBundle reports whether a decision of the bundle carries an upstream evidence.
func upstreamInBundle(b tlog.ApprovalBundle) bool {
	for _, d := range b.Decisions {
		var f struct {
			Evidence []byte `json:"evidence"`
		}
		if body, err := d.Record.Body(); err != nil || json.Unmarshal(body, &f) != nil {
			continue
		}
		set, err := evidence.DecodeDecisionEvidence(f.Evidence)
		if err != nil {
			continue
		}
		for _, it := range set {
			if it.Upstream != nil {
				return true
			}
		}
	}
	return false
}

func credential(b tlog.ApprovalBundle, seq uint64) string {
	for _, d := range b.Decisions {
		if d.Record.Seq == seq {
			if body, err := d.Record.Body(); err == nil {
				return tlog.EntryField(body, "credential_id")
			}
		}
	}
	return ""
}

func unix(s uint64) time.Time {
	if s > 1<<40 {
		return time.Time{}
	}
	return time.Unix(int64(s), 0).UTC() // #nosec G115 -- bounded above
}
