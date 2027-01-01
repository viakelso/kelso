package httpapi

import (
	"context"
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

func genProof(p core.AuditProof) gen.Proof {
	hs := make([]gen.Hash, len(p.Hashes))
	for i, h := range p.Hashes {
		hs[i] = b64s(h)
	}
	li, ts := int(p.LeafIndex), int(p.TreeSize) //nolint:gosec // tree sizes fit in int on 64-bit platforms
	out := gen.Proof{Hashes: hs, LeafIndex: &li, TreeSize: &ts}
	if p.From != 0 || p.To != 0 {
		f, t := int(p.From), int(p.To) //nolint:gosec // as above
		out.From, out.To = &f, &t
	}
	return out
}

// genWithheld says why content is left out, nil if it isn't.
func genWithheld(w *core.Withheld) *gen.Withheld {
	if w == nil {
		return nil
	}
	return &gen.Withheld{Reason: nonEmpty(w.Reason), Detail: w.Detail}
}

// genAuditEntry renders a record; the entry and its content are the committed JSON, as stored.
func genAuditEntry(r core.AuditRecord) (gen.AuditEntry, error) {
	out := gen.AuditEntry{Seq: int(r.Seq), Kind: gen.AuditKind(r.Kind), Time: r.Time, Commit: b64s(r.Commit), //nolint:gosec // seq fits
		Leaf: b64s(r.Leaf)}
	if len(r.Prev) > 0 {
		p := b64s(r.Prev)
		out.Prev = &p
	}
	if len(r.Salt) > 0 {
		s := b64s(r.Salt)
		out.Salt = &s
	}
	if r.State != "" {
		st := gen.AuditEntryState(r.State)
		out.State = &st
	}
	if r.Redacted {
		out.Redacted = &r.Redacted
	}
	out.Withheld = genWithheld(r.Withheld)
	if len(r.Entry) > 0 {
		e, err := jsonObject(r.Entry)
		if err != nil {
			return gen.AuditEntry{}, err
		}
		out.Entry = &e
	}
	if len(r.Content) > 0 {
		c, err := jsonObject(r.Content)
		if err != nil {
			return gen.AuditEntry{}, err
		}
		out.Content = &c
	}
	if len(r.ContentSalt) > 0 {
		s := b64s(r.ContentSalt)
		out.ContentSalt = &s
	}
	if r.Inclusion != nil {
		pr := genProof(*r.Inclusion)
		out.Inclusion = &pr
	}
	return out, nil
}

func genCheckpoint(c core.Checkpoint) gen.Checkpoint {
	cos := c.Cosignatures
	if cos == nil {
		cos = []string{}
	}
	return gen.Checkpoint{Origin: c.Origin, TreeSize: int(c.TreeSize), RootHash: b64s(c.RootHash[:]), //nolint:gosec // fits
		SignedNote: c.SignedNote, Cosignatures: cos}
}

func positive(name string, v int) (uint64, error) {
	if v < 1 {
		return 0, kelso.New(problem.InvalidInput, name)
	}
	return uint64(v), nil
}

// ListAuditEntries reads entries after since_seq (exclusive), ascending.
func (s *Server) ListAuditEntries(ctx context.Context, req gen.ListAuditEntriesRequestObject) (gen.ListAuditEntriesResponseObject, error) {
	pr := req.Params
	var q core.AuditQuery
	if pr.SinceSeq != nil {
		if *pr.SinceSeq < 0 {
			return nil, kelso.New(problem.InvalidInput, "since_seq")
		}
		q.SinceSeq = uint64(*pr.SinceSeq)
	}
	if pr.Kind != nil {
		q.Kind = core.AuditKind(*pr.Kind)
	}
	q.Connection, q.Principal = core.ConnectionID(str(pr.Connection)), core.PrincipalID(str(pr.Principal))
	if pr.Since != nil {
		q.Since = *pr.Since
	}
	if pr.Until != nil {
		q.Until = *pr.Until
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if !workspaceAuditReader(p) {
		// An agent (or app, or service) reads only its own entries: those its chain ends with (12 API).
		switch q.Principal {
		case "":
			q.Principal = p.ID
		case p.ID:
		default:
			return nil, kelso.New(problem.InsufficientScope, "an agent reads only its own audit entries")
		}
	}
	if pr.Limit != nil {
		q.Limit = *pr.Limit
	}
	pg, err := s.cfg.Audit.List(ctx, s.cfg.Workspace, q)
	if err != nil {
		return nil, err
	}
	out := gen.AuditEntryPage{Complete: pg.Complete, Pending: int(pg.Pending), Items: make([]gen.AuditEntry, 0, len(pg.Items))} //nolint:gosec // fits
	if !pg.Complete && pg.NextSeq > 0 {
		n := strconv.FormatUint(pg.NextSeq, 10)
		out.Next = &n
	}
	for _, r := range pg.Items {
		e, err := genAuditEntry(r)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, e)
	}
	return gen.ListAuditEntries200JSONResponse(out), nil
}

// EraseAuditEntry erases an entry's body (the commitment stays): admin:audit and a step-up.
func (s *Server) EraseAuditEntry(ctx context.Context, req gen.EraseAuditEntryRequestObject) (gen.EraseAuditEntryResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	seq, err := positive("seq", req.Seq)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	if err := s.cfg.Audit.Erase(ctx, s.cfg.Workspace, seq, p.ID, b.Reason); err != nil {
		return nil, err
	}
	return gen.EraseAuditEntry204Response{}, nil
}

// GetLatestCheckpoint returns the latest signed checkpoint.
func (s *Server) GetLatestCheckpoint(ctx context.Context, _ gen.GetLatestCheckpointRequestObject) (gen.GetLatestCheckpointResponseObject, error) {
	c, err := s.cfg.Audit.LatestCheckpoint(ctx, s.cfg.Workspace)
	if err != nil {
		return nil, err
	}
	return gen.GetLatestCheckpoint200JSONResponse(genCheckpoint(c)), nil
}

// GetInclusionProof proves entry seq in the tree of the given size.
func (s *Server) GetInclusionProof(ctx context.Context, req gen.GetInclusionProofRequestObject) (gen.GetInclusionProofResponseObject, error) {
	seq, err := positive("seq", req.Params.Seq)
	if err != nil {
		return nil, err
	}
	size, err := positive("size", req.Params.Size)
	if err != nil {
		return nil, err
	}
	p, err := s.cfg.Audit.InclusionProof(ctx, s.cfg.Workspace, seq, size)
	if err != nil {
		return nil, err
	}
	return gen.GetInclusionProof200JSONResponse(genProof(p)), nil
}

// GetConsistencyProof proves the tree of size from is a prefix of the tree of size to (1 <= from <= to).
func (s *Server) GetConsistencyProof(ctx context.Context, req gen.GetConsistencyProofRequestObject) (gen.GetConsistencyProofResponseObject, error) {
	from, err := positive("from", req.Params.From)
	if err != nil {
		return nil, err
	}
	to, err := positive("to", req.Params.To)
	if err != nil {
		return nil, err
	}
	if from > to {
		return nil, kelso.New(problem.InvalidInput, "from must not exceed to")
	}
	p, err := s.cfg.Audit.ConsistencyProof(ctx, s.cfg.Workspace, from, to)
	if err != nil {
		return nil, err
	}
	return gen.GetConsistencyProof200JSONResponse(genProof(p)), nil
}

// GetApprovalEvidence returns what re-verifies an approval offline: statements, evidence, passkey entries, proofs.
func (s *Server) GetApprovalEvidence(ctx context.Context, req gen.GetApprovalEvidenceRequestObject) (gen.GetApprovalEvidenceResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if !workspaceAuditReader(p) {
		// An agent sees only an approval it may see (its requester chain or a decider).
		if _, err := s.cfg.Approvals.View(ctx, p, core.ApprovalID(req.Approval)); err != nil {
			return nil, err
		}
	}
	ev, err := s.cfg.Audit.ApprovalEvidence(ctx, s.cfg.Workspace, core.ApprovalID(req.Approval))
	if err != nil {
		return nil, err
	}
	if !workspaceAuditReader(p) || p.App != "" {
		// The approver's ID token is for a person who verifies the decision, not for an agent or an app, even one
		// that acts as a person (ADR-0027 §5).
		ev = audit.WithoutIDTokens(ev)
	}
	out := gen.ApprovalEvidence{Approval: string(ev.Approval), Passkeys: make([]gen.AuditEntry, 0, len(ev.Passkeys)),
		AppKeys: make([]gen.AuditEntry, 0, len(ev.AppKeys))}
	if ev.Checkpoint != nil {
		c := genCheckpoint(*ev.Checkpoint)
		out.Checkpoint = &c
	}
	for _, r := range ev.Passkeys {
		e, err := genAuditEntry(r)
		if err != nil {
			return nil, err
		}
		out.Passkeys = append(out.Passkeys, e)
	}
	for _, r := range ev.AppKeys {
		e, err := genAuditEntry(r)
		if err != nil {
			return nil, err
		}
		out.AppKeys = append(out.AppKeys, e)
	}
	out.Decisions = make([]struct {
		CredentialId gen.Bytes      `json:"credential_id"`
		Entry        gen.AuditEntry `json:"entry"`
		Evidence     gen.Bytes      `json:"evidence"`
		Inclusion    *gen.Proof     `json:"inclusion,omitempty"`
		Seq          int            `json:"seq"`
		Statement    gen.Bytes      `json:"statement"`
	}, len(ev.Decisions))
	for i, d := range ev.Decisions {
		e, err := genAuditEntry(d.Entry)
		if err != nil {
			return nil, err
		}
		o := &out.Decisions[i]
		o.CredentialId, o.Entry, o.Evidence, o.Seq, o.Statement = b64s(d.CredentialID), e, b64s(d.Evidence), int(d.Seq), b64s(d.Statement) //nolint:gosec // fits
		if d.Inclusion != nil {
			pr := genProof(*d.Inclusion)
			o.Inclusion = &pr
		}
	}
	return gen.GetApprovalEvidence200JSONResponse(out), nil
}

// workspaceAuditReader reports a principal that reads the whole workspace log: a person (a user's session or device)
// with audit:read, or admin:audit (05 Scopes, 12 API). Today no agent does, whatever its scopes.
func workspaceAuditReader(p core.Principal) bool {
	switch p.Kind {
	case ids.KindUser, ids.KindDevice:
		return p.HasScope(core.ScopeAuditRead) || p.HasScope(core.ScopeAdminAudit)
	}
	return false
}
