package kelso

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"viakelso.com/kelso/pkg/tlog"
	"viakelso.com/kelso/sdk/go/api"
)

// The audit endpoints (12 Verification) are read here without the generated models: AuditEntry.entry is a
// JSONObject there, which decodes into map[string]any and loses the exact bytes (and number precision) an entry's
// commitment covers. These methods keep each entry body as the raw JSON the gateway sent and return pkg/tlog
// types, which tlog's verifiers take directly. Nothing here verifies anything: a caller checks the records,
// proofs and checkpoints with pkg/tlog against log keys it pinned.

// Response size bounds of the audit endpoints.
const (
	maxCheckpointBody = 256 << 10
	maxProofBody      = 64 << 10
	// MaxApprovalEvidenceBody bounds an approval evidence document (online and from a file).
	MaxApprovalEvidenceBody = 8 << 20
	// MaxAuditPage is the largest page AuditEntries asks for.
	MaxAuditPage = 1000
	// maxEntriesBody has room for the largest page of the largest entries, each with its proof and hashes.
	maxEntriesBody = MaxAuditPage * (tlog.MaxEntryBytes + tlog.MaxContentBytes + 16<<10)
	// maxProofHashes bounds a proof: an RFC 6962 consistency proof has at most 2·log2(size) hashes.
	maxProofHashes = 2 * 64
)

// ErrAuditResponse is returned for an audit response that doesn't decode; it never quotes the response.
var ErrAuditResponse = errors.New("kelso: malformed audit response")

func auditErr(what string) error { return fmt.Errorf("%w: %s", ErrAuditResponse, what) }

// AuditCheckpoint is the latest signed checkpoint as the gateway serves it. Only SignedNote counts: the other
// fields are the gateway's unauthenticated reading of it.
type AuditCheckpoint struct {
	Origin       string
	TreeSize     uint64
	SignedNote   string
	Cosignatures []string
	Witnessed    int
}

// AuditRecord is one served audit entry: the record as pkg/tlog verifies it (Entry holds the exact bytes sent) and,
// when the response carries one, its inclusion proof in the tree of InclusionSize entries.
type AuditRecord struct {
	tlog.Record
	Inclusion     []tlog.Hash
	InclusionSize uint64
}

// AuditEntryPage is one page of sequenced entries.
type AuditEntryPage struct {
	Records  []AuditRecord
	Pending  uint64 // committed but not sequenced yet
	Complete bool   // no entry after the last one returned
}

type wireProof struct {
	LeafIndex *uint64  `json:"leaf_index"`
	TreeSize  *uint64  `json:"tree_size"`
	From      *uint64  `json:"from"`
	To        *uint64  `json:"to"`
	Hashes    []string `json:"hashes"`
}

type wireEntry struct {
	Seq   uint64          `json:"seq"`
	Kind  string          `json:"kind"`
	Time  time.Time       `json:"time"`
	Entry json.RawMessage `json:"entry"`
	Salt  *string         `json:"salt"`
	// The second part of an entry of version 2 (tlog.Record).
	Content     json.RawMessage `json:"content"`
	ContentSalt *string         `json:"content_salt"`
	Commit      string          `json:"commit"`
	Leaf        string          `json:"leaf"`
	Prev        *string         `json:"prev"`
	State       string          `json:"state"`
	Redacted    bool            `json:"redacted"`
	Withheld    *tlog.Withheld  `json:"withheld"`
	Inclusion   *wireProof      `json:"inclusion"`
}

type wireCheckpoint struct {
	Origin       string   `json:"origin"`
	TreeSize     uint64   `json:"tree_size"`
	SignedNote   string   `json:"signed_note"`
	Cosignatures []string `json:"cosignatures"`
	Witnessed    int      `json:"witnessed"`
}

type wireEvidence struct {
	Approval  string `json:"approval"`
	Decisions []struct {
		Seq       uint64     `json:"seq"`
		Inclusion *wireProof `json:"inclusion"`
		Entry     wireEntry  `json:"entry"`
	} `json:"decisions"`
	Passkeys   []wireEntry     `json:"passkeys"`
	AppKeys    []wireEntry     `json:"app_keys"`
	Checkpoint *wireCheckpoint `json:"checkpoint"`
}

// b64 decodes the API's Bytes and Hash encoding: base64url without padding, strictly.
func b64(s string) ([]byte, error) { return base64.RawURLEncoding.Strict().DecodeString(s) }

func hash(s string) ([]byte, error) {
	b, err := b64(s)
	if err != nil || len(b) != tlog.HashSize {
		return nil, tlog.ErrBadHash
	}
	return b, nil
}

func (p *wireProof) hashes() ([]tlog.Hash, error) {
	if len(p.Hashes) > maxProofHashes {
		return nil, auditErr("proof too long")
	}
	out := make([]tlog.Hash, 0, len(p.Hashes))
	for _, s := range p.Hashes {
		b, err := hash(s)
		if err != nil {
			return nil, auditErr("proof hash")
		}
		h, _ := tlog.HashFrom(b)
		out = append(out, h)
	}
	return out, nil
}

func (w *wireEntry) record() (AuditRecord, error) {
	var r AuditRecord
	if w.Seq == 0 || w.Seq > tlog.MaxTreeSize {
		return r, auditErr("entry seq")
	}
	r.Seq, r.Kind, r.Time, r.State = w.Seq, w.Kind, w.Time, tlog.State(w.State)
	r.Redacted, r.Withheld = w.Redacted, w.Withheld
	if r.State == "" {
		r.State = tlog.StatePresent
	}
	var err error
	if r.Commit, err = hash(w.Commit); err != nil {
		return r, auditErr("entry commit")
	}
	if r.Leaf, err = hash(w.Leaf); err != nil {
		return r, auditErr("entry leaf")
	}
	if w.Prev != nil {
		if r.Prev, err = hash(*w.Prev); err != nil {
			return r, auditErr("entry prev")
		}
	}
	if w.Salt != nil {
		if r.Salt, err = b64(*w.Salt); err != nil {
			return r, auditErr("entry salt")
		}
	}
	if len(w.Entry) > 0 && !bytes.Equal(bytes.TrimSpace(w.Entry), []byte("null")) {
		if len(w.Entry) > 4*tlog.MaxEntryBytes {
			return r, auditErr("entry too large")
		}
		r.Entry = bytes.Clone(w.Entry)
	}
	if w.ContentSalt != nil {
		if r.ContentSalt, err = b64(*w.ContentSalt); err != nil {
			return r, auditErr("content salt")
		}
	}
	if len(w.Content) > 0 && !bytes.Equal(bytes.TrimSpace(w.Content), []byte("null")) {
		if len(w.Content) > 4*tlog.MaxContentBytes {
			return r, auditErr("content too large")
		}
		r.Content = bytes.Clone(w.Content)
	}
	if w.Inclusion != nil {
		if r.Inclusion, err = w.Inclusion.hashes(); err != nil {
			return r, err
		}
		if w.Inclusion.TreeSize != nil {
			r.InclusionSize = *w.Inclusion.TreeSize
		}
		if w.Inclusion.LeafIndex != nil && *w.Inclusion.LeafIndex != w.Seq-1 {
			return r, auditErr("inclusion proof of another entry")
		}
	}
	return r, nil
}

// ParseAuditRecord decodes one AuditEntry object, keeping its entry body as sent.
func ParseAuditRecord(raw []byte) (AuditRecord, error) {
	var w wireEntry
	if err := json.Unmarshal(raw, &w); err != nil {
		return AuditRecord{}, auditErr("entry")
	}
	return w.record()
}

// ParseApprovalEvidence decodes an ApprovalEvidence document (GET /v1/audit/approvals/{approval}, or a copy saved
// from it) into the bundle tlog.VerifyApprovalBundle checks, for the given workspace. Each decision's proof is its
// own inclusion, else its entry's. It checks only the shape: that every proof is for the bundle's checkpoint size
// when it names one, and that each decision's seq is its entry's.
func ParseApprovalEvidence(raw []byte, workspace string) (tlog.ApprovalBundle, error) {
	var b tlog.ApprovalBundle
	if len(raw) > MaxApprovalEvidenceBody {
		return b, auditErr("approval evidence too large")
	}
	var w wireEvidence
	if err := json.Unmarshal(raw, &w); err != nil {
		return b, auditErr("approval evidence")
	}
	b.Approval, b.Workspace = w.Approval, workspace
	var size uint64
	if w.Checkpoint != nil {
		b.Checkpoint = w.Checkpoint.SignedNote
		size = w.Checkpoint.TreeSize
	}
	included := func(e *wireEntry, p *wireProof) (tlog.IncludedRecord, error) {
		if p != nil {
			e.Inclusion = p
		}
		r, err := e.record()
		if err != nil {
			return tlog.IncludedRecord{}, err
		}
		if r.Inclusion != nil && r.InclusionSize != 0 && r.InclusionSize != size {
			return tlog.IncludedRecord{}, auditErr("inclusion proof for another tree size than the checkpoint's")
		}
		return tlog.IncludedRecord{Record: r.Record, Proof: r.Inclusion}, nil
	}
	for i := range w.Decisions {
		d := &w.Decisions[i]
		if d.Seq != d.Entry.Seq {
			return b, auditErr("decision seq differs from its entry's")
		}
		ir, err := included(&d.Entry, d.Inclusion)
		if err != nil {
			return b, err
		}
		b.Decisions = append(b.Decisions, ir)
	}
	for i := range w.Passkeys {
		ir, err := included(&w.Passkeys[i], nil)
		if err != nil {
			return b, err
		}
		b.Passkeys = append(b.Passkeys, ir)
	}
	for i := range w.AppKeys {
		ir, err := included(&w.AppKeys[i], nil)
		if err != nil {
			return b, err
		}
		b.AppKeys = append(b.AppKeys, ir)
	}
	return b, nil
}

// readAudit reads a bounded 200 response body, or returns the problem of any other status.
func readAudit(resp *http.Response, limit int64) ([]byte, error) {
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, ParseProblem(resp)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("kelso: read audit response: %w", err)
	}
	if int64(len(b)) > limit {
		return nil, auditErr("response too large")
	}
	return b, nil
}

// AuditCheckpoint fetches the latest signed checkpoint (GET /v1/audit/checkpoints/latest).
func (c *Client) AuditCheckpoint(ctx context.Context) (*AuditCheckpoint, error) {
	resp, err := c.API().GetLatestCheckpoint(ctx)
	if err != nil {
		return nil, err
	}
	b, err := readAudit(resp, maxCheckpointBody)
	if err != nil {
		return nil, err
	}
	var w wireCheckpoint
	if err := json.Unmarshal(b, &w); err != nil || w.SignedNote == "" {
		return nil, auditErr("checkpoint")
	}
	cp := AuditCheckpoint(w)
	return &cp, nil
}

// AuditEntries fetches up to limit sequenced entries after sinceSeq (GET /v1/audit/entries), in sequence order.
func (c *Client) AuditEntries(ctx context.Context, sinceSeq uint64, limit int) (*AuditEntryPage, error) {
	if limit <= 0 || limit > MaxAuditPage {
		limit = MaxAuditPage
	}
	if sinceSeq > tlog.MaxTreeSize {
		return nil, errors.New("kelso: since_seq out of range")
	}
	since := int(sinceSeq) // #nosec G115 -- bounded by tlog.MaxTreeSize
	resp, err := c.API().ListAuditEntries(ctx, &api.ListAuditEntriesParams{SinceSeq: &since, Limit: &limit})
	if err != nil {
		return nil, err
	}
	b, err := readAudit(resp, maxEntriesBody)
	if err != nil {
		return nil, err
	}
	var w struct {
		Complete bool              `json:"complete"`
		Pending  uint64            `json:"pending"`
		Items    []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, auditErr("entry page")
	}
	if len(w.Items) > limit {
		return nil, auditErr("more entries than asked for")
	}
	page := &AuditEntryPage{Pending: w.Pending, Complete: w.Complete, Records: make([]AuditRecord, 0, len(w.Items))}
	for _, raw := range w.Items {
		r, err := ParseAuditRecord(raw)
		if err != nil {
			return nil, err
		}
		page.Records = append(page.Records, r)
	}
	return page, nil
}

// AuditConsistencyProof fetches the RFC 6962 consistency proof from the tree of size from to the tree of size to
// (GET /v1/audit/proofs/consistency). 1 <= from <= to.
func (c *Client) AuditConsistencyProof(ctx context.Context, from, to uint64) ([]tlog.Hash, error) {
	if from == 0 || from > to || to > tlog.MaxTreeSize {
		return nil, errors.New("kelso: consistency proof sizes out of range")
	}
	resp, err := c.API().GetConsistencyProof(ctx, &api.GetConsistencyProofParams{From: int(from), To: int(to)}) // #nosec G115 -- bounded
	if err != nil {
		return nil, err
	}
	b, err := readAudit(resp, maxProofBody)
	if err != nil {
		return nil, err
	}
	var w wireProof
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, auditErr("proof")
	}
	if (w.From != nil && *w.From != from) || (w.To != nil && *w.To != to) {
		return nil, auditErr("proof for other sizes than asked for")
	}
	return w.hashes()
}

// AuditInclusionProof fetches the RFC 6962 inclusion proof of entry seq in the tree of size entries
// (GET /v1/audit/proofs/inclusion). 1 <= seq <= size.
func (c *Client) AuditInclusionProof(ctx context.Context, seq, size uint64) ([]tlog.Hash, error) {
	if seq == 0 || seq > size || size > tlog.MaxTreeSize {
		return nil, errors.New("kelso: inclusion proof sizes out of range")
	}
	resp, err := c.API().GetInclusionProof(ctx, &api.GetInclusionProofParams{Seq: int(seq), Size: int(size)}) // #nosec G115 -- bounded
	if err != nil {
		return nil, err
	}
	b, err := readAudit(resp, maxProofBody)
	if err != nil {
		return nil, err
	}
	var w wireProof
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, auditErr("proof")
	}
	if (w.LeafIndex != nil && *w.LeafIndex != seq-1) || (w.TreeSize != nil && *w.TreeSize != size) {
		return nil, auditErr("proof for another entry or size than asked for")
	}
	return w.hashes()
}

// AuditApprovalEvidence fetches the evidence of an approval (GET /v1/audit/approvals/{approval}) as the raw JSON
// document, for ParseApprovalEvidence and for saving a copy to verify offline later.
func (c *Client) AuditApprovalEvidence(ctx context.Context, approval string) ([]byte, error) {
	resp, err := c.API().GetApprovalEvidence(ctx, approval)
	if err != nil {
		return nil, err
	}
	b, err := readAudit(resp, MaxApprovalEvidenceBody)
	if err != nil {
		return nil, err
	}
	if !json.Valid(b) {
		return nil, auditErr("approval evidence")
	}
	return b, nil
}
