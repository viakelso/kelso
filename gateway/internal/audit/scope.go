package audit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/pkg/evidence"
)

// Member-scoped views of the audit log (14 Shared and personal connections, Audit visibility). The log itself is
// unchanged; what a reader is shown of it depends on who reads:
//
//   - an entry on a personal connection is shown to everyone but the connection's owner, admins and auditors too, as
//     metadata only (what happened, on which connection, when, by which chain, with what outcome); its summary,
//     arguments, results and every other member are redacted, and the entry says so ("redacted": true);
//   - so is a decision about such a connection in the approval evidence, without its statement, evidence and
//     credential. An auditor who has to verify it uses an export, which the gateway operator writes on the host;
//   - the evidence of a decision confirmed at the identity provider holds the approver's ID token, and appears in no
//     view: only exports and the approval evidence a person reads carry it, for offline verification
//     (WithoutIDTokens is the approval evidence for agents and apps). It is signed bytes, so it is left out whole;
//     evidence of passkeys alone is shown;
//   - the digests of a file (file.sha256, file.sha256_source) are shown to a person who reads the audit log. An agent or
//     app sees neither for an inline download, whatever the entry's age: which bytes sha256 is of isn't the same in all
//     entries, and nothing in an entry says it. For another download they see sha256, and sha256_source only where the
//     two are equal;
//   - a decision's statement that binds the service's hash of a file (core.DeciderBinds) is shown to a person who reads the
//     audit log and to those who may decide the approval. For anyone else the entry and the approval evidence leave out
//     the statement and what is signed over it, whole: a part of it would verify nothing. A batch's statement is left out
//     when one of its items is such a one;
//   - a record whose body one of these rules changed says so (core.AuditRecord.Redacted) and its salt is withheld: the shown
//     body no longer matches the commitment, and the salt would let a reader test guesses of what is hidden. The
//     commitment, leaf and chain value stay, so the reader still verifies the log's consistency and that the entry is
//     in it, and can tell a withheld body from a missing one;
//   - a member who reads only their own calls is limited to them before this view (the route's own rule); this view
//     applies the same redaction to whatever reaches it.
//
// When a connection's owner can't be looked up, the read fails: showing its entries whole could show another member's
// content, and showing them redacted would say something of the connection that isn't known, which
// `kelso audit reconcile` reports as a gateway that contradicts itself (redacted_not_personal).

// Every rule looks at both parts of an entry (12 The entry) and leaves out of both. What it changes is redacted as a whole:
// a reader who had one part with its salt and not the other would see a log that lacks a content.

// shownEntry is what a reader is shown of the two parts of an entry; content is nil for one from before the split.
type shownEntry struct{ entry, content map[string]any }

// parts decodes r's two parts. It is false when r has no entry or one that doesn't parse; a content that doesn't parse is
// an error, since nothing would say what it shows.
func parts(r core.AuditRecord) (shownEntry, bool, error) {
	var s shownEntry
	if len(r.Entry) == 0 || json.Unmarshal(r.Entry, &s.entry) != nil {
		return s, false, nil
	}
	if len(r.Content) > 0 {
		if err := json.Unmarshal(r.Content, &s.content); err != nil {
			return s, false, errors.New("audit: an entry's content doesn't parse")
		}
	}
	return s, true, nil
}

// each calls drop for both parts and reports whether one of them changed.
func (s shownEntry) each(drop func(map[string]any) bool) bool {
	a, b := drop(s.entry), drop(s.content)
	return a || b
}

// metadataKeys are the members of an entry shown on another member's personal connection.
var metadataKeys = map[string]bool{
	"v": true, "kind": true, "event": true, "time": true, "workspace": true, "seq": true,
	"chain": true, "access": true, "call": true, "session": true, "client_id": true, "connection": true, "connector": true,
	"tier": true, "op": true, "approval": true, "read_approval": true, "status": true, "state": true, "outcome": true, "code": true,
	"unknown": true, // which of the ids and kinds a browser host named isn't known here
}

// scoped is an AuditReader whose List and ApprovalEvidence apply the member-scoped views.
type scoped struct {
	core.AuditReader
	members   core.Membership
	mayDecide MayDecide
}

// MayDecide reports whether p has the right to decide an approval (core.ApprovalService.MayDecide).
type MayDecide func(ctx context.Context, p core.Principal, id core.ApprovalID) (bool, error)

// Scoped returns r with the member-scoped views applied to List and ApprovalEvidence, using m to find a
// connection's owner and mayDecide to find who may decide an approval (nil: nobody). The reader is the principal in the request's context (core.PrincipalFrom); with none, every
// personal connection's entries are redacted.
func Scoped(r core.AuditReader, m core.Membership, mayDecide MayDecide) core.AuditReader {
	return scoped{AuditReader: r, members: m, mayDecide: mayDecide}
}

// List implements core.AuditReader.
func (s scoped) List(ctx context.Context, wsp core.WorkspaceID, q core.AuditQuery) (core.AuditPage, error) {
	pg, err := s.AuditReader.List(ctx, wsp, q)
	if err != nil {
		return pg, err
	}
	p, _ := core.PrincipalFrom(ctx)
	theirs, decides := map[string]bool{}, map[core.ApprovalID]bool{}
	for i := range pg.Items {
		if pg.Items[i], err = s.view(ctx, wsp, p, pg.Items[i], theirs, decides); err != nil {
			return core.AuditPage{}, err
		}
	}
	return pg, nil
}

// ApprovalEvidence implements core.AuditReader. The evidence of a decision about another member's personal connection
// is metadata only. A person's ID token in the other decisions is left to the caller (WithoutIDTokens).
func (s scoped) ApprovalEvidence(ctx context.Context, wsp core.WorkspaceID, apr core.ApprovalID) (core.ApprovalEvidence, error) {
	ev, err := s.AuditReader.ApprovalEvidence(ctx, wsp, apr)
	if err != nil {
		return ev, err
	}
	p, _ := core.PrincipalFrom(ctx)
	theirs, decides := map[string]bool{}, map[core.ApprovalID]bool{}
	withheld := false
	for i := range ev.Decisions {
		d := &ev.Decisions[i]
		e, ok, err := parts(d.Entry)
		if err != nil {
			return core.ApprovalEvidence{}, err
		}
		if !ok {
			// Without its body nothing says whose connection the decision is about.
			e = shownEntry{}
		} else if other, err := s.othersPersonal(ctx, wsp, p, e, theirs); err != nil {
			return core.ApprovalEvidence{}, err
		} else if !other {
			drop, err := s.hidesStatement(ctx, p, e, decides)
			if err != nil {
				return core.ApprovalEvidence{}, err
			}
			if drop {
				d.Statement, d.Evidence = nil, nil
				d.Entry = redacted(d.Entry, withoutStatement(e))
			}
			continue
		}
		d.Statement, d.Evidence, d.CredentialID = nil, nil, nil
		d.Entry = redacted(d.Entry, metadataOnly(e))
		withheld = true
	}
	if withheld {
		// An approval is about one connection, so nothing is left for the deciders' keys to verify.
		ev.Passkeys, ev.AppKeys = []core.AuditRecord{}, []core.AuditRecord{}
	}
	return ev, nil
}

var errNoMembers = errors.New("audit: no membership to resolve connections with")

// othersPersonal reports whether the entry e is on a personal connection of someone other than p. cache holds the
// answers of one read, by connection.
func (s scoped) othersPersonal(ctx context.Context, wsp core.WorkspaceID, p core.Principal, e shownEntry, cache map[string]bool) (bool, error) {
	con, _ := e.entry["connection"].(string)
	if con == "" {
		con, _ = e.content["connection"].(string)
	}
	if con == "" {
		return false, nil
	}
	if other, ok := cache[con]; ok {
		return other, nil
	}
	if s.members == nil {
		return false, errNoMembers
	}
	owner, personal, err := s.members.Personal(ctx, wsp, core.ConnectionID(con))
	if err != nil {
		return false, fmt.Errorf("audit: whose connection an entry is on: %w", err)
	}
	cache[con] = personal && (p.Root() == "" || core.PrincipalID(owner) != p.Root())
	return cache[con], nil
}

// hidesStatement reports whether p isn't shown the statement of the entry e: it binds a value only those who may decide
// the approval see, or can't be read, and p neither reads the log itself nor may decide every such approval. cache holds
// the answers of one read, by approval.
func (s scoped) hidesStatement(ctx context.Context, p core.Principal, e shownEntry, cache map[core.ApprovalID]bool) (bool, error) {
	if readsLog(p) {
		return false, nil
	}
	items, ok := statementItems(e.entry)
	if !ok {
		return true, nil
	}
	more, ok := statementItems(e.content)
	if !ok {
		return true, nil
	}
	items = append(items, more...)
	for _, st := range items {
		if len(core.DeciderBinds(st.Op, st.Bind)) == 0 {
			continue
		}
		id := core.ApprovalID(st.Aid)
		may, known := cache[id]
		if !known && s.mayDecide != nil {
			var err error
			if may, err = s.mayDecide(ctx, p, id); err != nil {
				return false, fmt.Errorf("audit: who may decide an approval: %w", err)
			}
			cache[id] = may
		}
		if !may {
			return true, nil
		}
	}
	return false, nil
}

// statementItems decodes every statement a part of an entry shows: the one it names and those its evidence holds. None is no
// items; false when one can't be read.
func statementItems(e map[string]any) ([]evidence.Statement, bool) {
	var sts [][]byte
	if v := e["statement"]; v != nil && v != "" {
		b, ok := decodeMember(v)
		if !ok {
			return nil, false
		}
		sts = append(sts, b)
	}
	if v := e["evidence"]; v != nil && v != "" {
		b, ok := decodeMember(v)
		if !ok {
			return nil, false
		}
		set, err := evidence.DecodeDecisionEvidence(b)
		if err != nil {
			return nil, false
		}
		for i := range set {
			sts = append(sts, set[i:i+1].Statement())
		}
	}
	var out []evidence.Statement
	for _, st := range sts {
		items, ok := itemsOf(st)
		if !ok {
			return nil, false
		}
		out = append(out, items...)
	}
	return out, true
}

// decodeMember returns the bytes of an entry's binary member (standard base64).
func decodeMember(v any) ([]byte, bool) {
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil
}

// itemsOf returns the items of an encoded statement or batch; false when b is neither.
func itemsOf(b []byte) ([]evidence.Statement, bool) {
	if st, err := evidence.DecodeStatement(b); err == nil {
		return []evidence.Statement{st}, true
	}
	batch, err := evidence.DecodeBatch(b)
	return batch.Items, err == nil
}

// withoutStatement is e without its statement and what is signed over it: the evidence holds the statement's bytes, a
// client's decision its hash.
func withoutStatement(e shownEntry) shownEntry {
	for _, part := range []map[string]any{e.entry, e.content} {
		delete(part, "statement")
		delete(part, "evidence")
		delete(part, "client_decision")
	}
	return e
}

// view returns the record as p may see it.
func (s scoped) view(ctx context.Context, wsp core.WorkspaceID, p core.Principal, r core.AuditRecord, cache map[string]bool,
	decides map[core.ApprovalID]bool) (core.AuditRecord, error) {
	e, ok, err := parts(r)
	if err != nil {
		return core.AuditRecord{}, err
	}
	if !ok {
		return r, nil
	}
	changed := e.each(dropUpstreamEvidence)
	if !readsLog(p) && e.each(dropFileDigests) {
		changed = true
	}
	other, err := s.othersPersonal(ctx, wsp, p, e, cache)
	if err != nil {
		return core.AuditRecord{}, err
	}
	if other {
		e = metadataOnly(e)
		changed = true
	} else if drop, err := s.hidesStatement(ctx, p, e, decides); err != nil {
		return core.AuditRecord{}, err
	} else if drop {
		e = withoutStatement(e)
		changed = true
	}
	if !changed {
		return r, nil
	}
	return redacted(r, e), nil
}

// metadataOnly keeps the metadata of an entry, and of its decision only the outcome.
func metadataOnly(e shownEntry) shownEntry {
	keep := func(part map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range part {
			if metadataKeys[k] {
				out[k] = v
			}
		}
		if d, ok := part["decision"].(map[string]any); ok {
			if o, ok := d["outcome"]; ok {
				out["decision"] = map[string]any{"outcome": o}
			}
		}
		return out
	}
	out := shownEntry{entry: keep(e.entry)}
	out.entry["redacted"] = true
	if c := keep(e.content); len(c) > 0 {
		out.content = c
	}
	return out
}

// WithoutIDTokens is ev without the evidence that holds an approver's ID token: such a decision's Evidence is empty and
// its entry is redacted as the list redacts it.
func WithoutIDTokens(ev core.ApprovalEvidence) core.ApprovalEvidence {
	ev.Decisions = slices.Clone(ev.Decisions)
	for i := range ev.Decisions {
		d := &ev.Decisions[i]
		e, ok, err := parts(d.Entry)
		if !ok || err != nil {
			// No body to show the evidence of, or one that can't be judged.
			d.Evidence, d.Entry.Entry, d.Entry.Salt, d.Entry.Redacted = nil, nil, nil, true
			d.Entry.Content, d.Entry.ContentSalt = nil, nil
			continue
		}
		if e.each(dropUpstreamEvidence) {
			d.Evidence, d.Entry = nil, redacted(d.Entry, e)
		}
	}
	return ev
}

// redacted is r shown as e, which leaves out some of its body: without either salt.
func redacted(r core.AuditRecord, e shownEntry) core.AuditRecord {
	encode := func(part map[string]any) json.RawMessage {
		b, err := json.Marshal(part)
		if err != nil || part == nil {
			return nil
		}
		return b
	}
	r.Entry, r.Salt, r.Redacted = encode(e.entry), nil, true
	r.Content, r.ContentSalt = encode(e.content), nil
	return r
}

// dropUpstreamEvidence removes the evidence of an entry (ApprovalDecided's: base64 of an encoded
// evidence.DecisionEvidence) unless it is known to hold no ID token, and reports whether it did. What doesn't decode is
// removed too (fail closed); a deny has no evidence.
func dropUpstreamEvidence(e map[string]any) bool {
	v, ok := e["evidence"]
	if !ok || v == nil || v == "" || passkeyEvidence(v) {
		return false
	}
	if b, ok := decodeMember(v); ok && e["statement"] == nil {
		// The log holds the statement only inside the evidence. It holds no token, so it is still shown.
		if set, err := evidence.DecodeDecisionEvidence(b); err == nil {
			e["statement"] = base64.StdEncoding.EncodeToString(set.Statement())
		}
	}
	delete(e, "evidence")
	return true
}

// passkeyEvidence reports whether v is a decision's evidence made of passkey assertions alone.
func passkeyEvidence(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return false
	}
	set, err := evidence.DecodeDecisionEvidence(b)
	return err == nil && !slices.ContainsFunc(set, func(it evidence.EvidenceItem) bool { return it.WebAuthn == nil || it.Upstream != nil })
}

// readsLog reports a person who reads the workspace's log themselves (12 API), not through an app.
func readsLog(p core.Principal) bool {
	return (p.Kind == ids.KindUser || p.Kind == ids.KindDevice) && p.App == "" &&
		(p.HasScope(core.ScopeAuditRead) || p.HasScope(core.ScopeAdminAudit))
}

// deliverInline is the deliver of an inline download's file (kit.DeliverInline).
const deliverInline = "inline"

// dropFileDigests removes an entry's file digests that only a reader of the whole log sees: both of an inline
// download, and of any other the source's where it isn't the delivered file's too. It reports whether it removed one.
func dropFileDigests(e map[string]any) bool {
	f, ok := e["file"].(map[string]any)
	if !ok {
		return false
	}
	sum, hasSum := f["sha256"]
	src, hasSrc := f["sha256_source"]
	if f["deliver"] == deliverInline {
		delete(f, "sha256")
		delete(f, "sha256_source")
		return hasSum || hasSrc
	}
	if !hasSrc || src == sum {
		return false
	}
	delete(f, "sha256_source")
	return true
}
