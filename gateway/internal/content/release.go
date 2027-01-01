package content

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// Released is the result of kelso.content.release@1, as the requester's wait returns it (ApprovalWait.internal).
type Released struct {
	WithheldID string `json:"withheld_id"`
	Reason     string `json:"reason"`
	// Value is the withheld field or item (its JSON value) or span (a string), screened for the requester as any
	// read is with only the decision to withhold lifted: secrets, codes and sign-in links stay removed, and forged
	// markers escaped. Every string in it is wrapped in untrusted delimiters whose key Note names.
	Value json.RawMessage `json:"value"`
	Note  string          `json:"note"`
}

// notFound is the answer for an id that doesn't exist, isn't the asker's, or was released or denied: the three
// are indistinguishable.
func notFound() error { return kelso.New(problem.NotFound, "withheld value") }

func expired() error { return kelso.New(problem.WithheldExpired, "") }

// asker is who asks for a value: its session and the owner key of its chain (core.ChainOwner).
type asker struct {
	session core.SessionID
	root    string
	client  string
}

func askerOf(p core.Principal) asker {
	root, client := core.ChainOwner(p)
	return asker{session: p.Session, root: string(root), client: client}
}

// eligible reports whether a may have the value of row (see the package doc, Who may ask). It reads the session's
// lineage and the handed events in q's transaction.
func (s *Service) eligible(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, row store.WithheldGetRow, a asker) (bool, error) {
	w := row.WithheldItem
	if w.SubscriptionID == nil {
		// A call's value: the call's session or one of its descendants.
		if a.session == "" || w.SessionID == nil {
			return false, nil
		}
		line, err := q.SessionLineage(ctx, string(wsp), string(a.session), MaxLineage)
		if err != nil {
			return false, err
		}
		for _, x := range line {
			if x.ID == *w.SessionID {
				return true, nil
			}
		}
		return false, nil
	}
	// An event's value: the subscription's owning chain, its reader session, or a child session handed the event.
	root, client, reader := deref(row.SubRoot), deref(row.SubClient), deref(row.SubReader)
	if root == "" {
		return false, nil // the subscription is gone (its values go with it)
	}
	if a.root == root && a.client == client {
		return true, nil
	}
	if a.session == "" {
		return false, nil
	}
	if string(a.session) == reader {
		return true, nil
	}
	if a.root != root || w.EventID == nil {
		return false, nil
	}
	return q.SessionEventNamed(ctx, string(wsp), string(a.session), *w.EventID, s.cfg.Clock.Now())
}

// lookup loads a value for a (locked for q's transaction) and checks that a may have it and that it hasn't
// expired. A value a may not have is not_found, whether or not it exists.
func (s *Service) lookup(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id string, a asker) (store.WithheldGetRow, error) {
	if !ValidID(id) {
		return store.WithheldGetRow{}, notFound()
	}
	rows, err := q.WithheldGet(ctx, string(wsp), id)
	if err != nil {
		return store.WithheldGetRow{}, kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) == 0 {
		return store.WithheldGetRow{}, notFound()
	}
	ok, err := s.eligible(ctx, q, wsp, rows[0], a)
	if err != nil {
		return store.WithheldGetRow{}, kelso.Wrap(problem.Internal, err, "")
	}
	if !ok {
		return store.WithheldGetRow{}, notFound()
	}
	w := rows[0].WithheldItem
	if w.ShreddedAt != nil || !s.cfg.Clock.Now().Before(w.ExpiresAt) {
		return store.WithheldGetRow{}, expired()
	}
	return rows[0], nil
}

// Request asks for the release of a withheld value for p (POST /v1/content/releases, kelso_content_release). It
// checks that p may have the value, then holds an approval of kelso.content.release@1 decided by the approvers
// the policy names (the floor always asks). The returned approval is the requester's view; the value comes back
// once, through the approval's wait, after it is approved and executed.
func (s *Service) Request(ctx context.Context, p core.Principal, id core.WithheldID) (core.Approval, error) {
	if s.cfg.Approvals == nil || s.cfg.Policy == nil || s.cfg.Connections == nil {
		return core.Approval{}, kelso.New(problem.NotFound, "content release is not configured")
	}
	wsp := p.Workspace
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return core.Approval{}, kelso.New(problem.Unauthenticated, "")
	}
	a := askerOf(p)
	var row store.WithheldGetRow
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		if row, err = s.lookup(ctx, q, wsp, string(id), a); err != nil {
			return err
		}
		// Before anyone is asked to approve it. The consent comes first: without it nothing that the rule asks for helps.
		if err := consents.Kept(ctx, q, wsp, originOf(row.WithheldItem, p.Consumer())); err != nil {
			return err
		}
		return s.byRule(ctx, q, wsp, row.WithheldItem, p)
	})
	if err != nil {
		return core.Approval{}, err
	}
	w := row.WithheldItem
	con, err := s.cfg.Connections.Get(ctx, wsp, w.ConnectionID)
	if err != nil {
		if kelso.CodeOf(err) == problem.NotFound {
			return core.Approval{}, notFound()
		}
		return core.Approval{}, kelso.Wrap(problem.Internal, err, "")
	}
	now := s.cfg.Clock.Now()
	d := core.Descriptor{Workspace: wsp, Connection: con.Ref, Tier: core.TierOp, Action: core.ActionRelease,
		Op: &core.OpRef{ID: OpID, Version: OpVersion, Kind: "read"}, Args: map[string]any{"withheld_id": w.ID},
		Targets: map[string][]string{}, Principal: p, Session: core.SessionRef{ID: p.Session, Taint: core.TaintNone},
		Now: now}
	if p.Session != "" && s.cfg.Taints != nil {
		t, err := s.cfg.Taints.Current(ctx, wsp, p.Session)
		if err != nil {
			return core.Approval{}, kelso.Wrap(problem.Internal, err, "session taint")
		}
		d.Session.Taint = t
	}
	dec := s.cfg.Policy.Decide(ctx, d, core.DecisionContext{})
	switch dec.Outcome {
	case core.OutcomeAsk:
	case core.OutcomeDeny:
		return core.Approval{}, core.Denial(dec)
	default:
		// The floor makes every release ask; anything else is an engine fault, and nothing is released without a
		// person.
		return core.Approval{}, kelso.Wrap(problem.Internal, errors.New("content: release decided "+string(dec.Outcome)), "")
	}
	humanOnly(&dec)
	conn, err := s.screenConfig(ctx, wsp, con.Ref)
	if err != nil {
		return core.Approval{}, err
	}
	requester, err1 := json.Marshal(profileOf(p))
	screenJ, err2 := json.Marshal(conn)
	if err := errors.Join(err1, err2); err != nil {
		return core.Approval{}, kelso.Wrap(problem.Internal, err, "")
	}
	input, err := json.Marshal(map[string]string{"withheld_id": w.ID})
	if err != nil {
		return core.Approval{}, kelso.Wrap(problem.Internal, err, "")
	}
	dh, err := grant.DescriptorHash(string(wsp), w.ConnectionID, OpName, input)
	if err != nil {
		return core.Approval{}, kelso.Wrap(problem.Internal, err, "")
	}
	appr, err := s.cfg.Approvals.Hold(ctx, core.HoldRequest{Call: core.CallID(ids.New(ids.PrefixCall)), Descriptor: d,
		Decision: dec, DH: [32]byte(dh), Bind: map[string]string{"withheld_id": w.ID}, N: 1,
		Summary: summary(w, con.Ref.Label), Preview: storedPreview(), Input: input, Origin: originOf(w, p.Consumer())})
	if err != nil {
		return core.Approval{}, err
	}
	err = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		// The approval's row lock orders this against a deny: a deny committed first is seen here (and the value
		// deleted now), and a deny after this commit finds the link (the approvals_release_denied trigger deletes the
		// value).
		st, err := q.ContentReleaseLockApproval(ctx, string(wsp), string(appr.ID))
		if err != nil {
			return err
		}
		if len(st) == 0 {
			return errors.New("content: the held approval is missing")
		}
		switch core.ApprovalStatus(st[0]) {
		case core.ApprovalDenied:
			_, err := q.WithheldDelete(ctx, string(wsp), w.ID)
			return err
		case core.ApprovalPending, core.ApprovalApproved:
		default:
			return nil // ended already; nothing to link
		}
		if rows, err := q.WithheldGet(ctx, string(wsp), w.ID); err != nil || len(rows) == 0 {
			return err // released or denied meanwhile: the approval will fail with not_found
		}
		return q.ContentReleaseLink(ctx, store.ContentReleaseLinkParams{WorkspaceID: string(wsp), ApprovalID: string(appr.ID),
			WithheldID: w.ID, SessionID: optional(string(p.Session)), Requester: requester, Screen: screenJ, Now: now})
	})
	if err != nil {
		return core.Approval{}, kelso.Wrap(problem.Internal, err, "")
	}
	return appr, nil
}

// originOf is what a withheld value came by. One from before that was kept came for whoever may ask for it.
func originOf(w store.WithheldItem, asks string) core.Origin {
	var o core.Origin
	if json.Unmarshal(w.Origin, &o) != nil || o.Connection == "" {
		return core.CameBy(core.ConnectionID(w.ConnectionID), asks)
	}
	return o
}

// humanOnly makes a release decidable by a person only, whatever the asking rules allow: no reviewer agent (the
// preview of an injection-withheld value is the injection itself), not the requester's own chain, alone and
// never in a batch (the approver sees this value's own preview). The floor's mark keeps it so at execution.
func humanOnly(d *core.Decision) {
	d.Floor, d.NoBatch = true, true
	d.Approvers.HumanOnly, d.Approvers.Reviewers, d.Approvers.AllowSelf = true, false, false
}

// summary is the approval's one line: the rule or kind that withheld the value and the connection. Both are policy
// or configuration text, never content.
func summary(w store.WithheldItem, label string) string {
	return "Release a value withheld (" + clip(w.Reason, 64) + ") from " + clip(label, 64) + " to the agent that asked"
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// Execute implements core.InternalOp for kelso.content.release@1, in the approval execution's transaction: it
// opens the linked value, raises the receiving session, deletes the value and records content.released. A value
// that is gone (released by an earlier execution, denied) is not_found; one that expired is withheld_expired.
func (s *Service) Execute(ctx context.Context, q *store.Queries, a core.Approval) ([]byte, error) {
	wsp := a.Workspace
	if q == nil || ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return nil, kelso.New(problem.Internal, "content release: workspace")
	}
	links, err := q.ContentReleaseOf(ctx, string(wsp), string(a.ID))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if len(links) == 0 {
		return nil, notFound()
	}
	link := links[0]
	if deref(link.SessionID) != string(a.Session) || a.Bind["withheld_id"] != link.WithheldID {
		return nil, kelso.New(problem.Conflict, "the release does not match its approval")
	}
	rows, err := q.WithheldGet(ctx, string(wsp), link.WithheldID)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) == 0 {
		return nil, notFound()
	}
	w := rows[0].WithheldItem
	if string(a.Connection) != w.ConnectionID {
		return nil, kelso.New(problem.Conflict, "the release does not match its approval")
	}
	if err := consents.Kept(ctx, q, wsp, a.Origin); err != nil {
		return nil, err
	}
	now := s.cfg.Clock.Now()
	if w.ShreddedAt != nil || !now.Before(w.ExpiresAt) {
		return nil, expired()
	}
	if err := s.byRule(ctx, q, wsp, w, core.Principal{Chain: a.Requester, WithoutAgent: a.Use == core.UseWithoutAgent}); err != nil {
		return nil, err
	}
	var sp screenProfile
	if err := errors.Join(json.Unmarshal(link.Requester, &sp.op), json.Unmarshal(link.Screen, &sp.conn)); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "release profile")
	}
	if sp.op.Of == "" {
		// A request recorded before requesters said whose they are was a person's: no other could ask.
		sp.op.Of = core.OfPerson
	}
	// The rules are re-checked now: the stricter of what the request recorded and the connection's current rules
	// (a short read of its own; the policy store keeps the compiled policy).
	if sp.conn, err = s.currentStricter(ctx, wsp, sp.conn); err != nil {
		return nil, err
	}
	out, err := s.release(ctx, q, wsp, w, a.Session, sp, map[string]any{"approval": string(a.ID)})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Release implements core.WithheldStore: the value goes to owner once. owner is a session (the session must be
// one that may ask, as for Request, except that a chain owner needs its own session) or a subscription and event
// (exactly the ones it was withheld from).
func (s *Service) Release(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, owner core.WithheldOwner, id core.WithheldID) (json.RawMessage, error) {
	if q == nil || !ValidID(string(id)) {
		return nil, notFound()
	}
	rows, err := q.WithheldGet(ctx, string(wsp), string(id))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) == 0 {
		return nil, notFound()
	}
	w := rows[0].WithheldItem
	var ok bool
	switch {
	case owner.Subscription != "":
		ok = deref(w.SubscriptionID) == string(owner.Subscription) && deref(w.EventID) == owner.Event
	case owner.Session != "":
		if ok, err = s.eligible(ctx, q, wsp, rows[0], asker{session: owner.Session}); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
	}
	if !ok {
		return nil, notFound()
	}
	if w.ShreddedAt != nil || !s.cfg.Clock.Now().Before(w.ExpiresAt) {
		return nil, expired()
	}
	if err := consents.Kept(ctx, q, wsp, originOf(w, "")); err != nil {
		return nil, err
	}
	if err := s.byRule(ctx, q, wsp, w, core.Principal{}); err != nil { // nothing says for what use the owner is
		return nil, err
	}
	// No request recorded who asks or the connection's rules: the connection's current rules screen the value, for
	// an agent, and rules that can't be read refuse it (as at Execute, a short read of their own).
	ref := core.ConnectionRef{ID: core.ConnectionID(w.ConnectionID)}
	if s.cfg.Connections != nil {
		c, err := s.cfg.Connections.Get(ctx, wsp, w.ConnectionID)
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "the value's connection")
		}
		ref = c.Ref
	}
	conn, err := s.screenConfig(ctx, wsp, ref)
	if err != nil {
		return nil, err
	}
	sp := screenProfile{op: agentProfile, conn: conn}
	out, err := s.release(ctx, q, wsp, w, owner.Session, sp, map[string]any{})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

// byRule refuses p the value w if a rule of the service's provider keeps p off what came by the value's way. The value stays:
// somebody else may ask for it, or p once its use is stated.
func (s *Service) byRule(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, w store.WithheldItem, p core.Principal) error {
	if s.cfg.Manifest == nil {
		return kelso.Wrap(problem.Internal, errors.New("content: no manifests"), "")
	}
	cons, err := q.ConnectionGet(ctx, string(wsp), w.ConnectionID)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "the value's connection")
	}
	if len(cons) != 1 {
		return notFound()
	}
	m, ok := s.cfg.Manifest(cons[0].Connector, int(cons[0].ConnectorMajor))
	if !ok {
		return kelso.New(problem.Conflict, fmt.Sprintf("the value was not released: this version of kelso has no connector %s@%d any more, so it "+
			"can't tell who may have the value. The value stays until it expires", cons[0].Connector, cons[0].ConnectorMajor))
	}
	if rule := m.Forbids(string(p.Use()), cmp.Or(deref(w.Way), manifest.WayAPI), s.cfg.Clock.Now()); rule != nil {
		return &kelso.Error{Code: problem.ProviderRule, Detail: "the value was not released: " + core.SaysTo(rule, p)}
	}
	return nil
}

// release opens, screens, raises, deletes and audits, all in q's transaction; the caller has checked the owner
// and the expiry.
func (s *Service) release(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, w store.WithheldItem,
	session core.SessionID, sp screenProfile, fields map[string]any) ([]byte, error) {
	pt, err := s.open(ctx, q, wsp, w)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	defer clear(pt)
	value, err := s.screenValue(ctx, sp, w.Path, pt)
	if err != nil {
		return nil, err
	}
	value, note, err := s.delimit(value)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if session != "" && s.cfg.Raise != nil {
		// Before the value leaves, in the same transaction: a session that can't be raised doesn't get it.
		if err := s.cfg.Raise.RaiseIn(ctx, q, wsp, session, releaseTaint(w.Reason)); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "raise the session")
		}
	}
	n, err := q.WithheldDelete(ctx, string(wsp), w.ID)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if n != 1 {
		return nil, notFound()
	}
	out, err := json.Marshal(Released{WithheldID: w.ID, Reason: w.Reason, Value: value, Note: note})
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	fields["withheld"] = w.ID
	fields["reason"] = w.Reason
	fields["connection"] = w.ConnectionID
	if session != "" {
		fields["session"] = string(session)
	}
	if w.SubscriptionID != nil {
		fields["subscription"], fields["event_id"] = *w.SubscriptionID, deref(w.EventID)
	} else {
		fields["call"] = deref(w.CallID)
	}
	if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditContent,
		Event: core.EventContentReleased, Time: s.cfg.Clock.Now(), Fields: fields}); err != nil {
		return nil, err
	}
	return out, nil
}

// ReasonInjection is the reason of values the injection layer withheld (enforce mode).
const ReasonInjection = "injection"

// releaseTaint is the taint a released value carries: high for text the injection layer blocked, base for any
// other service content. A release never lowers a session (RaiseTo only raises).
func releaseTaint(reason string) core.Taint {
	if reason == ReasonInjection {
		return core.TaintHigh
	}
	return core.TaintBase
}
