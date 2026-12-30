package policy

// The store's side of personal connections (personal.go): the owner's entry through GET|PUT
// /v1/connections/{id}/policy, the effective policy the engine reads, and the checks every activation makes.

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// PersonalPolicyView is the owner's entry of a personal connection as its owner sees it. Version 0 is no entry yet
// (the workspace's settings, no rules of the owner's).
type PersonalPolicyView struct {
	Connection core.ConnectionID
	Entry      PersonalEntry
	Version    int
	ETag       string
}

// effKey keys the effective-policy cache: the workspace's version and what was applied to it.
type effKey struct {
	wsp  core.WorkspaceID
	hash [32]byte
}

type effCached struct {
	digest [32]byte
	p      *Policy
}

// personalConnections reads the workspace's personal connections in use with their owners' entries. An entry that
// doesn't parse (it was checked when written) is reported in broken: its connection is denied, never opened.
func (s *Store) personalConnections(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (cons []PersonalConnection, broken []string, digest [32]byte, err error) {
	rows, err := q.PersonalPolicyConnections(ctx, string(wsp))
	if err != nil {
		return nil, nil, digest, kelso.Wrap(problem.Internal, err, "")
	}
	h := sha256.New()
	for _, r := range rows {
		c := PersonalConnection{ID: core.ConnectionID(r.ID), Label: r.Label, Connector: r.Connector, Env: r.Env, Owner: core.UserID(r.OwnerUserID)}
		var v int32
		if r.EntryVersion != nil {
			v = *r.EntryVersion
			e, perr := ParsePersonalEntry(r.EntryDocument)
			if perr != nil {
				s.log.Error("policy: a personal connection's stored entry doesn't parse; the connection is denied", "connection", r.ID, "error", perr)
				broken = append(broken, r.Label)
			} else {
				c.Entry = e
			}
		}
		for _, f := range []string{r.ID, r.Label, r.Connector, r.Env} {
			_ = binary.Write(h, binary.BigEndian, uint32(len(f))) //nolint:gosec // a column's length
			h.Write([]byte(f))
		}
		_ = binary.Write(h, binary.BigEndian, v)
		cons = append(cons, c)
	}
	copy(digest[:], h.Sum(nil))
	return cons, broken, digest, nil
}

// confirmUpstream reports whether the workspace may confirm through its upstream provider (ADR-0027): the upstream
// method, or per_person with a provider.
func confirmUpstream(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (bool, error) {
	up, err := q.PolicyConfirmUpstream(ctx, string(wsp))
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	return up, nil
}

// effective is base with what the workspace adds to it at decision time: the owners' entries of its personal
// connections (WithPersonal), and top_direct made inert in the upstream confirmation method. It keeps base's hash.
func (s *Store) effective(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, base *Policy) (*Policy, error) {
	upstream, err := confirmUpstream(ctx, q, wsp)
	if err != nil {
		return nil, err
	}
	cons, broken, digest, err := s.personalConnections(ctx, q, wsp)
	if err != nil {
		return nil, err
	}
	if upstream {
		digest[0] ^= 1 // a different key for the same entries in the other method
	}
	key := effKey{wsp, base.Hash()}
	s.mu.Lock()
	c, ok := s.eff[key]
	s.mu.Unlock()
	if ok && c.digest == digest {
		return c.p, nil
	}
	p := base
	if len(broken) > 0 {
		d := base.doc
		for _, l := range broken {
			d = withoutConnection(d, l)
		}
		p = withDoc(base, d, s.opts)
	}
	p, errs := p.WithPersonal(cons, s.loading(wsp, 0)...)
	for _, e := range errs {
		s.log.Error("policy: a personal connection is denied", "error", e)
	}
	if upstream {
		p = p.WithTopDirectInert()
	}
	s.mu.Lock()
	if len(s.eff) >= maxCachedVersions {
		clear(s.eff)
	}
	s.eff[key] = effCached{digest: digest, p: p}
	s.mu.Unlock()
	return p, nil
}

// personalWideningReasons is why activating next in place of prev would widen the workspace's personal
// connections, as the activation judges it ("personal connection <label>: <reason>", sorted). Only the owner's own
// step-up lets such an activation through, so a view that says whether a step-up is needed counts these too, though
// the workspace-wide classification may not (removing the connection's entry widens nothing workspace-wide).
func (s *Store) personalWideningReasons(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, prev, next *Document,
	ix OpIndex) ([]string, error) {
	cons, _, _, err := s.personalConnections(ctx, q, wsp)
	if err != nil || len(cons) == 0 {
		return nil, err
	}
	var out []string
	pw := PersonalWidening(prev, next, ix, cons)
	for _, c := range cons {
		for _, r := range pw[c.ID] {
			out = append(out, "personal connection "+c.Label+": "+r)
		}
	}
	slices.Sort(out)
	return out, nil
}

// withPersonalReasons adds the personal widening reasons extra to a view's reasons, without repeats.
func withPersonalReasons(reasons, extra []string) []string {
	for _, r := range extra {
		if !slices.Contains(reasons, r) {
			reasons = append(reasons, r)
		}
	}
	return reasons
}

// ownerConfirms reports whether the activation in ctx, by by, widens personal connection c with its owner's own
// confirmation: by is c's owner themselves (not an agent of theirs, which is its own principal), and either this
// request carries the owner's fresh step-up (core.WithStepUp: an elevated request, a change set's item or setup
// mode, doesn't) or it is the run of a held activation the owner asked for (core.WithApproved, by its requester)
// whose hold bound c among the connections the owner confirmed then (core.WithOwnerConfirmed). It is the same
// confirmation the owner's entry asks for a widening (SetPersonalPolicy).
func ownerConfirms(ctx context.Context, by core.PrincipalID, c PersonalConnection) bool {
	if c.Owner == "" || string(by) != string(c.Owner) {
		return false
	}
	if core.SteppedUp(ctx) {
		return true
	}
	_, approved := core.ApprovedFrom(ctx)
	return approved && slices.Contains(core.OwnerConfirmedFrom(ctx), c.ID)
}

// activationChecks are what every activation of next in place of prev must pass, whatever the two-person rule
// says: no personal connection is widened (personal_connection) but by its own owner with their confirmation
// (ownerConfirms), and in the upstream confirmation method no top_direct relaxation is added (ADR-0027 §4). It
// returns the change's classification: PersonalWidening names the connections refused, OwnerWidening those their
// owner widens.
func (s *Store) activationChecks(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, prev, next *Document, ix OpIndex,
	version int, by core.PrincipalID, ensured string) (Change, error) {
	cons, _, _, err := s.personalConnections(ctx, q, wsp)
	if err != nil {
		return Change{}, err
	}
	// The connection EnsureConnection gives its entry is checked against its creator's baseline (ensurePersonal),
	// not against the version before it, which may not have had its entry.
	cons = slices.DeleteFunc(cons, func(c PersonalConnection) bool { return ensured != "" && c.Label == ensured })
	refused := func(err error, fields map[string]any) error {
		fields["version"], fields["code"] = version, string(kelso.CodeOf(err))
		return &refusal{err: err, event: eventActivationRefused, by: by, fields: fields}
	}
	ch := ClassifyChange(prev, next, ix, cons)
	if len(ch.PersonalWidening) > 0 {
		pw := PersonalWidening(prev, next, ix, cons)
		for _, c := range cons {
			if _, ok := pw[c.ID]; ok && ownerConfirms(ctx, by, c) {
				delete(pw, c.ID)
				ch.OwnerWidening = append(ch.OwnerWidening, c.ID)
			}
		}
		ch.PersonalWidening = slices.DeleteFunc(ch.PersonalWidening, func(id core.ConnectionID) bool { _, ok := pw[id]; return !ok })
		if len(pw) > 0 {
			ids := make([]string, 0, len(pw))
			for id := range pw {
				ids = append(ids, string(id))
			}
			slices.Sort(ids)
			return ch, refused(kelso.New(problem.PersonalConnection, personalWideningDetail(pw, cons)),
				map[string]any{"connections": ids})
		}
	}
	if added := topDirectAdded(prev, next); len(added) > 0 {
		upstream, err := confirmUpstream(ctx, q, wsp)
		if err != nil {
			return ch, err
		}
		if upstream {
			return ch, refused(kelso.New(problem.ConfirmationMethodMismatch, "the workspace confirms through its identity provider, where "+
				"floor ops always ask: a version that adds top_direct ("+strings.Join(added, ", ")+") can be stored, not activated"),
				map[string]any{"top_direct_added": added})
		}
	}
	return ch, nil
}

const scopePersonal = "personal"

// CheckConnection implements core.PolicyStore: ensurePersonal against the active version, nothing written. A
// shared connection has nothing to check.
func (s *Store) CheckConnection(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, shortcut string,
	locks []core.DefaultLock, by core.PrincipalID) error {
	if con.Scope != scopePersonal {
		return nil
	}
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return err
	}
	return s.tx(ctx, wsp, func(q *store.Queries) error {
		act, found, err := activeRow(ctx, q, wsp)
		if err != nil || !found {
			return err
		}
		p, err := s.compiled(act)
		if err != nil {
			return err
		}
		doc, _, err := ensureDoc(p.Document(), con, shortcut, locks)
		if err != nil {
			return err
		}
		return s.ensurePersonal(wsp, p.Document(), doc, con, shortcut, locks, ix, by)
	})
}

// eventConnectionRefused is the config entry of a personal connection's creation or adoption refused by
// ensurePersonal.
const eventConnectionRefused = "policy.connection_refused"

// ensurePersonal checks doc, the version that gives personal connection con its entry, against the baseline its
// creator (or, on adoption, its owner) chose: prev without anything that names the connection, plus a new entry
// with the chosen shortcut and the default locks. What was written ahead for the label (or the id) and narrows that
// baseline stays; anything that widens it refuses the creation or adoption, naming it, so an admin removes it
// first. What reaches every connection of its kind (the workspace's rules and settings) is the baseline's too.
func (s *Store) ensurePersonal(wsp core.WorkspaceID, prev, doc *Document, con core.ConnectionRef, shortcut string,
	locks []core.DefaultLock, ix OpIndex, by core.PrincipalID) error {
	if prev == nil {
		return nil // no version, nothing written ahead
	}
	names := []string{con.Label}
	if con.ID != "" {
		names = append(names, string(con.ID))
	}
	base, err := withoutNames(prev, names...)
	if err != nil {
		return err
	}
	if base, _, err = ensureDoc(base, con, shortcut, locks); err != nil {
		return err
	}
	nbase, _, _, _, err := s.regenerated(wsp, base)
	if err != nil {
		return err
	}
	ndoc, _, _, _, err := s.regenerated(wsp, doc)
	if err != nil {
		return err
	}
	pc := PersonalConnection{ID: con.ID, Label: con.Label, Connector: con.Connector, Env: con.Env, Owner: con.Owner}
	reasons := PersonalWidening(nbase, ndoc, ix, []PersonalConnection{pc})[con.ID]
	if len(reasons) == 0 {
		return nil
	}
	chose := "the workspace's settings"
	if shortcut != "" {
		chose = "the " + shortcut + " shortcut"
	}
	return &refusal{
		err: kelso.New(problem.PersonalConnection, "the policy already says more about "+con.Label+" than "+chose+
			" its owner chose, and it would let more through on the personal connection: "+strings.Join(reasons, "; ")+
			"; remove it from the policy first"),
		event: eventConnectionRefused, by: by,
		fields: map[string]any{"label": con.Label, "connection": string(con.ID), "owner": string(con.Owner),
			"code": string(problem.PersonalConnection), "widening_reasons": reasons},
	}
}

func personalETag(version int) string { return `"` + strconv.Itoa(version) + `"` }

// personalConnection locks con and checks that p is its owner. A shared connection's policy is the workspace
// document (conflict); an admin asking about another member's personal connection gets personal_connection; anyone
// else doesn't learn it exists (not_found).
func personalConnection(ctx context.Context, q *store.Queries, p core.Principal, con core.ConnectionID) (store.PersonalPolicyConnectionLockRow, error) {
	rows, err := q.PersonalPolicyConnectionLock(ctx, string(p.Workspace), string(con))
	if err != nil {
		return store.PersonalPolicyConnectionLockRow{}, kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) == 0 || rows[0].Status == "removed" {
		return store.PersonalPolicyConnectionLockRow{}, kelso.New(problem.NotFound, "connection")
	}
	c := rows[0]
	admin := p.HasScope(core.ScopeAdminConnections)
	switch {
	case c.Scope != "personal" && admin:
		return c, kelso.New(problem.Conflict, "a shared connection's policy is its entry in the workspace policy")
	case c.Scope != "personal":
		return c, kelso.New(problem.NotFound, "connection")
	case c.OwnerUserID == "" || string(p.ID) != c.OwnerUserID || string(p.Root()) != c.OwnerUserID:
		if admin {
			return c, kelso.New(problem.PersonalConnection, "only the connection's owner reads or changes its policy entry")
		}
		return c, kelso.New(problem.NotFound, "connection")
	}
	return c, nil
}

func entryView(con core.ConnectionID, rows []store.ConnectionPolicy) (PersonalPolicyView, error) {
	v := PersonalPolicyView{Connection: con, Entry: PersonalEntry{Rules: []Rule{}}, ETag: personalETag(0)}
	if len(rows) == 0 {
		return v, nil
	}
	e, err := ParsePersonalEntry(rows[0].Document)
	if err != nil {
		return v, kelso.Wrap(problem.Internal, err, "stored entry")
	}
	if e.Rules == nil {
		e.Rules = []Rule{}
	}
	v.Entry, v.Version, v.ETag = *e, int(rows[0].Version), personalETag(int(rows[0].Version))
	return v, nil
}

// connectionID is the id of the connection ref names by its id or label (store.ConnectionByRef, as the API takes it);
// not_found when none does. It runs in a transaction of its own, before the one that reads or writes the entry, and
// that is safe: a label never moves to another connection (a removed connection's label and a renamed one's former
// labels stay reserved, admin.labelFreeFor), so the id found is the connection the caller named even if it is
// renamed meanwhile; and personalConnection locks that id and checks again that it isn't removed and is the
// caller's.
func (s *Store) connectionID(ctx context.Context, wsp core.WorkspaceID, ref core.ConnectionID) (core.ConnectionID, error) {
	var id core.ConnectionID
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		c, ok, err := store.ConnectionByRef(ctx, q, string(wsp), string(ref))
		switch {
		case err != nil:
			return kelso.Wrap(problem.Internal, err, "")
		case !ok:
			return kelso.New(problem.NotFound, "connection")
		}
		id = core.ConnectionID(c.ID)
		return nil
	})
	return id, err
}

// PersonalPolicy returns the owner's entry of personal connection con (its id or label), to its owner only.
func (s *Store) PersonalPolicy(ctx context.Context, p core.Principal, con core.ConnectionID) (PersonalPolicyView, error) {
	var v PersonalPolicyView
	con, err := s.connectionID(ctx, p.Workspace, con)
	if err != nil {
		return v, err
	}
	err = s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := personalConnection(ctx, q, p, con); err != nil {
			return adminRefusal(err, p, con, "read")
		}
		rows, err := q.PersonalPolicyEntry(ctx, string(p.Workspace), string(con))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		v, err = entryView(con, rows)
		return err
	})
	return v, err
}

// errPersonalStepUp is SetPersonalPolicy's signal that the entry widens and the step-up wasn't verified yet.
var errPersonalStepUp = errors.New("policy: the owner's widening needs a step-up")

// SetPersonalPolicy replaces the owner's entry of personal connection con (its id or label; src: {shortcut,
// rules}), by its owner only. An entry that widens what the connection lets through (against the effective policy
// now) needs stepUp, called before the change, which returns the context the change applies in (holding what the
// step-up showed, core.ShownMatches); nil refuses it with step_up_required. ifMatch, when set, must be the
// entry's ETag. The change is returned as a policy.Change: its PersonalWidening names con when it widens (under
// floor_passkey a floor action).
func (s *Store) SetPersonalPolicy(ctx context.Context, p core.Principal, con core.ConnectionID, src []byte, ifMatch string,
	stepUp func(context.Context) (context.Context, error)) (PersonalPolicyView, Change, error) {
	entry, err := ParsePersonalEntry(src)
	if err != nil {
		return PersonalPolicyView{}, Change{}, invalid(err)
	}
	if con, err = s.connectionID(ctx, p.Workspace, con); err != nil {
		return PersonalPolicyView{}, Change{}, err
	}
	canon, err := entry.Canonical()
	if err != nil {
		return PersonalPolicyView{}, Change{}, kelso.Wrap(problem.Internal, err, "")
	}
	ix, err := s.opIndex(ctx, p.Workspace)
	if err != nil {
		return PersonalPolicyView{}, Change{}, err
	}
	stepped := false
	for {
		v, ch, err := s.setPersonal(ctx, p, con, entry, canon, ifMatch, stepped, false, ix)
		if !errors.Is(err, errPersonalStepUp) {
			if err == nil {
				s.Invalidate(p.Workspace)
			}
			return v, ch, err
		}
		if stepped {
			return PersonalPolicyView{}, Change{}, kelso.New(problem.Conflict, "the policy changed: retry")
		}
		if stepUp == nil {
			err = kelso.New(problem.StepUpRequired, "widening your connection's policy needs step-up")
		} else {
			// The step-up's context carries what it showed, which the entry is applied against (ShownMatches).
			var sctx context.Context
			if sctx, err = stepUp(ctx); err == nil {
				ctx = sctx
			}
		}
		if err != nil {
			// The owner's widening without a verified step-up is recorded: someone holding the owner's session
			// tried to loosen the connection.
			return PersonalPolicyView{}, Change{}, s.recordPersonalRefusal(ctx, p, con, err, map[string]any{"widening_reasons": ch.Reasons})
		}
		stepped = true
	}
}

// errPersonalPreview ends setPersonal's transaction once the change is judged, for PersonalStepUpDetails.
var errPersonalPreview = errors.New("policy: personal entry previewed")

// PersonalStepUpDetails lists what PUT /v1/connections/{connection}/policy with body (src as SetPersonalPolicy takes
// it) over the entry ifMatch names would widen, as SetPersonalPolicy judges it, in plain lines for the step-up screen;
// nothing is changed. A change that widens nothing lists nothing.
func (s *Store) PersonalStepUpDetails(ctx context.Context, p core.Principal, con core.ConnectionID, src []byte, ifMatch string) ([]string, error) {
	entry, err := ParsePersonalEntry(src)
	if err != nil {
		return nil, invalid(err)
	}
	if con, err = s.connectionID(ctx, p.Workspace, con); err != nil {
		return nil, err
	}
	canon, err := entry.Canonical()
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	ix, err := s.opIndex(ctx, p.Workspace)
	if err != nil {
		return nil, err
	}
	_, ch, err := s.setPersonal(ctx, p, con, entry, canon, ifMatch, false, true, ix)
	if err != nil && !errors.Is(err, errPersonalPreview) {
		return nil, err
	}
	return looseningLines(ch.Reasons), nil
}

// entrySummary is an owner's entry as connection.policy_changed names it: the shortcut and the rules' ids.
func entrySummary(e PersonalEntry) map[string]any {
	ids := make([]string, 0, len(e.Rules))
	for _, r := range e.Rules {
		ids = append(ids, r.ID)
	}
	return map[string]any{"shortcut": e.Shortcut, "rules": ids}
}

// adminRefusal is err, personalConnection's refusal of p on con: an admin's read or write of a member's entry is
// recorded (connection.policy_refused); anyone else's isn't, as they aren't told the connection exists.
func adminRefusal(err error, p core.Principal, con core.ConnectionID, action string) error {
	if kelso.CodeOf(err) != problem.PersonalConnection {
		return err
	}
	return &refusal{err: err, event: audit.EventConnectionPolicyRefused, by: p.ID, fields: map[string]any{
		"connection": string(con), "code": string(problem.PersonalConnection), "action": action}}
}

// recordPersonalRefusal records SetPersonalPolicy's refusal err of p's change to con, outside its transaction.
func (s *Store) recordPersonalRefusal(ctx context.Context, p core.Principal, con core.ConnectionID, err error, fields map[string]any) error {
	fields["connection"], fields["code"], fields["action"] = string(con), string(kelso.CodeOf(err)), "write"
	return s.record(ctx, s.tx, p.Workspace, &refusal{err: err, event: audit.EventConnectionPolicyRefused, by: p.ID, fields: fields})
}

func (s *Store) setPersonal(ctx context.Context, p core.Principal, con core.ConnectionID, entry *PersonalEntry, canon []byte,
	ifMatch string, stepped, preview bool, ix OpIndex) (PersonalPolicyView, Change, error) {
	var v PersonalPolicyView
	var ch Change
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		if err := q.PolicyLock(ctx, string(p.Workspace)); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		// The entry refers to p's row, which comes before the connection's (11 Workspace isolation, Order of locks).
		if _, err := q.UserHoldAll(ctx, string(p.Workspace), []string{string(p.ID)}); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		c, err := personalConnection(ctx, q, p, con)
		if err != nil {
			return adminRefusal(err, p, con, "write")
		}
		rows, err := q.PersonalPolicyEntry(ctx, string(p.Workspace), string(con))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		cur, err := entryView(con, rows)
		if err != nil {
			return err
		}
		if ifMatch != "" && ifMatch != cur.ETag {
			return kelso.New(problem.Conflict, "If-Match does not match the entry")
		}
		act, found, err := activeRow(ctx, q, p.Workspace)
		if err != nil {
			return err
		}
		if !found {
			return kelso.New(problem.NotFound, "no active policy")
		}
		base, err := s.compiled(act)
		if err != nil {
			return err
		}
		cons, _, _, err := s.personalConnections(ctx, q, p.Workspace)
		if err != nil {
			return err
		}
		self := PersonalConnection{ID: con, Label: c.Label, Owner: core.UserID(c.OwnerUserID)}
		for _, x := range cons {
			if x.ID == con {
				self = x
			}
		}
		before, after := self, self
		after.Entry = entry
		if len(rows) == 0 {
			before.Entry = nil
		}
		// The entry must compile against the workspace's version as the engine will apply it.
		if _, err := Compile(mergePersonal(base.doc, []PersonalConnection{after}), s.opts...); err != nil {
			return invalid(entryError(err))
		}
		reasons := personalReasons(mergePersonal(base.doc, []PersonalConnection{before}), mergePersonal(base.doc, []PersonalConnection{after}), ix, self)
		ch = Change{Widening: len(reasons) > 0, Reasons: reasons}
		if preview {
			return errPersonalPreview
		}
		if ch.Widening {
			ch.PersonalWidening = []core.ConnectionID{con}
			if !stepped {
				return errPersonalStepUp
			}
		}
		// The step-up showed the widening as PersonalStepUpDetails worked it out; it applies only as shown: another
		// activation or entry may have landed since, with or without If-Match.
		if stepped {
			if err := core.ShownMatches(ctx, looseningLines(ch.Reasons)); err != nil {
				return err
			}
		}
		if err := q.PersonalPolicySetActor(ctx, string(p.ID), string(p.Workspace)); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		row, err := q.PersonalPolicyUpsert(ctx, store.PersonalPolicyUpsertParams{WorkspaceID: string(p.Workspace),
			ConnectionID: string(con), Document: canon, UpdatedBy: string(p.ID), UpdatedAt: s.clock.Now().UTC()})
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if v, err = entryView(con, []store.ConnectionPolicy{row}); err != nil {
			return err
		}
		return s.appendAudit(ctx, q, p.Workspace, audit.EventConnectionPolicyChanged, p.ID, map[string]any{
			"connection": string(con), "version": v.Version, "widening": ch.Widening, "widening_reasons": ch.Reasons,
			"step_up": stepped, "before": entrySummary(cur.Entry), "after": entrySummary(*entry),
		})
	})
	return v, ch, err
}
