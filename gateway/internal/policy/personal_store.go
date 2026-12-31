package policy

// The store's side of personal connections (personal.go): the owner's entry through GET|PUT
// /v1/connections/{id}/policy, the effective policy the engine reads, and the checks every activation makes.

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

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
	Kept       *KeptView // nil: it follows the workspace
	// Reach is how far the connection's permissions reach now: the entry's values, the workspace's where it has none, an
	// admin's own for the connection and what it keeps. Empty without a policy.
	Reach core.PermissionReach
	// SensitiveHeldByRule: the connection lets sensitive text through, and a lock or a data rule of the workspace's policy
	// still holds some of it back.
	SensitiveHeldByRule bool
}

// KeptView is what a loosening by somebody else left with a personal connection (kept.go): since when, what it keeps, and
// what loosened for it as for everybody. JSON: connection_policies.notice, which holds all but Kept.
type KeptView struct {
	Since    time.Time `json:"since"`
	Kept     []string  `json:"-"` // the marked rules' reasons
	Loosened []string  `json:"loosened,omitempty"`
}

// maxLoosened bounds the notice's list; the log has the rest.
const maxLoosened = 50

// effKey keys the effective-policy cache: the workspace's version and what was applied to it.
type effKey struct {
	wsp  core.WorkspaceID
	hash [32]byte
}

type effCached struct {
	digest [32]byte
	p      *Policy
}

// personalEntries are the workspace's personal connections in use with their owners' entries, and the id of the version
// that was active with them ("": none), read in one statement.
type personalEntries struct {
	cons   []PersonalConnection
	broken []core.ConnectionID // those whose entry doesn't parse
	digest [32]byte
	active string
}

// personalEntries reads them. An entry that doesn't parse (it was checked when written) is reported in broken: its
// connection is denied, never opened.
func (s *Store) personalEntries(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (personalEntries, error) {
	var out personalEntries
	rows, err := q.PersonalPolicyConnections(ctx, string(wsp))
	if err != nil {
		return out, kelso.Wrap(problem.Internal, err, "")
	}
	h := sha256.New()
	for _, r := range rows {
		out.active = r.ActiveVersion
		if r.ID == "" {
			continue
		}
		c := PersonalConnection{ID: core.ConnectionID(r.ID), Label: r.Label, Connector: r.Connector, Env: r.Env, Owner: core.UserID(r.OwnerUserID),
			own: s.ownLocks[r.Connector]}
		var v int32
		if r.EntryVersion != nil {
			v = *r.EntryVersion
			e, perr := ParsePersonalEntry(r.EntryDocument)
			if perr != nil {
				s.log.Error("policy: a personal connection's stored entry doesn't parse; the connection is denied", "connection", r.ID, "error", perr)
				out.broken = append(out.broken, c.ID)
			} else {
				c.Entry = e
			}
		}
		for _, f := range []string{r.ID, r.Label, r.Connector, r.Env} {
			_ = binary.Write(h, binary.BigEndian, uint32(len(f))) //nolint:gosec // a column's length
			h.Write([]byte(f))
		}
		_ = binary.Write(h, binary.BigEndian, v)
		out.cons = append(out.cons, c)
	}
	copy(out.digest[:], h.Sum(nil))
	return out, nil
}

func (s *Store) personalConnections(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) ([]PersonalConnection, error) {
	e, err := s.personalEntries(ctx, q, wsp)
	return e.cons, err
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

// decidingBeside is a digest of what decides beside the document: the owners' entries, and whether the workspace confirms through
// its sign-in provider, which it returns too.
func decidingBeside(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, entries personalEntries) (digest [32]byte, upstream bool, err error) {
	if upstream, err = confirmUpstream(ctx, q, wsp); err != nil {
		return digest, false, err
	}
	digest = entries.digest
	if upstream {
		digest[0] ^= 1 // a different key for the same entries in the other method
	}
	return digest, upstream, nil
}

// DecidingVersion is a hash of all that decides now: the document with hash document, the owners' entries and the way of
// confirming. The document's own hash stays the same when an owner changes theirs.
func (s *Store) DecidingVersion(ctx context.Context, wsp core.WorkspaceID, document []byte) ([]byte, error) {
	var digest [32]byte
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		entries, err := s.personalEntries(ctx, q, wsp)
		if err != nil {
			return err
		}
		digest, _, err = decidingBeside(ctx, q, wsp, entries)
		return err
	}); err != nil {
		return nil, err
	}
	v := sha256.Sum256(slices.Concat(digest[:], document))
	return v[:], nil
}

// effective is base with what the workspace adds to it at decision time: the owners' entries of its personal
// connections (WithPersonal), and top_direct made inert in the upstream confirmation method. It keeps base's hash.
func (s *Store) effective(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, base *Policy, entries personalEntries) (*Policy, error) {
	digest, upstream, err := decidingBeside(ctx, q, wsp, entries)
	if err != nil {
		return nil, err
	}
	key := effKey{wsp, base.Hash()}
	s.mu.Lock()
	c, ok := s.eff[key]
	s.mu.Unlock()
	if ok && c.digest == digest {
		return c.p, nil
	}
	p := base
	if len(entries.broken) > 0 {
		d := base.doc
		for _, con := range entries.broken {
			d = withoutConnection(d, con)
		}
		p = withDoc(base, d, s.opts)
	}
	p, errs := p.WithPersonal(entries.cons, s.loading(wsp, 0)...)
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

// personalEffect is what activating a version does to the workspace's personal connections, as the activation judges
// it. lines has every connection it widens, and why; mine only those of the person behind ctx's request (all of them
// without one), whose confirmation lets it through. Of the others' (effectOnOthers), keeps has the labels of those that
// keep settings and keepKeys their entry keys, loosened what loosens for them, and refused why the version can't be
// activated.
type personalEffect struct {
	lines, mine, keeps, keepKeys, loosened, refused []string
}

func (s *Store) personalEffect(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, prev, next *Document,
	ix OpIndex) (personalEffect, error) {
	var e personalEffect
	cons, err := s.personalConnections(ctx, q, wsp)
	if err != nil || prev == nil {
		return e, err
	}
	upstream, err := confirmUpstream(ctx, q, wsp)
	if err != nil {
		return e, err
	}
	_, known := core.PrincipalFrom(ctx)
	now := s.clock.Now()
	for _, c := range cons {
		lines := personalLines(prev, next, ix, c)
		if len(lines) == 0 {
			continue
		}
		e.lines = append(e.lines, lines...)
		if !known || ownedBy(ctx, c) {
			e.mine = append(e.mine, lines...)
			continue
		}
		o := effectOnOthers(prev, next, c, ix, upstream, now)
		if _, listed := next.Connections[c.key()]; listed && len(o.keep) > 0 {
			e.keeps, e.keepKeys = append(e.keeps, c.Label), append(e.keepKeys, c.key())
		}
		for _, r := range o.loosened {
			e.loosened = append(e.loosened, personalLine(c.Label, r))
		}
		for _, r := range o.refused {
			e.refused = append(e.refused, personalLine(c.Label, r))
		}
	}
	for _, l := range [][]string{e.lines, e.mine, e.keeps, e.loosened, e.refused} {
		slices.Sort(l)
	}
	return e, nil
}

// reasonsFor is what the person behind ctx's request reads of why a version loosens: the document's reasons and those of
// their own personal connections. The document's lines about another member's connection are left out, because that
// connection keeps its settings; they stay when there is no other line, since a loosening always says why.
func (e personalEffect) reasonsFor(reasons []string) []string {
	out := withPersonalReasons(slices.DeleteFunc(slices.Clone(reasons), func(r string) bool {
		return slices.ContainsFunc(e.keepKeys, func(key string) bool { return strings.HasPrefix(r, "permissions for "+key+": ") })
	}), e.mine)
	if len(out) == 0 {
		return reasons
	}
	return out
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
// confirmation: by is c's owner themselves (not an agent of theirs, which is its own principal), and one touch of theirs
// covers it: this request's own step-up (core.WithStepUp), the run of a held activation the owner asked for
// (core.WithApproved) whose hold bound c among the connections confirmed then (core.WithOwnerConfirmed), or the touch
// over a change set or a setup mode that listed all of lines, why it widens c (core.WithOwnerTouch).
func ownerConfirms(ctx context.Context, by core.PrincipalID, c PersonalConnection, lines []string) bool {
	if c.Owner == "" || string(by) != string(c.Owner) {
		return false
	}
	if core.SteppedUp(ctx) || core.OwnerTouchCovers(ctx, lines) {
		return true
	}
	_, approved := core.ApprovedFrom(ctx)
	return approved && slices.Contains(core.OwnerConfirmedFrom(ctx), c.ID)
}

// othersChange is what an activation by somebody else does to one personal connection.
type othersChange struct {
	con PersonalConnection
	othersEffect
}

// activationChecks are what every activation of next in place of prev must pass, whatever the two-person rule says: in
// the upstream confirmation method no top_direct relaxation is added (ADR-0027 §4), and nothing is loosened for another
// person's personal connection that can't be kept from it (effectOnOthers). It returns the change's classification, with
// the connections its owner widens (ownerConfirms, OwnerWidening), and what becomes of the others.
func (s *Store) activationChecks(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, prev, next *Document, ix OpIndex,
	version int, by core.PrincipalID, ensured string) (Change, []othersChange, error) {
	reasons := wideningReasons(prev, next, ix)
	ch := Change{Widening: len(reasons) > 0, Reasons: reasons}
	refused := func(err error, fields map[string]any) error {
		fields["version"], fields["code"] = version, string(kelso.CodeOf(err))
		return &refusal{err: err, event: eventActivationRefused, by: by, fields: fields}
	}
	cons, err := s.personalConnections(ctx, q, wsp)
	if err != nil {
		return ch, nil, err
	}
	upstream, err := confirmUpstream(ctx, q, wsp)
	if err != nil {
		return ch, nil, err
	}
	var changes []othersChange
	var no, stopped []string
	for _, c := range cons {
		// The connection EnsureConnection gives its entry is checked against its creator's baseline (ensurePersonal),
		// not against the version before it, which may not have had its entry.
		if ensured != "" && c.key() == ensured {
			continue
		}
		lines := personalLines(prev, next, ix, c)
		if len(lines) == 0 {
			continue
		}
		if ownerConfirms(ctx, by, c, lines) {
			ch.OwnerWidening = append(ch.OwnerWidening, c.ID)
			continue
		}
		o := othersChange{c, effectOnOthers(prev, next, c, ix, upstream, s.clock.Now())}
		for _, r := range o.refused {
			no = append(no, personalLine(c.Label, r))
		}
		if len(o.refused) > 0 {
			stopped = append(stopped, string(c.ID))
		}
		changes = append(changes, o)
	}
	if len(no) > 0 {
		slices.Sort(no)
		return ch, nil, refused(kelso.New(problem.PersonalConnection, refusedDetail(no, newTrust(prev, next))),
			map[string]any{"connections": stopped})
	}
	if added := topDirectAdded(prev, next); len(added) > 0 && upstream {
		return ch, nil, refused(kelso.New(problem.ConfirmationMethodMismatch, "the workspace confirms through its identity provider, where "+
			"floor ops always ask: a version that adds top_direct ("+strings.Join(added, ", ")+") can be stored, not activated"),
			map[string]any{"top_direct_added": added})
	}
	return ch, changes, nil
}

// keepForOthers writes what the connections of others keep into their owners' entries, with the notice their owners
// see and a log entry on each. It returns the labels of those that keep settings and go on working.
func (s *Store) keepForOthers(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, next *Document, changes []othersChange,
	by core.PrincipalID, now time.Time) (keeps []string, err error) {
	changes = slices.DeleteFunc(changes, func(o othersChange) bool { return len(o.keep) == 0 && len(o.loosened) == 0 })
	if len(changes) == 0 {
		return nil, nil
	}
	// An entry refers to its owner's row, which comes before the connections' (11 Workspace isolation, Order of locks).
	var owners []string
	for _, o := range changes {
		owners = append(owners, string(o.con.Owner))
	}
	if _, err := q.UserHoldAll(ctx, string(wsp), owners); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if err := q.PersonalPolicySetActor(ctx, string(by), string(wsp)); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	for _, o := range changes {
		rows, err := q.PersonalPolicyEntry(ctx, string(wsp), string(o.con.ID))
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		cur, err := entryView(o.con.ID, rows)
		if err != nil {
			return nil, err
		}
		notice := KeptView{Since: now}
		if cur.Kept != nil {
			notice.Since, notice.Loosened = cur.Kept.Since, cur.Kept.Loosened
		}
		for _, r := range o.loosened {
			if !slices.Contains(notice.Loosened, r) && len(notice.Loosened) < maxLoosened {
				notice.Loosened = append(notice.Loosened, r)
			}
		}
		entry := cur.Entry
		entry.Rules = append(slices.Clone(entry.Rules), o.keep...)
		canon, err := entry.Canonical()
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		if _, err := ParsePersonalEntry(canon); err != nil {
			return nil, kelso.New(problem.Conflict, "personal connection "+o.con.Label+" can't keep its settings: "+err.Error())
		}
		raw, err := json.Marshal(notice)
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		if _, err := q.PersonalPolicyUpsert(ctx, store.PersonalPolicyUpsertParams{WorkspaceID: string(wsp), ConnectionID: string(o.con.ID),
			Document: canon, Notice: raw, UpdatedBy: string(o.con.Owner), UpdatedAt: now}); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		if _, listed := next.Connections[o.con.key()]; listed && len(o.keep) > 0 {
			keeps = append(keeps, o.con.Label)
		}
		if err := s.appendAudit(ctx, q, wsp, audit.EventConnectionSettingsKept, by, map[string]any{"connection": string(o.con.ID),
			"rules": entrySummary(PersonalEntry{Rules: o.keep})["rules"], "loosened": o.loosened}); err != nil {
			return nil, err
		}
	}
	slices.Sort(keeps)
	return keeps, nil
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
// with the chosen shortcut and the default locks. What was written ahead for the connection and narrows that
// baseline stays; anything that widens it refuses the creation or adoption, naming it, so an admin removes it
// first. What reaches every connection of its kind (the workspace's rules and settings) is the baseline's too.
func (s *Store) ensurePersonal(wsp core.WorkspaceID, prev, doc *Document, con core.ConnectionRef, shortcut string,
	locks []core.DefaultLock, ix OpIndex, by core.PrincipalID) error {
	if prev == nil {
		return nil // no version, nothing written ahead
	}
	base, err := withoutNames(prev, entryKey(con))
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
	pc := PersonalConnection{ID: con.ID, Label: con.Label, Connector: con.Connector, Env: con.Env, Owner: con.Owner, own: s.ownLocks[con.Connector]}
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

// kept are the reasons of the entry's marked rules.
func (v PersonalPolicyView) kept() []string {
	out := []string{}
	for _, r := range v.Entry.Rules {
		if isKept(r) {
			out = append(out, r.Reason)
		}
	}
	return out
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
	if len(rows[0].Notice) > 0 {
		var k KeptView
		if err := json.Unmarshal(rows[0].Notice, &k); err != nil {
			return v, kelso.Wrap(problem.Internal, err, "stored notice")
		}
		v.Kept = &k
		k.Kept = v.kept()
	}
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
		if v, err = entryView(con, rows); err != nil {
			return err
		}
		act, found, err := activeRow(ctx, q, p.Workspace)
		if err != nil || !found {
			return err
		}
		base, err := s.compiled(act)
		if err != nil {
			return err
		}
		cons, err := s.personalConnections(ctx, q, p.Workspace)
		v.reached(base.doc, cons, con)
		return err
	})
	return v, err
}

// reached fills in what holds on personal connection con of cons under doc: the reach, and whether a rule holds sensitive text
// back. Nothing when con isn't among them.
func (v *PersonalPolicyView) reached(doc *Document, cons []PersonalConnection, con core.ConnectionID) {
	i := slices.IndexFunc(cons, func(c PersonalConnection) bool { return c.ID == con })
	if i < 0 {
		return
	}
	merged := mergePersonal(doc, cons[i:i+1])
	v.Reach = documentPermissions(merged).reach(cons[i].key())
	v.SensitiveHeldByRule = heldByRule(merged, cons[i].ref())
}

// errPersonalStepUp is SetPersonalPolicy's signal that the entry widens and the step-up wasn't verified yet.
var errPersonalStepUp = errors.New("policy: the owner's widening needs a step-up")

// personalEdit is an owner's change of their entry: from the entry as it is under the lock to the new one.
type personalEdit struct {
	of     func(cur PersonalEntry) *PersonalEntry
	follow bool // the marked rules and the notice go (FollowWorkspace)
}

// replaceEntry is the edit that puts src ({shortcut, rules}) in place of the entry.
func replaceEntry(src []byte) (personalEdit, error) {
	e, err := ParsePersonalEntry(src)
	if err != nil {
		return personalEdit{}, invalid(err)
	}
	return personalEdit{of: func(cur PersonalEntry) *PersonalEntry { return ownKept(e, cur) }}, nil
}

// followEdit drops what the connection keeps since somebody else loosened the workspace.
var followEdit = personalEdit{follow: true, of: func(cur PersonalEntry) *PersonalEntry {
	cur.Rules = slices.DeleteFunc(slices.Clone(cur.Rules), isKept)
	return &cur
}}

// SetPersonalPolicy replaces the owner's entry of personal connection con (its id or label; src: {shortcut,
// rules}), by its owner only. An entry that widens what the connection lets through (against the effective policy
// now) needs stepUp, called before the change, which returns the context the change applies in (holding what the
// step-up showed, core.ShownMatches); nil refuses it with step_up_required. ifMatch, when set, must be the
// entry's ETag. The change is returned as a policy.Change: its PersonalWidening names con when it widens (under
// floor_passkey a floor action).
func (s *Store) SetPersonalPolicy(ctx context.Context, p core.Principal, con core.ConnectionID, src []byte, ifMatch string,
	stepUp func(context.Context) (context.Context, error)) (PersonalPolicyView, Change, error) {
	edit, err := replaceEntry(src)
	if err != nil {
		return PersonalPolicyView{}, Change{}, err
	}
	return s.editPersonal(ctx, p, con, edit, ifMatch, stepUp)
}

// FollowWorkspace lets personal connection con (its id or label) follow the workspace again: the marked rules and the
// notice go, by its owner only, with their step-up as in SetPersonalPolicy when that loosens something. Everything the
// owner set themselves stays.
func (s *Store) FollowWorkspace(ctx context.Context, p core.Principal, con core.ConnectionID,
	stepUp func(context.Context) (context.Context, error)) (PersonalPolicyView, error) {
	v, _, err := s.editPersonal(ctx, p, con, followEdit, "", stepUp)
	return v, err
}

func (s *Store) editPersonal(ctx context.Context, p core.Principal, con core.ConnectionID, edit personalEdit, ifMatch string,
	stepUp func(context.Context) (context.Context, error)) (PersonalPolicyView, Change, error) {
	con, err := s.connectionID(ctx, p.Workspace, con)
	if err != nil {
		return PersonalPolicyView{}, Change{}, err
	}
	ix, err := s.opIndex(ctx, p.Workspace)
	if err != nil {
		return PersonalPolicyView{}, Change{}, err
	}
	stepped := false
	for {
		v, ch, err := s.setPersonal(ctx, p, con, edit, ifMatch, stepped, false, ix)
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

// errPersonalPreview ends setPersonal's transaction once the change is judged, for its step-up's details.
var errPersonalPreview = errors.New("policy: personal entry previewed")

// PersonalStepUpDetails lists what PUT /v1/connections/{connection}/policy with body (src as SetPersonalPolicy takes
// it) over the entry ifMatch names would widen, as SetPersonalPolicy judges it, in plain lines for the step-up screen;
// nothing is changed. A change that widens nothing lists nothing.
func (s *Store) PersonalStepUpDetails(ctx context.Context, p core.Principal, con core.ConnectionID, src []byte, ifMatch string) ([]string, error) {
	edit, err := replaceEntry(src)
	if err != nil {
		return nil, err
	}
	return s.previewPersonal(ctx, p, con, edit, ifMatch)
}

// FollowStepUpDetails is PersonalStepUpDetails for FollowWorkspace.
func (s *Store) FollowStepUpDetails(ctx context.Context, p core.Principal, con core.ConnectionID) ([]string, error) {
	return s.previewPersonal(ctx, p, con, followEdit, "")
}

func (s *Store) previewPersonal(ctx context.Context, p core.Principal, con core.ConnectionID, edit personalEdit, ifMatch string) ([]string, error) {
	con, err := s.connectionID(ctx, p.Workspace, con)
	if err != nil {
		return nil, err
	}
	ix, err := s.opIndex(ctx, p.Workspace)
	if err != nil {
		return nil, err
	}
	_, ch, err := s.setPersonal(ctx, p, con, edit, ifMatch, false, true, ix)
	if err != nil && !errors.Is(err, errPersonalPreview) {
		return nil, err
	}
	return looseningLines(ch.Reasons), nil
}

// entrySummary is an owner's entry as connection.policy_changed names it: the settings and the rules' ids.
func entrySummary(e PersonalEntry) map[string]any {
	ids := make([]string, 0, len(e.Rules))
	for _, r := range e.Rules {
		ids = append(ids, r.ID)
	}
	out := map[string]any{"shortcut": e.Shortcut, "rules": ids}
	for k, v := range map[string]string{"marked": e.Marked, "unknown": e.Unknown, "tool_definitions": e.ToolDefinitions, "sensitive": e.Sensitive} {
		if v != "" {
			out[k] = v
		}
	}
	return out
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

func (s *Store) setPersonal(ctx context.Context, p core.Principal, con core.ConnectionID, edit personalEdit,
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
		entry := edit.of(cur.Entry)
		canon, err := entry.Canonical()
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if edit.follow && cur.Kept == nil && len(entry.Rules) == len(cur.Entry.Rules) {
			v = cur
			return nil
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
		cons, err := s.personalConnections(ctx, q, p.Workspace)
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
		if edit.follow && len(reasons) > 0 {
			reasons = cur.kept() // in the words the owner sees, not by the rules' ids
		}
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
		// The notice stays while the entry keeps something.
		var notice []byte
		if cur.Kept != nil && slices.ContainsFunc(entry.Rules, isKept) {
			notice = rows[0].Notice
		}
		row, err := q.PersonalPolicyUpsert(ctx, store.PersonalPolicyUpsertParams{WorkspaceID: string(p.Workspace),
			ConnectionID: string(con), Document: canon, Notice: notice, UpdatedBy: string(p.ID), UpdatedAt: s.clock.Now().UTC()})
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if v, err = entryView(con, []store.ConnectionPolicy{row}); err != nil {
			return err
		}
		v.reached(base.doc, []PersonalConnection{after}, con)
		event := audit.EventConnectionPolicyChanged
		if edit.follow {
			event = audit.EventConnectionFollowsWorkspace
		}
		return s.appendAudit(ctx, q, p.Workspace, event, p.ID, map[string]any{
			"connection": string(con), "version": v.Version, "widening": ch.Widening, "widening_reasons": ch.Reasons,
			"step_up": stepped, "before": entrySummary(cur.Entry), "after": entrySummary(*entry),
		})
	})
	return v, ch, err
}
