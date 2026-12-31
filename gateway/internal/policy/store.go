package policy

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// TxRunner runs fn in one transaction with the workspace set for row-level security: store.WithWorkspace.
type TxRunner func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// Store is the database-backed core.PolicyStore and the engine's Source. It caches compiled policies: versions by
// workspace and hash (they are immutable), the active policy per workspace until Invalidate or MaxAge.
type Store struct {
	tx       TxRunner
	clock    core.Clock
	audit    core.AuditLog     // optional: config entries for created and activated versions
	replay   ReplaySource      // optional: recent decisions for Test
	opts     []Option          // compile options (target canonicalisers)
	ownLocks map[string][]Lock // the locks each connector suggests (UseConnectorLocks)
	log      *slog.Logger
	opCats   OpCategoriesFunc    // optional: the ops' categories now, for judging overrides (UseOpCategories)
	gate     core.ActivationGate // optional (StoreConfig.Gate)

	// MaxAge bounds how long a cached active policy is used without asking the database again. Gateways also call
	// Invalidate on the kelso_policy NOTIFY channel; MaxAge covers a missed notification. Default 5 s.
	MaxAge time.Duration

	mu       sync.Mutex
	active   map[core.WorkspaceID]cachedActive
	gen      map[core.WorkspaceID]uint64 // bumped by Invalidate; a load that raced with it is not cached
	changing map[core.WorkspaceID]int    // activations in flight in this process: the cache is bypassed meanwhile
	versions map[versionKey]*Policy
	eff      map[effKey]effCached // effective policies: a version with the owners' entries applied (personal_store.go)
}

// versionKey keys the compiled-version cache. The workspace is part of the key: a hit must never serve another
// workspace's version, which the database (row-level security) would have refused.
type versionKey struct {
	wsp  core.WorkspaceID
	hash [32]byte
}

type cachedActive struct {
	p  *Policy
	at time.Time
}

const maxCachedVersions = 256

var (
	_ core.PolicyStore = (*Store)(nil)
	_ Source           = (*Store)(nil)
)

// StoreConfig configures NewStore.
type StoreConfig struct {
	WithWorkspace TxRunner      // required: store.WithWorkspace
	Clock         core.Clock    // required
	Audit         core.AuditLog // optional
	Replay        ReplaySource  // optional; Test replays nothing without it
	// Targets canonicalises rule target values on save and load (optional; the gateway passes every connector).
	Targets *TargetCanon
	// FieldMaps checks data rule paths and scopes against the connectors' field maps on save, and gives the content
	// fixtures of Test their field maps (optional; see FieldMapIndex and UseFieldMaps).
	FieldMaps *FieldMapIndex
	// Log gets the save-time checks a stored version no longer passes (optional; default slog.Default()).
	Log *slog.Logger
	// Gate is asked before an activation (the two-person rule); nil goes ahead.
	Gate core.ActivationGate
}

// NewStore returns a policy store.
func NewStore(c StoreConfig) *Store {
	if c.Log == nil {
		c.Log = slog.Default()
	}
	s := &Store{log: c.Log, gate: c.Gate,
		clock: c.Clock, audit: c.Audit, replay: c.Replay, MaxAge: 5 * time.Second,
		opts:   []Option{WithTargetCanon(c.Targets), WithFieldMaps(c.FieldMaps)},
		active: map[core.WorkspaceID]cachedActive{}, gen: map[core.WorkspaceID]uint64{}, changing: map[core.WorkspaceID]int{},
		versions: map[versionKey]*Policy{}, eff: map[effKey]effCached{},
	}
	s.tx = s.recordingRefusals(c.WithWorkspace)
	return s
}

// eventActivationRefused is the config entry of an activation refused by activationChecks.
const eventActivationRefused = "policy.activation_refused"

// refusal is a refused change's error as it leaves the transaction: the transaction rolls back, and the store records
// the refusal in a transaction of its own (recordingRefusals).
type refusal struct {
	err    error
	event  string
	by     core.PrincipalID
	fields map[string]any
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

// recordingRefusals wraps tx: when fn ends with a refusal, its audit entry is appended after the rollback and the
// caller gets the refusal's own error. An entry that can't be written is logged; the refusal stands.
func (s *Store) recordingRefusals(tx TxRunner) TxRunner {
	if tx == nil {
		return nil
	}
	return func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		err := tx(ctx, wsp, fn)
		var r *refusal
		if !errors.As(err, &r) {
			return err
		}
		return s.record(ctx, tx, wsp, r)
	}
}

// record appends r's audit entry in a transaction of its own, also when the caller has gone, and returns r's error.
func (s *Store) record(ctx context.Context, tx TxRunner, wsp core.WorkspaceID, r *refusal) error {
	if aerr := audit.Refused(ctx, wsp, core.AuditAdmin, func(ctx context.Context) error {
		return tx(ctx, wsp, func(q *store.Queries) error { return s.appendAudit(ctx, q, wsp, r.event, r.by, r.fields) })
	}); aerr != nil {
		s.log.Warn("policy: recording a refusal", "workspace", wsp, "event", r.event, "err", aerr)
	}
	return r.err
}

// UseFieldMaps sets StoreConfig.FieldMaps on a store that is not in use yet (the gateway builds the index from its
// registry after the store).
func (s *Store) UseFieldMaps(ix *FieldMapIndex) {
	s.opts = append(s.opts, WithFieldMaps(ix))
}

// UseCovers makes the policies of a store that is not in use yet follow the ops' covers (the gateway builds the index
// from its registry). Give NewEngine the same index.
func (s *Store) UseCovers(ix *CoverIndex) {
	s.opts = append(s.opts, WithCovers(ix))
}

// Invalidate drops the cached active policy of a workspace (call it on NOTIFY kelso_policy, payload = workspace id).
func (s *Store) Invalidate(wsp core.WorkspaceID) {
	s.mu.Lock()
	delete(s.active, wsp)
	s.gen[wsp]++
	s.mu.Unlock()
}

// ActivePolicy implements Source: the workspace's active compiled policy.
func (s *Store) ActivePolicy(ctx context.Context, wsp core.WorkspaceID) (*Policy, error) {
	s.mu.Lock()
	c, ok := s.active[wsp]
	ok = ok && s.changing[wsp] == 0
	s.mu.Unlock()
	if now := s.clock.Now(); ok && now.Sub(c.at) < s.MaxAge && !now.Before(c.at) {
		return c.p, nil
	}
	return s.LatestPolicy(ctx, wsp)
}

// LatestPolicy implements Source. What it reads is cached for ActivePolicy.
func (s *Store) LatestPolicy(ctx context.Context, wsp core.WorkspaceID) (*Policy, error) {
	s.mu.Lock()
	gen := s.gen[wsp]
	s.mu.Unlock()
	now := s.clock.Now()
	var p *Policy
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		// The version that was active with the entries, not the one active a moment earlier or later. Versions never change.
		entries, err := s.personalEntries(ctx, q, wsp)
		if err != nil {
			return err
		}
		if entries.active == "" {
			return kelso.New(problem.NotFound, "no active policy")
		}
		row, err := versionRow(ctx, q, wsp, entries.active)
		if err != nil {
			return err
		}
		if p, err = s.compiled(row); err != nil {
			return err
		}
		p, err = s.effective(ctx, q, wsp, p, entries) // the owners' entries, the confirmation method (personal_store.go)
		return err
	})
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	// An Invalidate during the load may mean p is already stale: use it for this call, but don't cache it.
	if s.gen[wsp] == gen && s.changing[wsp] == 0 {
		s.active[wsp] = cachedActive{p: p, at: now}
	}
	s.mu.Unlock()
	return p, nil
}

// PolicyByHash implements Source: a version by its hash, with what the workspace adds to it now (effective).
func (s *Store) PolicyByHash(ctx context.Context, wsp core.WorkspaceID, h [32]byte) (*Policy, error) {
	s.mu.Lock()
	p, ok := s.versions[versionKey{wsp, h}]
	s.mu.Unlock()
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		if !ok {
			rows, err := q.PolicyVersionByHash(ctx, string(wsp), h[:])
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			if len(rows) == 0 {
				return kelso.New(problem.NotFound, "no such policy version")
			}
			if p, err = s.compiled(rows[0]); err != nil {
				return err
			}
		}
		entries, err := s.personalEntries(ctx, q, wsp)
		if err != nil {
			return err
		}
		p, err = s.effective(ctx, q, wsp, p, entries)
		return err
	})
	return p, err
}

// compiled parses a stored version, checks its hash and caches the result under the row's workspace. Rows come only
// from workspace-scoped reads. A stored document whose hash does not match is refused: the check catches corruption,
// not a deliberate edit (the hash is unkeyed and stored in the same row; the table's grants are what prevent
// edits). The engine then denies.
func (s *Store) compiled(row store.PolicyVersion) (*Policy, error) {
	var h [32]byte
	if len(row.Hash) != len(h) {
		return nil, kelso.New(problem.Internal, "")
	}
	copy(h[:], row.Hash)
	key := versionKey{core.WorkspaceID(row.WorkspaceID), h}
	s.mu.Lock()
	p, ok := s.versions[key]
	s.mu.Unlock()
	if ok {
		return p, nil
	}
	p, err := parseStored(row.Document, h, s.loading(core.WorkspaceID(row.WorkspaceID), int(row.Version))...)
	if errors.Is(err, errPredatesPermissions) {
		return nil, kelso.Wrap(problem.Internal, err, predatesPermissionsDetail)
	}
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	s.mu.Lock()
	if len(s.versions) >= maxCachedVersions {
		clear(s.versions)
	}
	s.versions[key] = p
	s.mu.Unlock()
	return p, nil
}

// loading returns the compile options for a version that is already stored: a save-time check it fails is logged
// (an upgrade may have changed a canonicaliser), and the version still loads. version 0 is a generated one.
func (s *Store) loading(wsp core.WorkspaceID, version int) []Option {
	return append(slices.Clone(s.opts), loading(func(err error) {
		s.log.Warn("policy: a stored version fails a check a save would refuse; edit the rule",
			"workspace", string(wsp), "version", version, "error", err.Error())
	}))
}

func activeRow(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (store.PolicyVersion, bool, error) {
	idRows, err := q.PolicyActiveVersionID(ctx, string(wsp))
	if err != nil {
		return store.PolicyVersion{}, false, kelso.Wrap(problem.Internal, err, "")
	}
	if len(idRows) == 0 {
		return store.PolicyVersion{}, false, nil
	}
	row, err := versionRow(ctx, q, wsp, idRows[0])
	return row, err == nil, err
}

func versionRow(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id string) (store.PolicyVersion, error) {
	rows, err := q.PolicyVersionByID(ctx, string(wsp), id)
	if err != nil {
		return store.PolicyVersion{}, kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) == 0 {
		return store.PolicyVersion{}, kelso.New(problem.Internal, "")
	}
	return rows[0], nil
}

// view converts a row to the API view; active is the active row (nil when none) for the active and widening flags.
// ix is the workspace's op index (opIndex).
func (s *Store) view(row store.PolicyVersion, active *store.PolicyVersion, ix OpIndex) (core.PolicyVersion, error) {
	v := core.PolicyVersion{
		Version: int(row.Version), Author: core.PrincipalID(row.AuthorID), CreatedAt: row.CreatedAt.UTC(),
		Source: row.Source, Document: row.Document, ETag: etag(row.Hash),
	}
	copy(v.Hash[:], row.Hash)
	next, err := s.compiled(row)
	if err != nil {
		return v, err
	}
	v.Warnings = next.Warnings()
	if active != nil && active.ID == row.ID {
		v.Active = true
		return v, nil
	}
	var prev *Document
	if active != nil {
		p, err := s.compiled(*active)
		if err != nil {
			return v, err
		}
		prev = p.Document()
	}
	v.WideningReasons = wideningReasons(prev, next.Document(), ix)
	v.Widening = len(v.WideningReasons) > 0
	return v, nil
}

func etag(h []byte) string { return `"` + hex.EncodeToString(h) + `"` }

// activeIs reports whether ifMatch names the active version row, or says that there is none while none was found.
func activeIs(row store.PolicyVersion, found bool, ifMatch string) bool {
	if !found {
		return ifMatch == core.NoPolicyETag
	}
	return subtle.ConstantTimeCompare([]byte(etag(row.Hash)), []byte(ifMatch)) == 1
}

// List implements core.PolicyStore.
func (s *Store) List(ctx context.Context, wsp core.WorkspaceID, limit int, cursor string) (core.PolicyVersionPage, error) {
	limit = min(max(limit, 1), 100)
	before := int64(1) << 31
	if cursor != "" {
		n, err := strconv.ParseInt(strings.TrimPrefix(cursor, "v"), 10, 32)
		if err != nil || n < 1 || !strings.HasPrefix(cursor, "v") {
			return core.PolicyVersionPage{}, kelso.New(problem.CursorInvalid, "cursor")
		}
		before = n
	}
	page := core.PolicyVersionPage{Items: []core.PolicyVersion{}}
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return page, err
	}
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.PolicyListVersions(ctx, string(wsp), int32(min(before, 1<<31-1)), int32(limit)) //nolint:gosec // bounded above
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		act, found, err := activeRow(ctx, q, wsp)
		if err != nil {
			return err
		}
		var ap *store.PolicyVersion
		if found {
			ap = &act
		}
		for _, r := range rows {
			v, err := s.view(r, ap, ix)
			if err != nil {
				return err
			}
			page.Items = append(page.Items, v)
		}
		if len(rows) == limit && rows[len(rows)-1].Version > 1 {
			page.Next = "v" + strconv.Itoa(int(rows[len(rows)-1].Version))
		}
		return nil
	})
	return page, err
}

// Get implements core.PolicyStore.
func (s *Store) Get(ctx context.Context, wsp core.WorkspaceID, version int) (core.PolicyVersion, error) {
	var v core.PolicyVersion
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return v, err
	}
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		row, err := byNumber(ctx, q, wsp, version)
		if err != nil {
			return err
		}
		act, found, err := activeRow(ctx, q, wsp)
		if err != nil {
			return err
		}
		var ap *store.PolicyVersion
		if found {
			ap = &act
		}
		if v, err = s.view(row, ap, ix); err != nil {
			return err
		}
		if ap != nil && !v.Active {
			prev, err := s.compiled(act)
			if err != nil {
				return err
			}
			next, err := s.compiled(row)
			if err != nil {
				return err
			}
			extra, err := s.personalEffect(ctx, q, wsp, prev.Document(), next.Document(), ix)
			if err != nil {
				return err
			}
			v.WideningReasons, v.KeepsSettings = extra.reasonsFor(v.WideningReasons), extra.keeps
			if len(extra.refused) > 0 {
				v.PersonalRefusal = &core.PersonalRefusal{Reasons: extra.refused, TrustShared: onlyConnectorTrust(extra.refused)}
			}
			v.Widening = len(v.WideningReasons) > 0
		}
		return s.lintVersion(ctx, q, wsp, row, &v)
	})
	return v, err
}

func byNumber(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, version int) (store.PolicyVersion, error) {
	if version < 1 || version > 1<<31-1 {
		return store.PolicyVersion{}, kelso.New(problem.NotFound, "policy version")
	}
	rows, err := q.PolicyVersionByNumber(ctx, string(wsp), int32(version))
	if err != nil {
		return store.PolicyVersion{}, kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) == 0 {
		return store.PolicyVersion{}, kelso.New(problem.NotFound, "policy version")
	}
	return rows[0], nil
}

// Active implements core.PolicyStore.
func (s *Store) Active(ctx context.Context, wsp core.WorkspaceID) (core.PolicyVersion, error) {
	var v core.PolicyVersion
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return v, err
	}
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		row, found, err := activeRow(ctx, q, wsp)
		if err != nil {
			return err
		}
		if !found {
			return kelso.New(problem.NotFound, "no active policy")
		}
		if v, err = s.view(row, &row, ix); err != nil {
			return err
		}
		return s.lintVersion(ctx, q, wsp, row, &v)
	})
	return v, err
}

// Create implements core.PolicyStore.
func (s *Store) Create(ctx context.Context, wsp core.WorkspaceID, author core.PrincipalID, source string) (core.PolicyVersion, error) {
	doc, p, err := parse([]byte(source), s.opts...)
	if err != nil {
		return core.PolicyVersion{}, invalid(err)
	}
	v, err := s.insert(ctx, wsp, author, false, "policy.created", func(*Document) (*Document, *Policy, string, bool, error) {
		return doc, p, source, false, nil
	})
	if err != nil {
		return v, err
	}
	v.Lint, v.LintOmitted, err = s.lint(ctx, wsp, doc, source)
	return v, err
}

// invalid turns a parse error into invalid_input with its safe message.
func invalid(err error) error {
	var pe *ParseError
	if errors.As(err, &pe) {
		return kelso.Wrap(problem.InvalidInput, err, pe.Error())
	}
	return kelso.Wrap(problem.InvalidInput, err, "policy: invalid document")
}

// insert stores a version (or returns the identical existing one), optionally activates it, and appends the audit
// entries, in one transaction. build derives the document under the workspace's policy lock from the active one (nil
// when there is none); skip reports that nothing needs to change.
func (s *Store) insert(ctx context.Context, wsp core.WorkspaceID, author core.PrincipalID, activate bool, event string,
	build func(prev *Document) (doc *Document, p *Policy, source string, skip bool, err error)) (core.PolicyVersion, error) {
	return s.insertWith(ctx, wsp, author, activate, event, insertOpts{}, build)
}

// insertOpts: within runs in the same transaction after the version is stored and activated (or found unchanged),
// so a change elsewhere in the database commits with it or not at all; relabel says the new document is the active
// one with a connection's label renamed, which neither widens nor narrows (it is stored and activated as not
// widening, whatever the label-keyed diff would say).
// ifMatch, when not empty, must equal the active version's ETag (conflict otherwise), checked under the lock.
// fromDefaults builds a first version on the defaults, and judges what it widens against them: the settings a
// workspace without a version shows. Without it a first version is built on nothing and counts as a widening.
// ensured is the label of the personal connection EnsureConnection gives its entry, which its own check covers.
// gateBase, when it returns a document, is what the activation gate judges the new one against in place of the active
// one (a new connection: the document with it under the workspace's permission settings, which the gate doesn't count
// as a widening); the stored widening flag and the audit still compare with the active version. probe ends a change
// the gate would hold with errGateHolds, storing and holding nothing.
type insertOpts struct {
	within       func(q *store.Queries, v core.PolicyVersion) error
	relabel      bool
	ifMatch      string
	fromDefaults bool
	ensured      string
	gateBase     func() *Document
	probe        bool
}

// errGateHolds ends a probing insert (insertOpts.probe) that the activation gate would hold.
var errGateHolds = errors.New("policy: the activation gate would hold the change")

func (s *Store) insertWith(ctx context.Context, wsp core.WorkspaceID, author core.PrincipalID, activate bool, event string,
	o insertOpts, build func(prev *Document) (doc *Document, p *Policy, source string, skip bool, err error)) (core.PolicyVersion, error) {
	now := s.clock.Now().UTC()
	if activate {
		// While the activation commits, this process reads the active policy from the database on every call: a
		// cached one would otherwise be served between the commit and the Invalidate, next to connection rows (a
		// rename) the commit already changed. Such a mismatch fails closed (hard.no_connection_policy); this keeps
		// it from happening in this process. Other gateways hear of the version on NOTIFY kelso_policy.
		s.beginChange(wsp)
		defer s.endChange(wsp)
	}
	var v core.PolicyVersion
	var held *heldChange
	var from string
	var written bool
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return v, err
	}
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.PolicyLock(ctx, string(wsp)); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		act, found, err := activeRow(ctx, q, wsp)
		if err != nil {
			return err
		}
		if o.ifMatch != "" && !activeIs(act, found, o.ifMatch) {
			return kelso.New(problem.Conflict, "If-Match does not match the active policy version")
		}
		var ap *store.PolicyVersion
		var prev *Document
		if found {
			ap, from = &act, etag(act.Hash)
			pp, err := s.compiled(act)
			if err != nil {
				return err
			}
			prev = pp.Document()
		} else if o.fromDefaults {
			if prev, err = cloneDocument(nil); err != nil {
				return err
			}
		}
		doc, p, source, skip, err := build(prev)
		if err != nil {
			return err
		}
		if skip {
			if v, err = s.view(act, ap, ix); err != nil || o.within == nil {
				return err
			}
			return o.within(q, v)
		}
		widenBase := prev
		if o.relabel {
			widenBase = doc
		}
		h := p.Hash()
		existing, err := q.PolicyVersionByHash(ctx, string(wsp), h[:])
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		var row store.PolicyVersion
		if len(existing) > 0 {
			row = existing[0]
		} else {
			canon, err := doc.Canonical()
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			next, err := q.PolicyNextVersion(ctx, string(wsp))
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			row, err = q.PolicyInsertVersion(ctx, store.PolicyInsertVersionParams{
				WorkspaceID: string(wsp), ID: ids.New(ids.PrefixPolicyVersion), Version: next, Hash: h[:],
				Document: canon, Source: source, AuthorID: string(author), Widening: len(wideningReasons(widenBase, doc, ix)) > 0,
				CreatedAt: now, Format: formatCurrent,
			})
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			if err := s.appendAudit(ctx, q, wsp, event, author, map[string]any{
				"version": row.Version, "hash": hex.EncodeToString(h[:]), "widening": row.Widening,
			}); err != nil {
				return err
			}
		}
		if activate && (ap == nil || ap.ID != row.ID) && s.gate != nil {
			// The gate is asked here too: a version stored and activated in one step is an activation. The activation's
			// own checks come first, as in Activate. Held, the version stays stored and inactive, for the approved
			// activation to activate, and nothing that commits with the activation (within) runs.
			checked, _, err := s.activationChecks(ctx, q, wsp, widenBase, doc, ix, int(row.Version), author, o.ensured)
			if err != nil {
				return err
			}
			gateBase := widenBase
			if o.gateBase != nil {
				if b := o.gateBase(); b != nil {
					gateBase = b
				}
			}
			reasons := wideningReasons(gateBase, doc, ix)
			held, err = s.gated(ctx, q, wsp, author, Change{Widening: len(reasons) > 0, Reasons: reasons, Version: int(row.Version),
				OwnerWidening: checked.OwnerWidening}, ap)
			if err != nil {
				return err
			}
			if held != nil && o.probe {
				held = nil
				return errGateHolds
			}
			if held != nil {
				v, err = s.view(row, ap, ix)
				return err
			}
		}
		var keeps []string
		if activate && (ap == nil || ap.ID != row.ID) {
			if keeps, err = s.setActive(ctx, q, wsp, row, ap, widenBase, doc, ix, author, now, o.ensured); err != nil {
				return err
			}
			ap, written = &row, true
		}
		if v, err = s.view(row, ap, ix); err != nil {
			return err
		}
		if v.KeepsSettings = keeps; o.within == nil {
			return nil
		}
		return o.within(q, v)
	})
	if err == nil && written {
		core.PolicyWritten(ctx, from, v)
	}
	if err == nil && held != nil {
		err = s.hold(ctx, wsp, held)
	}
	return v, err
}

// heldChange is an activation the gate held: what Hold is asked once the activation's transaction has ended.
type heldChange struct {
	p  core.Principal
	ch Change
}

// gated asks the gate (if any) about activating ch.Version over the active row act (nil when there is none), inside
// the activation's transaction q: nil goes ahead. The gate gets the request's principal when it is the activating
// one (a held activation names its requester), and the active version's ETag (the approved activation runs
// against it).
func (s *Store) gated(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, by core.PrincipalID, ch Change,
	act *store.PolicyVersion) (*heldChange, error) {
	if s.gate == nil {
		return nil, nil
	}
	p, ok := core.PrincipalFrom(ctx)
	if !ok || p.ID != by || p.Workspace != wsp {
		p = core.Principal{Workspace: wsp, ID: by}
	}
	if act != nil {
		ch.ActiveETag = etag(act.Hash)
	}
	hold, err := s.gate.Check(ctx, q, p, wsp, ch)
	if err != nil || !hold {
		return nil, err
	}
	return &heldChange{p: p, ch: ch}, nil
}

// hold holds h once its transaction has ended and returns the core.HeldError the caller answers.
func (s *Store) hold(ctx context.Context, wsp core.WorkspaceID, h *heldChange) error {
	a, err := s.gate.Hold(ctx, h.p, wsp, h.ch)
	if err != nil {
		return err
	}
	return &core.HeldError{Approval: a}
}

// beginChange and endChange bracket an activation in this process: the cached active policy is dropped at both ends,
// and ActivePolicy neither serves nor stores one in between.
func (s *Store) beginChange(wsp core.WorkspaceID) {
	s.mu.Lock()
	s.changing[wsp]++
	delete(s.active, wsp)
	s.gen[wsp]++
	s.mu.Unlock()
}

func (s *Store) endChange(wsp core.WorkspaceID) {
	s.mu.Lock()
	if s.changing[wsp]--; s.changing[wsp] <= 0 {
		delete(s.changing, wsp)
	}
	delete(s.active, wsp)
	s.gen[wsp]++
	s.mu.Unlock()
}

func (s *Store) setActive(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, row store.PolicyVersion,
	prevRow *store.PolicyVersion, prev, next *Document, ix OpIndex, by core.PrincipalID, now time.Time, ensured string) (keeps []string, err error) {
	// Setup mode never activates a trust change, a tier-2 classification or the protection against steering
	// turned off (30 Never in setup): every activation, a permission change's included, passes here.
	if via, ok := core.AdminViaFrom(ctx); ok && via.SetupMode != "" {
		if r := SetupExcludedReasons(prev, next); len(r) > 0 {
			return nil, kelso.New(problem.ChangeSetNotAllowed, "not in setup mode, only in a change set the owner confirms: "+strings.Join(r, "; "))
		}
	}
	// No activation widens a personal connection but by its owner with their confirmation (any other keeps its
	// settings), nor, in the upstream confirmation method, adds top_direct (personal_store.go), whatever path it takes.
	change, others, err := s.activationChecks(ctx, q, wsp, prev, next, ix, int(row.Version), by, ensured)
	if err != nil {
		return nil, err
	}
	if err := q.PolicySetActive(ctx, string(wsp), row.ID, string(by), now); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	previous := int32(0)
	if prevRow != nil {
		previous = prevRow.Version
	}
	via, _ := core.AdminViaFrom(ctx)
	if err := q.SetupModeLogPolicy(ctx, store.SetupModeLogPolicyParams{WorkspaceID: string(wsp), Version: row.Version,
		Previous: previous, By: string(by), At: now, Mode: via.SetupMode}); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if keeps, err = s.keepForOthers(ctx, q, wsp, next, others, by, now); err != nil {
		return nil, err
	}
	reasons := wideningReasons(prev, next, ix)
	fields := map[string]any{
		"version": row.Version, "hash": hex.EncodeToString(row.Hash), "widening": len(reasons) > 0,
		"widening_reasons": reasons,
	}
	if prevRow != nil {
		fields["previous_version"] = prevRow.Version
	}
	if id, ok := core.ApprovedFrom(ctx); ok {
		fields["approval"] = string(id) // an activation a second owner or admin approved
	}
	if len(change.OwnerWidening) > 0 {
		// The owner's personal connections it widens with their own confirmation (personal_store.go).
		ids := make([]string, len(change.OwnerWidening))
		for i, id := range change.OwnerWidening {
			ids[i] = string(id)
		}
		fields["owner_widened"] = ids
	}
	if len(keeps) > 0 { // each also has its own entry (connection.settings_kept)
		var ids []string
		for _, o := range others {
			if len(o.keep) > 0 {
				ids = append(ids, string(o.con.ID))
			}
		}
		fields["personal_kept"] = ids
	}
	// The floor relaxation is an audit entry (07 Floor): name every op a top token may now call directly.
	if added := topDirectAdded(prev, next); len(added) > 0 {
		fields["top_direct_added"] = added
	}
	return keeps, s.appendAudit(ctx, q, wsp, "policy.activated", by, fields)
}

// topDirectAdded lists "<label>:<op>" for every top_direct op next has and prev does not.
func topDirectAdded(prev, next *Document) []string {
	var out []string
	for label, cp := range next.Connections {
		var old List
		if prev != nil {
			old = prev.Connections[label].TopDirect
		}
		for _, op := range cp.TopDirect {
			if !containsStr(old, op) {
				out = append(out, label+":"+op)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *Store) appendAudit(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, event string, by core.PrincipalID, fields map[string]any) error {
	if s.audit == nil {
		return nil
	}
	f := maps.Clone(fields)
	f["actor"] = string(by)
	err := s.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditConfig, Event: event, Time: s.clock.Now().UTC(), Fields: f})
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

// Activate implements core.PolicyStore.
func (s *Store) Activate(ctx context.Context, wsp core.WorkspaceID, version int, by core.PrincipalID, ifMatch string, stepUp bool) (core.PolicyVersion, error) {
	now := s.clock.Now().UTC()
	var v core.PolicyVersion
	var held *heldChange
	var from string
	var written bool
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return v, err
	}
	expected := core.PolicyExpectedFrom(ctx)
	s.beginChange(wsp) // see insertWith
	defer s.endChange(wsp)
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.PolicyLock(ctx, string(wsp)); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		row, err := byNumber(ctx, q, wsp, version)
		if err != nil {
			return err
		}
		act, found, err := activeRow(ctx, q, wsp)
		if err != nil {
			return err
		}
		switch {
		case found && (ifMatch == core.NoActiveVersion || (ifMatch == "" && expected != nil && expected.ETag == "")):
			return kelso.New(problem.Conflict, "a policy version became active meanwhile: reload and try again")
		case ifMatch != "" && ifMatch != core.NoActiveVersion &&
			(!found || subtle.ConstantTimeCompare([]byte(etag(act.Hash)), []byte(ifMatch)) != 1):
			return kelso.New(problem.Conflict, "If-Match does not match the active policy version")
		}
		if found && act.ID == row.ID {
			v, err = s.view(row, &row, ix)
			return err
		}
		next, err := s.compiled(row)
		if err != nil {
			return err
		}
		// Activating (a rollback too) is an author's choice: it passes the save-time checks, which a version saved
		// before them, or before a canonicaliser changed, may not.
		if w := next.Warnings(); len(w) > 0 {
			return kelso.New(problem.InvalidInput, "version "+strconv.Itoa(version)+" fails a check a save would refuse; save a fixed version instead: "+strings.Join(w, "; "))
		}
		var prev *Document
		var ap *store.PolicyVersion
		if found {
			pp, err := s.compiled(act)
			if err != nil {
				return err
			}
			prev, ap, from = pp.Document(), &act, etag(act.Hash)
		}
		change, _, err := s.activationChecks(ctx, q, wsp, prev, next.Document(), ix, int(row.Version), by, "")
		if err != nil {
			return err
		}
		if change.Widening && !stepUp {
			return kelso.New(problem.StepUpRequired, "activating a widening policy version needs step-up")
		}
		// Without If-Match the active version may have moved since the step-up showed what this activation loosens
		// (ActivationStepUpDetails): it applies only as shown. With If-Match the version is bound.
		if ifMatch == "" {
			lines, err := s.activationLines(ctx, q, wsp, prev, next.Document(), ix)
			if err != nil {
				return err
			}
			if err := core.ShownMatches(ctx, lines); err != nil {
				return err
			}
		}
		change.Version = version
		if held, err = s.gated(ctx, q, wsp, by, change, ap); err != nil || held != nil {
			return err
		}
		keeps, err := s.setActive(ctx, q, wsp, row, ap, prev, next.Document(), ix, by, now, "")
		if err != nil {
			return err
		}
		v, err = s.view(row, &row, ix)
		v.KeepsSettings, written = keeps, true
		return err
	})
	if err == nil && written {
		core.PolicyWritten(ctx, from, v)
	}
	if err == nil && held != nil {
		return core.PolicyVersion{}, s.hold(ctx, wsp, held)
	}
	return v, err
}

// EnsureConnection implements core.PolicyStore. The new entry follows the workspace's permission settings unless
// shortcut names one for the connection, which is written out as its service entry. A personal connection's is
// checked against what was written ahead for its label (personal_store.go, ensurePersonal).
func (s *Store) EnsureConnection(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, shortcut string, locks []core.DefaultLock, by core.PrincipalID) (core.PolicyVersion, error) {
	key := entryKey(con)
	if !labelRe.MatchString(con.Label) || idLike(con.Label) {
		return core.PolicyVersion{}, kelso.New(problem.InvalidInput, "connection label")
	}
	if _, ok := ShortcutPermissions(shortcut); shortcut != "" && !ok {
		return core.PolicyVersion{}, kelso.New(problem.InvalidInput, "unknown shortcut")
	}
	var ix OpIndex
	if con.Scope == scopePersonal {
		var err error
		if ix, err = s.opIndex(ctx, wsp); err != nil {
			return core.PolicyVersion{}, err
		}
	}
	var base *Document
	o := insertOpts{gateBase: func() *Document { return base }, probe: s.gate != nil && shortcut != "" && con.Scope != scopePersonal}
	if con.Scope == scopePersonal {
		o.ensured = key
	}
	v, err := s.ensureConnection(ctx, wsp, con, shortcut, locks, by, ix, o, &base)
	if !errors.Is(err, errGateHolds) {
		return v, err
	}
	// The gate would hold the shortcut: the connection is added under the workspace's settings, and the shortcut set as
	// a second version, held.
	o.probe = false
	if v, err = s.ensureConnection(ctx, wsp, con, "", locks, by, ix, o, &base); err != nil || base == nil {
		return v, err // base is nil when the entry was there already (written meanwhile): it keeps its settings
	}
	_, err = s.insertWith(ctx, wsp, by, true, "policy.created", insertOpts{}, func(prev *Document) (*Document, *Policy, string, bool, error) {
		if prev == nil {
			return nil, nil, "", true, nil
		}
		doc, err := cloneDocument(prev)
		if err != nil {
			return nil, nil, "", false, err
		}
		if _, ok := doc.Connections[key]; !ok || servicesEntry(doc, key) != nil {
			return nil, nil, "", true, nil // removed, or given settings, meanwhile
		}
		if doc.Permissions == nil {
			doc.Permissions = defaultPermissions()
		}
		if doc.Permissions.Services == nil {
			doc.Permissions.Services = map[string]ServicePermissions{}
		}
		doc.Permissions.Services[key] = ServicePermissions{Shortcut: shortcut}
		return s.regenerated(wsp, doc)
	})
	var h *core.HeldError
	if errors.As(err, &h) {
		return v, nil
	}
	return v, err
}

// ensureConnection is EnsureConnection's one version: con's entry with shortcut and locks. *base is set to the
// document the activation gate judges it against (insertOpts.gateBase): with a new shared entry, the same document
// with the entry under the workspace's permission settings, so only a shortcut looser than them counts; with a
// personal connection's, the new document itself, as its entry is its owner's, checked against the creator's
// baseline (ensurePersonal) and never widened by the workspace's admins; nil otherwise (the active version).
func (s *Store) ensureConnection(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, shortcut string,
	locks []core.DefaultLock, by core.PrincipalID, ix OpIndex, o insertOpts, base **Document) (core.PolicyVersion, error) {
	key := entryKey(con)
	return s.insertWith(ctx, wsp, by, true, "policy.connection_added", o, func(prev *Document) (*Document, *Policy, string, bool, error) {
		*base = nil
		doc, changed, err := ensureDoc(prev, con, shortcut, locks)
		if err != nil {
			return nil, nil, "", false, err
		}
		if con.Scope == scopePersonal {
			if err := s.ensurePersonal(wsp, prev, doc, con, shortcut, locks, ix, by); err != nil {
				return nil, nil, "", false, err
			}
		}
		if !changed {
			return nil, nil, "", true, nil
		}
		ndoc, p, src, skip, err := s.regenerated(wsp, doc)
		if err != nil {
			return ndoc, p, src, skip, err
		}
		had := false
		if prev != nil {
			_, had = prev.Connections[key]
		}
		switch {
		case con.Scope == scopePersonal:
			*base = ndoc
		case !had:
			bdoc, _, err := ensureDoc(prev, con, "", locks)
			if err != nil {
				return nil, nil, "", false, err
			}
			if *base, _, _, _, err = s.regenerated(wsp, bdoc); err != nil {
				return nil, nil, "", false, err
			}
		}
		return ndoc, p, src, skip, nil
	})
}

// ensureDoc is prev with con's entry, its default locks and the shortcut as its service entry; changed says it
// differs from prev. A shared connection's entry written ahead keeps its own permission settings and only gains
// the locks. A personal connection's shortcut is written unless a service entry was written ahead, which
// ensurePersonal then keeps only when it is no looser.
func ensureDoc(prev *Document, con core.ConnectionRef, shortcut string, locks []core.DefaultLock) (*Document, bool, error) {
	key := entryKey(con)
	doc, err := cloneDocument(prev)
	if err != nil {
		return nil, false, err
	}
	// The connector's default locks become ordinary masking locks naming the connection: shown in the document,
	// removable like any other (a loosening), never applied from anywhere else. They are written for the new
	// connection even when the document already has its entry (written ahead of it), unless the document already
	// holds each of them: a label is taken once (a removed or former label stays reserved), so the only lock this
	// can bring back is one never written for this connection. A shared connection that lets sensitive text through gets
	// none (followSensitive); a personal one always does, as its owner decides (setAsideLocks).
	changed := false
	if _, ok := doc.Connections[key]; !ok {
		doc.Connections[key], changed = ConnectionPolicy{}, true
	} else if con.Scope != scopePersonal {
		shortcut = "" // the entry the document has keeps its permission settings
	}
	if shortcut != "" && servicesEntry(doc, key) == nil {
		// Written out when the version is regenerated (normalisePermissions).
		if doc.Permissions == nil {
			doc.Permissions = defaultPermissions()
		}
		if doc.Permissions.Services == nil {
			doc.Permissions.Services = map[string]ServicePermissions{}
		}
		doc.Permissions.Services[key], changed = ServicePermissions{Shortcut: shortcut}, true
	}
	if con.Scope == scopePersonal || !letsThrough(doc, key) {
		changed = addLocks(doc, key, locks) || changed
	}
	return doc, changed, nil
}

// letsThrough reports whether the connection with entry key lets sensitive text through in a document whose service entry may still be a
// shortcut's word.
func letsThrough(doc *Document, key string) bool {
	if svc := servicesEntry(doc, key); svc != nil && svc.Shortcut != "" && svc.Sensitive == "" {
		return shortcutReach(svc.Shortcut).Sensitive == SensitiveMark
	}
	return documentPermissions(doc).sensitive(key) == SensitiveMark
}

// regenerated is doc as a generated version: its canonical JSON (valid YAML) is the source. The rules are the
// active version's, which loads; an old one a save would now refuse is logged, not allowed to block adding a
// connection.
func (s *Store) regenerated(wsp core.WorkspaceID, doc *Document) (*Document, *Policy, string, bool, error) {
	ndoc, p, src, err := regenerate(doc, s.loading(wsp, 0)...)
	if err != nil {
		return nil, nil, "", false, kelso.Wrap(problem.Internal, err, "")
	}
	return ndoc, p, string(src), false, nil
}

// addLocks adds to doc's masking.locks each of locks, naming the connection key, that the document doesn't hold
// yet (a lock naming key with the same scope and every class of it); it reports whether it added any.
func addLocks(doc *Document, key string, locks []core.DefaultLock) bool {
	added := false
	for _, l := range locks {
		held := false
		if doc.Masking != nil {
			for _, x := range doc.Masking.Locks {
				if x.Connection == key && maps.Equal(x.Scope, l.Scope) && containsAll(x.NeverPass, l.NeverPass) {
					held = true
					break
				}
			}
		}
		if held {
			continue
		}
		if doc.Masking == nil {
			doc.Masking = &Masking{}
		}
		doc.Masking.Locks = append(doc.Masking.Locks, Lock{Connection: key, Scope: maps.Clone(l.Scope),
			NeverPass: List(slices.Clone(l.NeverPass))})
		added = true
	}
	return added
}

// containsAll reports whether have holds every element of want.
func containsAll(have, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

// RenameConnection implements core.PolicyStore. A condition is CEL, which this doesn't rewrite: a rule whose `when`
// names the old label in a string literal is refused (conflict, naming the rule), and the person changes it, for
// example to the connection id, which a rename keeps. Token constraints and agent configs that name the old label
// are not policy: they stop matching the connection, and the old label stays reserved to it (admin.RenameConnection).
func (s *Store) RenameConnection(ctx context.Context, wsp core.WorkspaceID, from, to string, by core.PrincipalID,
	within func(q *store.Queries, v core.PolicyVersion) error) (core.PolicyVersion, error) {
	if !labelRe.MatchString(from) || !labelRe.MatchString(to) || idLike(to) || from == to {
		return core.PolicyVersion{}, kelso.New(problem.InvalidInput, "connection label")
	}
	o := insertOpts{within: within, relabel: true}
	if expected := core.PolicyExpectedFrom(ctx); expected != nil {
		if o.ifMatch = expected.ETag; o.ifMatch == "" {
			o.ifMatch = core.NoPolicyETag
		}
	}
	v, err := s.insertWith(ctx, wsp, by, true, "policy.connection_renamed", o, func(prev *Document) (*Document, *Policy, string, bool, error) {
		if prev == nil {
			return nil, nil, "", true, nil
		}
		doc, err := cloneDocument(prev)
		if err != nil {
			return nil, nil, "", false, err
		}
		if _, ok := doc.Connections[to]; ok {
			return nil, nil, "", false, kelso.New(problem.Conflict, "the policy already has an entry for the new label; remove it first")
		}
		changed := false
		renameRules := func(rules []Rule) error {
			for i := range rules {
				r := &rules[i]
				if r.When != "" {
					reads, err := whenMayReadLabel(r.When)
					if err != nil || reads {
						return kelso.New(problem.Conflict, "rule "+r.ID+": its condition reads connection.label, which a rename would change; use connection.id there first")
					}
				}
				if r.Match.Connection == nil {
					continue
				}
				// A matcher already naming the new label (left over from a connection that is gone, or written ahead)
				// would start applying to this connection: its allow rules could widen it under a rename that shows
				// only From and To. Refused; the policy is changed first, as a reviewed policy version.
				if slices.Contains(r.Match.Connection.Label, to) {
					return kelso.New(problem.Conflict, "rule "+r.ID+": its connection matcher already names the new label, so the rename would apply it to this connection; change that rule first")
				}
				for j, l := range r.Match.Connection.Label {
					if l == from {
						r.Match.Connection.Label[j] = to
						changed = true
					}
				}
			}
			return nil
		}
		// A connection's own rules match it implicitly (no connection matcher), but their conditions may name labels.
		if err := renameRules(doc.Rules); err != nil {
			return nil, nil, "", false, err
		}
		for _, cp := range doc.Connections {
			if err := renameRules(cp.Rules); err != nil {
				return nil, nil, "", false, err
			}
		}
		if cp, ok := doc.Connections[from]; ok {
			delete(doc.Connections, from)
			doc.Connections[to] = cp
			changed = true
		}
		// The permission settings name connections by label too (a service entry needs a connection entry, so the
		// new label has none).
		if doc.renamePermissions(from, to) {
			changed = true
		}
		// The content sections name connections by label too: a rename that left them behind would drop the
		// connection's data rules, locks, trust and mode without a widening check.
		renamed, err := doc.renameContent(from, to)
		if err != nil {
			return nil, nil, "", false, err
		}
		changed = changed || renamed
		if !changed {
			return nil, nil, "", true, nil
		}
		ndoc, p, src, err := regenerate(doc, s.loading(wsp, 0)...)
		if err != nil {
			return nil, nil, "", false, kelso.Wrap(problem.Internal, err, "")
		}
		return ndoc, p, string(src), false, nil
	})
	return v, err
}

// idLike reports whether a label has the form of a connection id. Policy matchers (data rules, locks, trust, modes)
// name a connection by label or id, so such a label would make them apply to another connection too.
func idLike(label string) bool { return ids.Check(ids.PrefixConnection, label) == nil }

// cloneDocument deep-copies a document through its canonical JSON; nil gives an empty version-1 document. A document
// that doesn't round-trip is an error, never an empty fallback (that would drop every rule).
func cloneDocument(d *Document) (*Document, error) {
	out := &Document{Version: 1, Defaults: Defaults{Unmatched: core.OutcomeDeny}}
	if d != nil {
		b, err := d.Canonical()
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		if out, _, err = parse(b); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
	}
	if out.Connections == nil {
		out.Connections = map[string]ConnectionPolicy{}
	}
	return out, nil
}

// Test implements core.PolicyStore: `kelso policy test`.
func (s *Store) Test(ctx context.Context, wsp core.WorkspaceID, req core.PolicyTestRequest) (core.PolicyTestResult, error) {
	doc, draft, err := parse([]byte(req.Source), s.opts...)
	if err != nil {
		return core.PolicyTestResult{}, invalid(err)
	}
	res := core.PolicyTestResult{Changed: []core.PolicyChange{}}
	if res.Lint, res.LintOmitted, err = s.lint(ctx, wsp, doc, req.Source); err != nil {
		return core.PolicyTestResult{}, err
	}
	if req.Fixtures != "" {
		fx, err := RunFixtures(draft, []byte(req.Fixtures))
		if err != nil {
			return core.PolicyTestResult{}, invalid(err)
		}
		res.Fixtures = fx
	}
	if s.replay == nil {
		return res, nil
	}
	since := req.Since
	if since <= 0 {
		since = 7 * 24 * time.Hour
	}
	if since > 90*24*time.Hour {
		return core.PolicyTestResult{}, kelso.New(problem.InvalidInput, "since: at most 90 days")
	}
	items, err := s.replay.Recent(ctx, wsp, s.clock.Now().Add(-since), maxReplay)
	if err != nil {
		return core.PolicyTestResult{}, kelso.Wrap(problem.Internal, err, "")
	}
	var active *Policy
	for _, it := range items {
		before := it.Outcome
		if before == "" {
			if active == nil {
				if active, err = s.ActivePolicy(ctx, wsp); err != nil {
					return core.PolicyTestResult{}, err
				}
			}
			before = Evaluate(active, it.Descriptor, core.DecisionContext{}).Decision.Outcome
		}
		after := Evaluate(draft, it.Descriptor, core.DecisionContext{}).Decision
		res.Replayed++
		if after.Outcome != before {
			ch := core.PolicyChange{Seq: it.Seq, Connection: it.Descriptor.Connection.Label, Before: before, After: after.Outcome, Rules: after.Rules}
			if it.Descriptor.Op != nil {
				ch.Op = it.Descriptor.Op.ID
			}
			res.Changed = append(res.Changed, ch)
		}
	}
	return res, nil
}

// maxReplay bounds the decisions one test replays.
const maxReplay = 10_000

// ReplaySource gives `kelso policy test` the recent decisions to replay (from audit entries). Descriptors carry
// targets, classification and summary-safe argument fields only (12 Entry shape).
type ReplaySource interface {
	Recent(ctx context.Context, wsp core.WorkspaceID, since time.Time, limit int) ([]Replayed, error)
}

// Replayed is one recorded decision.
type Replayed struct {
	Seq        uint64
	Descriptor core.Descriptor
	Outcome    core.Outcome // as decided then; empty to compare against the active policy instead
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
