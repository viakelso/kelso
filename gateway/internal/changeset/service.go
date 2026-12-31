package changeset

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Statuses of a set (ChangeSetStatus) and of an item.
const (
	StatusProposed   = "proposed"
	StatusConfirmed  = "confirmed"
	StatusApplied    = "applied"
	StatusFailed     = "failed"
	StatusDenied     = "denied"
	StatusExpired    = "expired"
	StatusSuperseded = "superseded"
	StatusOpen       = "open"
	StatusEnded      = "ended"
	StatusUndone     = "undone"

	ItemPending = "pending"
	ItemApplied = "applied"
	ItemFailed  = "failed"
	ItemSkipped = "skipped"
	ItemUndone  = "undone"

	KindProposal  = "proposal"
	KindSetupMode = "setup_mode"
)

// Lifetime is how long a proposed set waits for the owner (30 A proposed change set: 24 hours).
const Lifetime = 24 * time.Hour

// DefaultApplyTimeout is how long applying a confirmed set may take unless Config.ApplyTimeout says otherwise.
// Applying runs inside the confirm request and starts no item past it; a set still confirmed after it was
// interrupted (the gateway stopped mid-apply) and is reported failed.
const DefaultApplyTimeout = 10 * time.Minute

// DefaultDiffTimeout is how long the gateway may take to work out one proposed item's diff unless Config.DiffTimeout
// says otherwise: past it the proposal is refused as transient, to send again, so a proposer can't hold the gateway
// on one diff (a policy item over two large documents) for as long as it keeps its connection open.
const DefaultDiffTimeout = 5 * time.Second

// Page sizes of a list of sets: the default and the most one page holds (the list itself has no cap).
const (
	listDefault = 50
	listMax     = 200
)

// Diff is the gateway's own rendering of what an item changes, never the proposer's text.
type Diff struct {
	Summary string   `json:"summary"`
	Loosens bool     `json:"loosens,omitempty"`
	Reasons []string `json:"reasons,omitempty"`
	Lines   []Line   `json:"lines,omitempty"`
	Fields  []Field  `json:"fields,omitempty"`
}

// Field is one field an item sets, rendered by the gateway.
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Item is one admin request of a set.
type Item struct {
	Index         int             `json:"index"`
	Method        string          `json:"method"`
	Path          string          `json:"path"`
	Route         string          `json:"route"`
	Kind          string          `json:"kind"`
	Body          json.RawMessage `json:"body,omitempty"`
	Diff          Diff            `json:"diff"`
	Status        string          `json:"status"`
	Problem       string          `json:"problem,omitempty"`
	ProblemDetail string          `json:"problem_detail,omitempty"`
	Ref           string          `json:"ref,omitempty"`
	Undo          string          `json:"undo"`
	At            *time.Time      `json:"at,omitempty"`
	// Prior is what the item replaced, for its undo (a renamed connection's label before the rename).
	Prior string `json:"-"`
}

// MovesPolicy reports an item whose undo moves the policy: a policy item (rolled back), or a rename (the rename moved the
// policy to the new label).
func (it Item) MovesPolicy() bool { return it.Undo == UndoPolicy || it.Undo == UndoRenameBack }

// FollowUp is a step the person takes themself after the set: a sign-in or credential, a command on a broker host.
type FollowUp struct {
	Kind       string `json:"kind"`
	Summary    string `json:"summary"`
	Connection string `json:"connection,omitempty"`
	Group      string `json:"group,omitempty"`
}

// Actor names who proposed a set: the principal and, for an agent, its name.
type Actor struct {
	Principal string `json:"principal"`
	Name      string `json:"name,omitempty"`
}

// View is a set as the API shows it (the ChangeSet schema).
type View struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	Status       string     `json:"status"`
	Title        string     `json:"title"`
	Notes        string     `json:"notes,omitempty"`
	ProposedBy   Actor      `json:"proposed_by"`
	Base         string     `json:"base,omitempty"`
	Digest       string     `json:"digest"`
	Summary      string     `json:"summary"`
	Loosens      bool       `json:"loosens"`
	Items        []Item     `json:"items"`
	FollowUps    []FollowUp `json:"follow_ups"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	DecidedBy    string     `json:"decided_by,omitempty"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	SupersededBy string     `json:"superseded_by,omitempty"`
	SetupMode    string     `json:"setup_mode,omitempty"`
	// PolicyByOthers are the policy versions made active outside a setup mode while it was open, by others or by the person
	// directly, that Undo all would undo too. PolicyGap: there was another one that the log doesn't have.
	PolicyByOthers []PolicyChange `json:"policy_changes_by_others,omitempty"`
	PolicyGap      bool           `json:"-"`

	// Root is the proposer's chain root; PolicyBefore and PolicyAfter the active versions around the set.
	Root         string `json:"-"`
	PolicyBefore string `json:"-"`
	PolicyAfter  string `json:"-"`
}

// MovedPolicy reports whether the set activated a policy version, so that undoing its policy items goes back to the one
// before it. A setup mode that only stored versions, or saved settings already in force, didn't; a proposed set always
// records the version it left.
func (v View) MovedPolicy() bool { return v.Kind != KindSetupMode || v.PolicyAfter != "" }

// PolicyChange is a policy version made active while a setup mode was open.
type PolicyChange struct {
	Version  int       `json:"version"`
	Previous int       `json:"previous_version,omitempty"` // 0: the first version
	By       string    `json:"by"`
	Name     string    `json:"name,omitempty"`
	At       time.Time `json:"at"`
	Lines    []Line    `json:"lines,omitempty"` // what it changed, filled for one set
}

// logged is an entry of change_sets.policy_log.
type logged struct {
	Version  int       `json:"version"`
	Previous int       `json:"previous"`
	By       string    `json:"by"`
	Name     string    `json:"name"`
	At       time.Time `json:"at"`
	Own      bool      `json:"own"`
}

// modePolicy reads a setup mode's log, which has an entry: the version Undo all goes back to ("" for none), the changes made outside the mode
// since that one, and the version the log ends at. What was changed up to that one stays, so it isn't listed. before is the
// version the set noted at its first change. gap reports an entry that doesn't follow on the one before it: a change
// nobody logged lies between them (made after the mode's end, or before the gateway kept this log), so it can't be named.
func modePolicy(log []logged, before string) (from string, outside []PolicyChange, last string, gap bool) {
	start := 0
	for i, e := range log {
		if e.Own {
			break
		}
		if strconv.Itoa(e.Version) == before {
			start = i + 1
		}
	}
	if start == 0 && log[0].Previous == 0 {
		before = "" // nothing was active then, and the set could note a version only at a later change
	}
	at := 0
	if before != "" {
		at, _ = strconv.Atoi(before) // anything else follows on nothing, which is a gap
	}
	for _, e := range log[start:] {
		gap = gap || e.Previous != at
		at = e.Version
		if !e.Own {
			outside = append(outside, PolicyChange{Version: e.Version, Previous: e.Previous, By: e.By, Name: e.Name, At: e.At.UTC()})
		}
	}
	return before, outside, strconv.Itoa(log[len(log)-1].Version), gap
}

// Proposal is what a proposer sends, with each item matched to its route and given its diff by the API.
type Proposal struct {
	Title, Notes, Base string
	Items              []Item
	Summary            string
	Loosens            bool
}

// Config wires the service.
type Config struct {
	Tx     func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
	Audit  core.AuditLog
	Events core.EventSink // optional: the thin system events
	Clock  core.Clock
	// ApplyTimeout is how long applying a confirmed set may take (DefaultApplyTimeout when 0).
	ApplyTimeout time.Duration
	// DiffTimeout is how long working out one proposed item's diff may take (DefaultDiffTimeout when 0).
	DiffTimeout time.Duration
	// Sessions and Passkeys read the opener's web session and passkeys, which are identity-side rows: setup mode ends
	// when the session ends or the passkeys change. Without them no setup mode opens, and an open one ends at its next
	// check.
	Sessions core.WebSessions
	Passkeys core.PasskeyDirectory
}

// Service keeps change sets and setup modes.
type Service struct{ cfg Config }

// New returns a Service.
func New(cfg Config) *Service {
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.ApplyTimeout <= 0 {
		cfg.ApplyTimeout = DefaultApplyTimeout
	}
	if cfg.DiffTimeout <= 0 {
		cfg.DiffTimeout = DefaultDiffTimeout
	}
	return &Service{cfg: cfg}
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC() }

// Now is the service's clock.
func (s *Service) Now() time.Time { return s.now() }

// ApplyTimeout is how long applying a confirmed set may take: no item starts once it has passed since the set was
// confirmed.
func (s *Service) ApplyTimeout() time.Duration { return s.cfg.ApplyTimeout }

// DiffTimeout is how long working out one proposed item's diff may take.
func (s *Service) DiffTimeout() time.Duration { return s.cfg.DiffTimeout }

// Digest is the hex SHA-256 the owner's touch is bound to: the canonical JSON of the set's id, the proposer's title
// and notes, its base, the gateway's summary and each item's request and diff. Item bodies are canonical (keys
// sorted, numbers as written) before this is computed.
func Digest(id, title, notes, base, summary string, items []Item) string {
	type it struct {
		Method string          `json:"method"`
		Path   string          `json:"path"`
		Route  string          `json:"route"`
		Kind   string          `json:"kind"`
		Body   json.RawMessage `json:"body,omitempty"`
		Diff   Diff            `json:"diff"`
	}
	v := struct {
		ID      string `json:"id"`
		Title   string `json:"title"`
		Notes   string `json:"notes"`
		Base    string `json:"base"`
		Summary string `json:"summary"`
		Items   []it   `json:"items"`
	}{ID: id, Title: title, Notes: notes, Base: base, Summary: summary}
	for _, i := range items {
		v.Items = append(v.Items, it{i.Method, i.Path, i.Route, i.Kind, i.Body, i.Diff})
	}
	b, _ := json.Marshal(v) // plain values: can't fail
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Canonical re-encodes a JSON object body with sorted keys and numbers kept as written, so the digest and the stored
// body agree. An empty body stays empty; anything but an object is refused.
func Canonical(body json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(body)) == 0 || string(bytes.TrimSpace(body)) == "null" {
		return nil, nil
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var v map[string]any
	if err := d.Decode(&v); err != nil || d.More() {
		return nil, kelso.New(problem.InvalidInput, "an item's body is a JSON object")
	}
	return json.Marshal(v)
}

func (s *Service) audit(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, event string, fields map[string]any) error {
	if s.cfg.Audit == nil {
		return nil
	}
	if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: event,
		Time: s.now(), Fields: fields}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

// event sends a thin system event about a set to the workspace's admins and to the proposer's chain root.
func (s *Service) event(ctx context.Context, wsp core.WorkspaceID, root, typ, subject string) {
	if s.cfg.Events == nil {
		return
	}
	_ = s.cfg.Events.System(ctx, wsp, core.Audience{Root: core.PrincipalID(root), Admins: true, Scope: core.ScopeAdminPolicy},
		typ, subject, map[string]any{"id": subject})
}

// Propose stores a proposed set and answers it.
func (s *Service) Propose(ctx context.Context, wsp core.WorkspaceID, by core.Principal, byName string, p Proposal) (View, error) {
	id := ids.New(ids.PrefixChangeSet)
	now := s.now()
	exp := now.Add(Lifetime)
	for i := range p.Items {
		p.Items[i].Index = i
		p.Items[i].Status = ItemPending
	}
	digest := Digest(id, p.Title, p.Notes, p.Base, p.Summary, p.Items)
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := s.insert(ctx, q, wsp, id, KindProposal, StatusProposed, by, byName, p, digest, now, &exp, nil); err != nil {
			return err
		}
		return s.audit(ctx, q, wsp, "change_set.proposed", map[string]any{"change_set": id, "actor": string(by.ID),
			"items": len(p.Items), "digest": digest, "loosens": p.Loosens})
	})
	if err != nil {
		return View{}, err
	}
	s.event(ctx, wsp, string(by.Root()), "change_set.proposed", id)
	return s.Get(ctx, wsp, id)
}

func (s *Service) insert(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id, kind, status string, by core.Principal,
	byName string, p Proposal, digest string, now time.Time, exp *time.Time, mode *string) error {
	dg, _ := hex.DecodeString(digest)
	if err := q.ChangeSetInsert(ctx, store.ChangeSetInsertParams{WorkspaceID: string(wsp), ID: id, Kind: kind,
		Status: status, Title: p.Title, Notes: p.Notes, ProposerID: string(by.ID), ProposerRoot: string(by.Root()),
		ProposerName: byName, Base: p.Base, Digest: dg, Summary: p.Summary, Loosens: p.Loosens,
		FollowUps: json.RawMessage("[]"), CreatedAt: now, ExpiresAt: exp, SetupModeID: mode}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	for _, it := range p.Items {
		if err := s.insertItem(ctx, q, wsp, id, it); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) insertItem(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, set string, it Item) error {
	diff, err := json.Marshal(it.Diff)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	var body json.RawMessage
	if len(it.Body) > 0 {
		body = it.Body
	}
	if err := q.ChangeSetItemInsert(ctx, store.ChangeSetItemInsertParams{WorkspaceID: string(wsp), ChangeSetID: set,
		Idx: int32(it.Index), Method: it.Method, Path: it.Path, Route: it.Route, Kind: it.Kind, Body: body, // #nosec G115 -- an index of a bounded body
		Diff: diff, Status: it.Status, Problem: it.Problem, ProblemDetail: clip(it.ProblemDetail, 1000), Ref: it.Ref,
		Undo: it.Undo, Prior: it.Prior, At: it.At}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// Get answers one set; not_found when the workspace has none with this id. A proposal past its expiry is shown
// expired.
func (s *Service) Get(ctx context.Context, wsp core.WorkspaceID, id string) (View, error) {
	var v View
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := s.sweep(ctx, q, wsp); err != nil {
			return err
		}
		var err error
		v, err = s.load(ctx, q, wsp, id, false)
		return err
	})
	return v, err
}

func (s *Service) load(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id string, lock bool) (View, error) {
	if ids.Check(ids.PrefixChangeSet, id) != nil {
		return View{}, kelso.New(problem.NotFound, "change set")
	}
	var row store.ChangeSet
	var err error
	if lock {
		row, err = q.ChangeSetGetForUpdate(ctx, string(wsp), id)
	} else {
		row, err = q.ChangeSetGet(ctx, string(wsp), id)
	}
	if store.IsNotFound(err) {
		return View{}, kelso.New(problem.NotFound, "change set")
	}
	if err != nil {
		return View{}, kelso.Wrap(problem.Internal, err, "")
	}
	items, err := q.ChangeSetItems(ctx, string(wsp), id)
	if err != nil {
		return View{}, kelso.Wrap(problem.Internal, err, "")
	}
	return view(row, items)
}

func view(r store.ChangeSet, items []store.ChangeSetItem) (View, error) {
	v := View{ID: r.ID, Kind: r.Kind, Status: r.Status, Title: r.Title, Notes: r.Notes,
		ProposedBy: Actor{Principal: r.ProposerID, Name: r.ProposerName}, Base: r.Base, Digest: hex.EncodeToString(r.Digest),
		Summary: r.Summary, Loosens: r.Loosens, CreatedAt: r.CreatedAt.UTC(), ExpiresAt: utc(r.ExpiresAt),
		DecidedBy: deref(r.DecidedBy), DecidedAt: utc(r.DecidedAt), SupersededBy: deref(r.SupersededBy),
		SetupMode: deref(r.SetupModeID), Root: r.ProposerRoot, PolicyBefore: deref(r.PolicyBefore),
		PolicyAfter: deref(r.PolicyAfter), Items: []Item{}, FollowUps: []FollowUp{}}
	if len(r.FollowUps) > 0 {
		if err := json.Unmarshal(r.FollowUps, &v.FollowUps); err != nil {
			return View{}, kelso.Wrap(problem.Internal, err, "follow_ups")
		}
	}
	if len(r.PolicyLog) > 0 {
		var log []logged
		if err := json.Unmarshal(r.PolicyLog, &log); err != nil {
			return View{}, kelso.Wrap(problem.Internal, err, "policy_log")
		}
		// Without a change of its own the mode moved no policy (MovedPolicy), whatever others did meanwhile. PolicyAfter is
		// set beside the log only by a mode from before the gateway kept it.
		if len(log) > 0 && (v.PolicyAfter != "" || slices.ContainsFunc(log, func(e logged) bool { return e.Own })) {
			v.PolicyBefore, v.PolicyByOthers, v.PolicyAfter, v.PolicyGap = modePolicy(log, v.PolicyBefore)
		}
	}
	for _, it := range items {
		var d Diff
		if err := json.Unmarshal(it.Diff, &d); err != nil {
			return View{}, kelso.Wrap(problem.Internal, err, "diff")
		}
		body, err := Canonical(it.Body)
		if err != nil {
			return View{}, kelso.Wrap(problem.Internal, err, "body")
		}
		v.Items = append(v.Items, Item{Index: int(it.Idx), Method: it.Method, Path: it.Path, Route: it.Route,
			Kind: it.Kind, Body: body, Diff: d, Status: it.Status, Problem: it.Problem, ProblemDetail: it.ProblemDetail,
			Ref: it.Ref, Undo: it.Undo, Prior: it.Prior, At: utc(it.At)})
	}
	if undo, err := Reversed(v, nil); err != nil || !slices.ContainsFunc(undo, Item.MovesPolicy) {
		v.PolicyByOthers, v.PolicyGap = nil, false // no undo of this set moves the policy
	}
	return v, nil
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// sweep ends what time has ended: proposals past their expiry, and sets whose applying was interrupted.
func (s *Service) sweep(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) error {
	if _, err := q.ChangeSetExpire(ctx, string(wsp), s.now()); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return s.recoverInterrupted(ctx, q, wsp)
}

// recoverInterrupted reports the sets left confirmed past the apply timeout: applying stopped (the gateway went away). The
// item that was running when it stopped may or may not have been made, so it is failed with a problem saying so;
// those after it never ran (skipped). The set is failed; the policy version its applied items left is recorded, so
// Undo all rolls back only over that version (a running item that changed the policy after it makes the undo stale,
// for the person to roll back by hand, never a rollback over a change nobody reviewed).
func (s *Service) recoverInterrupted(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) error {
	rows, err := q.ChangeSetsInterrupted(ctx, string(wsp), s.now().Add(-s.cfg.ApplyTimeout))
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	for _, r := range rows {
		items, err := q.ChangeSetItems(ctx, string(wsp), r.ID)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		now := s.now()
		after := deref(r.PolicyBefore)
		running := -1
		for _, it := range items {
			res := ItemResult{}
			switch {
			case it.Status == ItemApplied && (it.Undo == UndoPolicy) && it.Ref != "":
				after = it.Ref
				continue
			case it.Status != ItemPending:
				continue
			case running < 0:
				running = int(it.Idx)
				res = ItemResult{Status: ItemFailed, Problem: string(problem.Internal),
					Detail: "applying stopped while this change ran (the gateway went away): check whether it was made"}
			default:
				res = ItemResult{Status: ItemSkipped}
			}
			if err := q.ChangeSetItemSet(ctx, store.ChangeSetItemSetParams{WorkspaceID: string(wsp), ChangeSetID: r.ID,
				Idx: it.Idx, Status: res.Status, Problem: res.Problem, ProblemDetail: res.Detail, At: &now}); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
		}
		if err := s.finish(ctx, q, wsp, r.ID, StatusFailed, "", after, nil); err != nil {
			return err
		}
		if err := s.audit(ctx, q, wsp, "change_set.applied", map[string]any{"change_set": r.ID, "status": StatusFailed,
			"failed_at": running, "interrupted": true}); err != nil {
			return err
		}
	}
	return nil
}

// List answers a page of the newest sets: every set, or with root, only those that chain proposed; status narrows.
// limit is the page's size (0: the default); cursor, the next of the page before. next is "" on the last page.
func (s *Service) List(ctx context.Context, wsp core.WorkspaceID, root, status string, limit int, cursor string) ([]View, string, error) {
	if limit <= 0 {
		limit = listDefault
	}
	limit = min(limit, listMax)
	afterAt, afterID, err := decodeCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	var out []View
	next := ""
	err = s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := s.sweep(ctx, q, wsp); err != nil {
			return err
		}
		rows, err := q.ChangeSetList(ctx, store.ChangeSetListParams{WorkspaceID: string(wsp), Root: root, Status: status,
			AfterID: afterID, AfterAt: afterAt, Lim: int32(limit)}) // #nosec G115 -- at most listMax
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		out = make([]View, 0, len(rows))
		for _, r := range rows {
			items, err := q.ChangeSetItems(ctx, string(wsp), r.ID)
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			v, err := view(r, items)
			if err != nil {
				return err
			}
			out = append(out, v)
		}
		if len(rows) == limit {
			last := rows[len(rows)-1]
			next = encodeCursor(last.CreatedAt, last.ID)
		}
		return nil
	})
	return out, next, err
}

// A list cursor is the creation time and id of the last set of a page, opaque to clients.
func encodeCursor(at time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(at.UTC().Format(time.RFC3339Nano) + " " + id))
}

func decodeCursor(c string) (time.Time, string, error) {
	if c == "" {
		return time.Time{}, "", nil
	}
	bad := kelso.New(problem.CursorInvalid, "cursor")
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return time.Time{}, "", bad
	}
	ts, id, ok := strings.Cut(string(b), " ")
	at, err := time.Parse(time.RFC3339Nano, ts)
	if !ok || err != nil || ids.Check(ids.PrefixChangeSet, id) != nil {
		return time.Time{}, "", bad
	}
	return at, id, nil
}

// Claim takes a proposed set for applying: it must still be proposed and unexpired, and digest must be its digest
// (the touch covers exactly what the page showed). The set becomes confirmed at once, so a second confirmation finds
// it taken, and policyBefore (the active version now) is kept for its undo; Finish records how applying ended. A set
// left confirmed past the apply timeout was interrupted (recoverInterrupted).
func (s *Service) Claim(ctx context.Context, wsp core.WorkspaceID, id, digest string, by core.PrincipalID, policyBefore string) (View, error) {
	var v View
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		if v, err = s.load(ctx, q, wsp, id, true); err != nil {
			return err
		}
		if err := Claimable(v, digest, s.now()); err != nil {
			return err
		}
		now := s.now()
		b := string(by)
		if err := q.ChangeSetSetStatus(ctx, store.ChangeSetSetStatusParams{WorkspaceID: string(wsp), ID: id,
			Status: StatusConfirmed, DecidedBy: &b, DecidedAt: &now}); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if policyBefore != "" {
			if err := q.ChangeSetSetPolicy(ctx, &policyBefore, nil, string(wsp), id); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
		}
		v.Status, v.DecidedBy, v.DecidedAt, v.PolicyBefore = StatusConfirmed, b, &now, policyBefore
		return s.audit(ctx, q, wsp, "change_set.confirmed", map[string]any{"change_set": id, "actor": b, "digest": v.Digest,
			"proposed_by": v.ProposedBy.Principal})
	})
	if err != nil {
		return View{}, err
	}
	s.event(ctx, wsp, v.Root, "change_set.confirmed", id)
	return v, nil
}

// Claimable says why a set can't be confirmed with digest now, or nil.
func Claimable(v View, digest string, now time.Time) error {
	switch {
	case v.Kind != KindProposal:
		return kelso.New(problem.Conflict, "a setup mode's log is not confirmed; undo it instead")
	case v.Status != StatusProposed:
		return kelso.New(problem.Conflict, "the change set is "+v.Status)
	case v.ExpiresAt != nil && !now.Before(*v.ExpiresAt):
		return kelso.New(problem.Conflict, "the change set expired; propose it again")
	case digest != v.Digest:
		return kelso.New(problem.Conflict, "the digest is not the change set's: reload it and confirm what it shows")
	}
	return nil
}

// ItemResult is how applying or undoing one item ended; Prior, what an applied item replaced (for its undo).
type ItemResult struct {
	Status, Problem, Detail, Ref, Prior string
}

// ErrApplyEnded is what SetApplyingItem and Finish answer when the set is no longer confirmed: the sweep reported its
// applying interrupted (recoverInterrupted) and its rows and audit entry are the sweep's, so nothing more is written.
var ErrApplyEnded = errors.New("change set: applying already ended (reported interrupted)")

// stillApplying locks the set's row and checks it is still confirmed. The sweep takes the same lock
// (ChangeSetsInterrupted is FOR UPDATE), so an apply's write and the sweep's report are serial: whichever comes second
// sees the other's status.
func stillApplying(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id string) error {
	row, err := q.ChangeSetGetForUpdate(ctx, string(wsp), id)
	if store.IsNotFound(err) {
		return kelso.New(problem.NotFound, "change set")
	}
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if row.Status != StatusConfirmed {
		return ErrApplyEnded
	}
	return nil
}

// SetApplyingItem records an item's result while its set is applied: only while the set is still confirmed, else
// ErrApplyEnded.
func (s *Service) SetApplyingItem(ctx context.Context, wsp core.WorkspaceID, id string, idx int, r ItemResult) error {
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := stillApplying(ctx, q, wsp, id); err != nil {
			return err
		}
		return s.setItem(ctx, q, wsp, id, idx, r)
	})
}

// SetItem records an item's result.
func (s *Service) SetItem(ctx context.Context, wsp core.WorkspaceID, id string, idx int, r ItemResult) error {
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		return s.setItem(ctx, q, wsp, id, idx, r)
	})
}

func (s *Service) setItem(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id string, idx int, r ItemResult) error {
	now := s.now()
	if err := q.ChangeSetItemSet(ctx, store.ChangeSetItemSetParams{WorkspaceID: string(wsp), ChangeSetID: id,
		Idx: int32(idx), Status: r.Status, Problem: r.Problem, ProblemDetail: clip(r.Detail, 1000), Ref: r.Ref, Prior: r.Prior, At: &now}); err != nil { // #nosec G115 -- an index of a bounded body
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

// Finish records how a set's applying ended: its status, the policy versions around it (the before one is kept from
// the first time it is set), the follow-ups and the audit entry. Only a set still confirmed is finished: one the sweep
// already reported interrupted answers ErrApplyEnded, and its one audit entry stays the sweep's.
func (s *Service) Finish(ctx context.Context, wsp core.WorkspaceID, id, status string, by core.PrincipalID, before, after string,
	follow []FollowUp, event string, fields map[string]any) error {
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := stillApplying(ctx, q, wsp, id); err != nil {
			return err
		}
		if err := s.finish(ctx, q, wsp, id, status, before, after, follow); err != nil {
			return err
		}
		f := map[string]any{"change_set": id, "actor": string(by), "status": status}
		for k, v := range fields {
			f[k] = v
		}
		return s.audit(ctx, q, wsp, event, f)
	})
}

func (s *Service) finish(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id, status, before, after string, follow []FollowUp) error {
	if status != "" {
		if err := q.ChangeSetSetStatus(ctx, store.ChangeSetSetStatusParams{WorkspaceID: string(wsp), ID: id, Status: status}); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
	}
	if before != "" || after != "" {
		if err := q.ChangeSetSetPolicy(ctx, nonEmpty(before), nonEmpty(after), string(wsp), id); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
	}
	if follow != nil {
		fu, err := json.Marshal(follow)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if err := q.ChangeSetSetFollowUps(ctx, fu, string(wsp), id); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
	}
	return nil
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Deny denies a proposed set.
func (s *Service) Deny(ctx context.Context, wsp core.WorkspaceID, id string, by core.PrincipalID) (View, error) {
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		v, err := s.load(ctx, q, wsp, id, true)
		if err != nil {
			return err
		}
		if v.Kind != KindProposal || v.Status != StatusProposed {
			return kelso.New(problem.Conflict, "the change set is "+v.Status)
		}
		now := s.now()
		b := string(by)
		if err := q.ChangeSetSetStatus(ctx, store.ChangeSetSetStatusParams{WorkspaceID: string(wsp), ID: id,
			Status: StatusDenied, DecidedBy: &b, DecidedAt: &now}); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return s.audit(ctx, q, wsp, "change_set.denied", map[string]any{"change_set": id, "actor": b})
	})
	if err != nil {
		return View{}, err
	}
	return s.Get(ctx, wsp, id)
}

// Narrow keeps the items keep (indexes) of a proposed set as a new set with the same proposer, title and base, in
// the order the set had them (narrowing unticks, never reorders); the old set is superseded. The diffs are kept: each item's diff is against the state the set builds on.
// summary and loosens are the new set's, as the API computed them for the kept items.
func (s *Service) Narrow(ctx context.Context, wsp core.WorkspaceID, id string, keep []int, by core.PrincipalID,
	summary func([]Item) (string, bool)) (View, error) {
	var nid string
	err := s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		v, err := s.load(ctx, q, wsp, id, true)
		if err != nil {
			return err
		}
		if err := Claimable(v, v.Digest, s.now()); err != nil {
			return err
		}
		var items []Item
		seen := map[int]bool{}
		keep = slices.Sorted(slices.Values(keep))
		for _, k := range keep {
			if k < 0 || k >= len(v.Items) || seen[k] {
				return kelso.New(problem.InvalidInput, "keep: an index of the set's items, once each")
			}
			seen[k] = true
			it := v.Items[k]
			it.Index = len(items)
			items = append(items, it)
		}
		if len(items) == len(v.Items) {
			return kelso.New(problem.InvalidInput, "keep: untick at least one item")
		}
		sum, loosens := summary(items)
		nid = ids.New(ids.PrefixChangeSet)
		p := Proposal{Title: v.Title, Notes: v.Notes, Base: v.Base, Items: items, Summary: sum, Loosens: loosens}
		digest := Digest(nid, p.Title, p.Notes, p.Base, p.Summary, items)
		proposer := core.Principal{ID: core.PrincipalID(v.ProposedBy.Principal),
			Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(v.Root), core.PrincipalID(v.ProposedBy.Principal)}}}
		now := s.now()
		exp := now.Add(Lifetime)
		if v.ExpiresAt != nil && v.ExpiresAt.Before(exp) {
			exp = *v.ExpiresAt // narrowing never makes a set live longer
		}
		if err := s.insert(ctx, q, wsp, nid, KindProposal, StatusProposed, proposer, v.ProposedBy.Name, p, digest, now, &exp, nil); err != nil {
			return err
		}
		b := string(by)
		if err := q.ChangeSetSetStatus(ctx, store.ChangeSetSetStatusParams{WorkspaceID: string(wsp), ID: id,
			Status: StatusSuperseded, DecidedBy: &b, DecidedAt: &now, SupersededBy: &nid}); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return s.audit(ctx, q, wsp, "change_set.narrowed", map[string]any{"change_set": id, "actor": b, "new": nid,
			"kept": keep})
	})
	if err != nil {
		return View{}, err
	}
	return s.Get(ctx, wsp, nid)
}

// RevokeJoinToken ends a join token a set made, unless a broker already used it (its approval stays the person's
// SAS check).
func (s *Service) RevokeJoinToken(ctx context.Context, wsp core.WorkspaceID, id string) error {
	return s.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if _, err := q.ChangeSetRevokeJoinToken(ctx, s.now(), string(wsp), id); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return nil
	})
}

// Reversed lists the items of v to undo, newest first: all of them, or those in only. They are the applied items,
// and in a setup mode's set also the pending ones: a change logged before it ran whose result was never recorded may
// have been made, so its undo is tried too.
func Reversed(v View, only []int) ([]Item, error) {
	var out []Item
	for _, k := range only {
		if k < 0 || k >= len(v.Items) {
			return nil, kelso.New(problem.InvalidInput, "items: an index of the set's items")
		}
	}
	for i := len(v.Items) - 1; i >= 0; i-- {
		it := v.Items[i]
		done := it.Status == ItemApplied || (v.Kind == KindSetupMode && it.Status == ItemPending)
		if !done || (len(only) > 0 && !slices.Contains(only, i)) {
			continue
		}
		out = append(out, it)
	}
	return out, nil
}
