// Package callstart records each call before its first request leaves the gateway (12 Before a call), so that a gateway
// that stops in the middle leaves no gap in the audit log: the record then becomes the call's entry, with outcome
// unknown. A record says "these grants may have run", never that they did. It is committed before the request leaves, and
// deleted in the transaction of the call's entry. Whoever deletes it owns the call's end: the entry, the approval's result
// and the Idempotency-Key's answer. The other one publishes nothing.
package callstart

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/store"
)

// Lease is this gateway process's lease. *store.Lease implements it.
type Lease interface {
	ID() string
	Hold(ctx context.Context) (string, error)
	Live(ctx context.Context) (map[string]bool, error)
}

// Store is the gateway's database. *store.Store implements it.
type Store interface {
	WithWorkspace(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
	Once(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error
	OpenStarts(ctx context.Context, wsps []core.WorkspaceID) ([]store.Execution, error)
}

// Approvals ends the approval of a call. core.ApprovalService implements it.
type Approvals interface {
	FinishIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) (func(context.Context), error)
}

// Config wires Records. Everything but Clock, Log, Wait and Round is required.
type Config struct {
	Store     Store
	Lease     Lease
	Audit     core.AuditLog
	Approvals Approvals
	Keys      *idempotency.Keys
	Clock     core.Clock
	Log       *slog.Logger // default slog.Default()
	// Wait is how long recording one grant may take, or ending one lost call: from the wait for a connection to the commit.
	// 0: DefaultWait. A caller's context that ends first counts.
	Wait time.Duration
	// Round is how long Recover goes on before it leaves the rest to its next round. 0: DefaultRound.
	Round time.Duration
}

// The defaults of Config. A round is shorter than its job's minute, for approvals are recovered after the calls.
const (
	DefaultWait  = 5 * time.Second
	DefaultRound = 20 * time.Second
)

// lockWait is how long the recovery waits for an approval or a key somebody holds: the other calls must not wait for that.
const lockWait = "100ms"

// Records keeps the records of this gateway's calls and ends those that another one left. It is safe for concurrent use.
type Records struct {
	cfg Config

	mu sync.Mutex
	// given holds this gateway's own calls whose end couldn't be recorded. Its lease lives, so no other gateway ends them.
	given map[string]*Record
	// from is where the next Recover of a workspace goes on, when the last one ran out of time.
	from map[core.WorkspaceID]string
}

// New returns Records.
func New(cfg Config) (*Records, error) {
	if cfg.Store == nil || cfg.Lease == nil || cfg.Audit == nil || cfg.Approvals == nil || cfg.Keys == nil {
		return nil, errors.New("callstart: Store, Lease, Audit, Approvals and Keys are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	cfg.Wait, cfg.Round = cmp.Or(cfg.Wait, DefaultWait), cmp.Or(cfg.Round, DefaultRound)
	return &Records{cfg: cfg, given: map[string]*Record{}, from: map[core.WorkspaceID]string{}}, nil
}

// Call is what a record says of its call: ids and the decision. Arguments, their hash, paths, the summary and the
// Idempotency-Key are not in it.
type Call struct {
	ID         core.CallID
	Principal  core.Principal
	Connection core.ConnectionRef
	Approval   core.ApprovalID
	Op, Tier   string // as the call's entry names them
	Decision   core.Decision
	Upload     bool // the call sends staged files
	Key        *Key // the Idempotency-Key the call runs for, if there is one
}

// Key is a reserved Idempotency-Key. The record doesn't hold it: the key's own row names the call.
type Key struct {
	Scope, Key string
	Hash       [32]byte // of the request that reserved it
}

// Record is the record of one call. Its zero state is not in the database: a call that sends nothing never has a row.
type Record struct {
	r    *Records
	call Call
	id   string

	mu        sync.Mutex
	tried     bool // the row may be there
	first     start
	granted   bool // the row was there: a request may have left
	over      bool // the call has reached its end: no further grant
	ended     bool // that end is recorded, by this gateway or by another
	suspended bool // a sealed service question owns recovery of the unfinished call
	tell      func(context.Context)
}

// start is the first request of a call.
type start struct {
	broker core.BrokerID
	grant  []byte
	doubt  bool // it isn't known whether its record was committed, so the request wasn't sent
	tried  time.Time
}

// Open returns the record of a call that is about to run. Its caller defers Close.
func (r *Records) Open(c Call) *Record {
	return &Record{r: r, call: c, id: ids.New(ids.PrefixAuditEntry)}
}

var (
	errJoined = errors.New("callstart: the record would commit only after the request left")
	errOver   = errors.New("callstart: the call has ended")
	errTaken  = errors.New("callstart: the gateway's lease is over, the call was taken for lost, or its Idempotency-Key is no longer reserved")
)

// Grant commits that the request under grant gid may run at broker brk. The request leaves only after it returned nil.
// The statement itself checks this gateway's lease, by the database's clock: a gateway that stood still for longer finds
// its calls ended by another one. It takes no longer than Config.Wait, whatever the database does.
func (c *Record) Grant(ctx context.Context, brk core.BrokerID, gid []byte) error {
	if store.Joined(ctx) {
		return errJoined
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.over {
		return errOver
	}
	ctx, cancel := context.WithTimeout(ctx, c.r.cfg.Wait)
	defer cancel()
	for again := range 2 {
		if again > 0 { // the lease may only have run out while the database was away
			if _, err := c.r.cfg.Lease.Hold(ctx); err != nil {
				return err
			}
		}
		n, err := c.write(ctx, brk, gid)
		if err != nil {
			return err
		}
		if n == 1 {
			c.granted = true
			return nil
		}
	}
	return errTaken
}

// write inserts the row with its first grant, or adds a further one, and returns how many rows it wrote.
func (c *Record) write(ctx context.Context, brk core.BrokerID, gid []byte) (n int64, err error) {
	wsp, holder := c.call.Principal.Workspace, c.r.cfg.Lease.ID()
	if c.granted {
		return n, c.r.cfg.Store.Once(ctx, wsp, func(q *store.Queries) (err error) {
			n, err = q.CallStartAppend(ctx, gid, string(wsp), c.id, holder)
			return err
		})
	}
	c.tried, c.first = true, start{broker: brk, grant: gid, tried: time.Now()}
	err = c.r.cfg.Store.Once(ctx, wsp, func(q *store.Queries) (err error) {
		n, err = c.insert(ctx, q, c.call.Key)
		return err
	})
	c.first.doubt = err != nil
	return n, err
}

// insert writes the row with the first grant and links key to the call.
func (c *Record) insert(ctx context.Context, q *store.Queries, key *Key) (int64, error) {
	p, kind := c.call.Principal, kindCall
	if c.call.Upload {
		kind = kindUpload
	}
	chain := make([]string, len(p.Chain.IDs))
	for i, id := range p.Chain.IDs {
		chain[i] = string(id)
	}
	row := store.CallStartInsertParams{WorkspaceID: string(p.Workspace), ID: c.id, Executor: c.r.cfg.Lease.ID(),
		Kind: kind, CallID: string(c.call.ID), ConnectionID: string(c.call.Connection.ID), Connector: c.call.Connection.Connector,
		BrokerID: string(c.first.broker), ApprovalID: some(string(c.call.Approval)), SessionID: some(string(p.Session)),
		ClientID: some(p.ClientID), Access: some(string(p.Access)), Chain: chain, Op: c.call.Op, Tier: c.call.Tier, Outcome: string(c.call.Decision.Outcome),
		Rules: append([]string{}, c.call.Decision.Rules...), FirstGrant: c.first.grant, Now: c.r.cfg.Clock.Now()}
	if key != nil {
		row.KeyScope, row.Key, row.KeyHash = &key.Scope, &key.Key, key.Hash[:]
	}
	return q.CallStartInsert(ctx, row)
}

const kindCall, kindUpload = "call", "upload"

func some(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// EntryID is the id of the call's entry, or "" for a call that has no record: the entry then gets one of its own. With the
// record's id the log can't hold two entries of one call.
func (c *Record) EntryID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.tried {
		return ""
	}
	return c.id
}

// EndIn deletes the record in q, as the first statement of the transaction that records the call's end. When own is
// false another gateway has ended the call: the caller writes nothing and publishes nothing.
func (c *Record) EndIn(ctx context.Context, q *store.Queries) (own bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.over = true
	if !c.tried {
		return true, nil
	}
	n, err := q.CallStartEnd(ctx, string(c.call.Principal.Workspace), c.id)
	if err != nil {
		return false, err
	}
	return n == 1 || !c.granted, nil // a start whose commit failed may have left no row
}

// Ended says that the transaction of EndIn is committed.
func (c *Record) Ended() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = true
}

// Left reports whether the call's end is the recovery's: a request may have left, and no end is known to be recorded.
func (c *Record) Left() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.granted && !c.ended
}

// Told sets what tells of the call's end when its transaction was committed and only the answer to that was lost: Recover
// runs it once it finds the record gone. It may be set after Close. Another gateway may have ended the call instead, so tell looks which end it was.
func (c *Record) Told(tell func(context.Context)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tell = tell
}

// Close leaves to the next Recover a call whose end wasn't recorded, and a start in doubt whatever its call's end: its
// commit may come through after that end.
func (c *Record) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.over = true
	if c.suspended || !c.tried || c.ended && (c.granted || !c.first.doubt) {
		return
	}
	c.r.mu.Lock()
	defer c.r.mu.Unlock()
	c.r.given[c.id] = c
}

// page is how many records Recover reads at once.
const page = 500

// Recover ends the workspace's calls whose gateway is gone, and this gateway's own whose end it couldn't record: each with
// an entry of outcome unknown. It returns how many. One that fails, or that somebody holds, keeps its record and doesn't
// stop the others: each has its own time, and what a round has no time for comes first in the next.
func (r *Records) Recover(ctx context.Context, wsp core.WorkspaceID) (total int, err error) {
	begun := time.Now()
	over := func(d time.Duration) bool { return ctx.Err() != nil || time.Since(begun) >= d }
	count := func(done bool, eerr error) {
		if done {
			total++
		}
		err = cmp.Or(err, eerr)
	}
	r.mu.Lock()
	given, after := map[string]*Record{}, r.from[wsp]
	for id, g := range r.given {
		if g.call.Principal.Workspace == wsp {
			given[id] = g
		}
	}
	r.mu.Unlock()
	for id, g := range given { // in no order, so that none is always the last
		if over(r.cfg.Round / 2) { // the other half is for the calls of others
			break
		}
		done, eerr := r.recoverOwn(ctx, wsp, g)
		if errors.Is(eerr, errEarly) {
			continue
		}
		if count(done, eerr); eerr == nil {
			r.mu.Lock()
			delete(r.given, id)
			r.mu.Unlock()
		}
	}
	first, around := after, after == "" // from first to the last record, then from the start to first
	for {
		var open []store.CallStartListRow
		if lerr := r.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
			open, err = q.CallStartList(ctx, string(wsp), after, r.cfg.Clock.Now(), page)
			return err
		}); lerr != nil {
			return total, cmp.Or(err, lerr)
		}
		if len(open) == 0 {
			if around {
				r.goOn(wsp, "")
				return total, err
			}
			after, around = "", true
			continue
		}
		live, lerr := r.cfg.Lease.Live(ctx) // after the records were read (store.Lease)
		if lerr != nil {
			return total, cmp.Or(err, lerr)
		}
		for _, o := range open {
			if around && first != "" && o.ID > first {
				r.goOn(wsp, "")
				return total, err
			}
			if over(r.cfg.Round) {
				r.goOn(wsp, after)
				return total, cmp.Or(err, ctx.Err())
			}
			if after = o.ID; !live[o.Executor] {
				count(r.recover(ctx, wsp, o.ID, o.Executor, false))
			}
		}
	}
}

// goOn sets the record after which the workspace's next round begins, "" for the first.
func (r *Records) goOn(wsp core.WorkspaceID, after string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if after == "" {
		delete(r.from, wsp)
		return
	}
	r.from[wsp] = after
}

// recoverOwn ends a call this gateway has given up. After an error it is still given up.
func (r *Records) recoverOwn(ctx context.Context, wsp core.WorkspaceID, g *Record) (done bool, err error) {
	g.mu.Lock()
	sent, tell := g.granted, g.tell
	g.mu.Unlock()
	if !sent {
		return false, r.withdraw(ctx, wsp, g)
	}
	if done, err = r.recover(ctx, wsp, g.id, r.cfg.Lease.ID(), true); err == nil && !done && tell != nil {
		tell(ctx)
	}
	return done, err
}

var (
	errNever = errors.New("callstart: the start was never committed")
	errEarly = errors.New("callstart: the start may still be committed")
)

// withdraw removes the record of a start in doubt. Nothing left, so there is nothing to say of it. A commit the gateway
// stopped waiting for may still be under way, and its row can't be seen. Writing the same row waits for it: either that
// commit comes through and the write fails, so the next round finds the row, or it never will. A statement that itself still
// waits can't be found that way, so nothing is concluded before the database has given it up too (store.Once).
func (r *Records) withdraw(ctx context.Context, wsp core.WorkspaceID, g *Record) error {
	err := r.tx(ctx, wsp, func(ctx context.Context, q *store.Queries) error {
		if n, err := q.CallStartEnd(ctx, string(wsp), g.id); err != nil || n == 1 {
			return err
		}
		n, err := g.insert(ctx, q, nil)
		if err != nil {
			return err
		}
		if n == 0 {
			return errTaken
		}
		return errNever
	})
	switch {
	case store.IsDeleting(err): // sealed: no record was open then, and one that still comes is refused too
		return nil
	case !errors.Is(err, errNever):
		return err
	case time.Since(g.first.tried) < 2*r.cfg.Wait:
		return errEarly
	}
	return nil
}

// tx runs one step of the recovery in a transaction that neither the database nor a row somebody holds can keep for long.
func (r *Records) tx(ctx context.Context, wsp core.WorkspaceID, fn func(ctx context.Context, q *store.Queries) error) error {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Wait)
	defer cancel()
	return r.cfg.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := q.CallStartLockWait(ctx, lockWait, string(wsp)); err != nil {
			return err
		}
		return fn(ctx, q)
	})
}

// recover ends one call as unknown, in one transaction. done is false when somebody else has ended it.
func (r *Records) recover(ctx context.Context, wsp core.WorkspaceID, id, executor string, own bool) (done bool, err error) {
	var after func(context.Context)
	late := false
	err = r.tx(ctx, wsp, func(ctx context.Context, q *store.Queries) error {
		done, after, late = false, nil, false
		var rows []store.CallStart
		if own {
			rows, err = q.CallStartTakeOwn(ctx, string(wsp), id)
		} else {
			rows, err = q.CallStartTake(ctx, string(wsp), r.cfg.Clock.Now(), id, executor)
		}
		if err != nil || len(rows) == 0 {
			return err
		}
		row := rows[0]
		if late, err = q.CallStartEntered(ctx, string(wsp), id, row.CallID); err != nil || late {
			return err
		}
		// Locks are taken in this order everywhere: the record, the approval, the key, the entry.
		if row.ApprovalID != nil {
			if after, err = r.cfg.Approvals.FinishIn(ctx, q, wsp, core.ApprovalID(*row.ApprovalID), core.ExecutionResult{
				Status: core.ApprovalUnknown, Code: approvals.CodeRestarted, Summary: "the gateway ended during execution"}); err != nil {
				return err
			}
		}
		if err := r.cfg.Keys.FinishCallIn(ctx, q, wsp, core.CallID(row.CallID), lostOutcome(row.CallID)); err != nil {
			return err
		}
		if err := r.cfg.Audit.Append(ctx, q, r.entry(wsp, row)); err != nil {
			return err
		}
		done = true
		return nil
	})
	if err != nil {
		return false, err
	}
	if late {
		r.cfg.Log.Warn("a call's record was committed only after its entry, and is removed: nothing was sent under it", "workspace", string(wsp), "entry", id)
	}
	if after != nil {
		after(ctx)
	}
	return done, nil
}

// lostOutcome is what a retry with the call's Idempotency-Key gets: unknown_outcome, never a second run.
func lostOutcome(call string) idempotency.Outcome {
	status := http.StatusBadGateway
	if info, ok := problem.Lookup(problem.UnknownOutcome); ok {
		status = info.Status
	}
	meta, _ := json.Marshal(map[string]string{"code": string(problem.UnknownOutcome), "call": call, "reached": string(kelso.ReachedUnknown)})
	return idempotency.Outcome{Status: status, Ref: call, Meta: meta}
}

// entry is the entry of a call whose gateway is gone: every grant it may have sent, and nothing about how it ended.
func (r *Records) entry(wsp core.WorkspaceID, row store.CallStart) core.AuditEntry {
	chain := core.Chain{IDs: make([]core.PrincipalID, len(row.Chain))}
	for i, id := range row.Chain {
		chain.IDs[i] = core.PrincipalID(id)
	}
	f := map[string]any{
		"call": row.CallID, "chain": audit.ChainField(chain), "connection": row.ConnectionID, "connector": row.Connector,
		"op": row.Op, "tier": row.Tier, "broker": row.BrokerID, "started": row.StartedAt.UTC().Format(time.RFC3339Nano),
		"decision": map[string]any{"outcome": row.Outcome, "rules": row.Rules},
		"result":   map[string]any{"status": "unknown"},
		"refusal":  map[string]any{"code": approvals.CodeRestarted, "step": "execute"},
		"grant":    hex.EncodeToString(row.Grants[len(row.Grants)-1]),
	}
	if len(row.Grants) > 1 {
		gs := make([]string, len(row.Grants))
		for i, g := range row.Grants {
			gs[i] = hex.EncodeToString(g)
		}
		f["grants"] = gs
	}
	for name, v := range map[string]*string{"access": row.Access, "session": row.SessionID, "client_id": row.ClientID, "approval": row.ApprovalID} {
		if v != nil {
			f[name] = *v
		}
	}
	if row.Kind == kindUpload {
		f["file"] = map[string]any{"direction": core.FileUpload, "unfinished": true}
	}
	return core.AuditEntry{ID: row.ID, Workspace: wsp, Kind: core.AuditCall, Event: "call.failed", Time: r.cfg.Clock.Now(), Fields: f}
}

// LeftOver returns those of wsps with a call for Recover.
func (r *Records) LeftOver(ctx context.Context, wsps []core.WorkspaceID) (out []core.WorkspaceID, err error) {
	r.mu.Lock()
	for _, g := range r.given {
		if wsp := g.call.Principal.Workspace; slices.Contains(wsps, wsp) && !slices.Contains(out, wsp) {
			out = append(out, wsp)
		}
	}
	r.mu.Unlock()
	open, err := r.cfg.Store.OpenStarts(ctx, wsps)
	if err != nil || len(open) == 0 {
		return out, err
	}
	live, err := r.cfg.Lease.Live(ctx) // after the records were read (store.Lease)
	if err != nil {
		return out, err
	}
	for _, o := range open {
		if o.Executor != nil && !live[*o.Executor] && !slices.Contains(out, o.Workspace) {
			out = append(out, o.Workspace)
		}
	}
	return out, nil
}

// Suspend leaves the call record with its durable service question instead of ordinary lost-call recovery. It is
// called only after the question transaction commits; the operation has not ended and keeps the original audit id.
func (c *Record) Suspend() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.suspended, c.over = true, true
}

// Resume adopts a held call's existing record only after the service response was claimed by this gateway. It never
// recreates a missing record: somebody may have recorded the call's end already.
func (r *Records) Resume(ctx context.Context, call Call, id string) (*Record, error) {
	if id == "" {
		return nil, errTaken
	}
	holder, err := r.cfg.Lease.Hold(ctx)
	if err != nil {
		return nil, err
	}
	var n int64
	err = r.cfg.Store.Once(ctx, call.Principal.Workspace, func(q *store.Queries) error {
		var err error
		n, err = q.CallStartResume(ctx, holder, string(call.Principal.Workspace), id, string(call.ID))
		return err
	})
	if err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, errTaken
	}
	return &Record{r: r, call: call, id: id, tried: true, granted: true}, nil
}
