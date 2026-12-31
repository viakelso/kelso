package callstart_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

type world struct {
	t     *testing.T
	ctx   context.Context
	db    *testkit.DB
	fix   *team.T
	st    *store.Store
	idn   *store.Identity
	log   *audit.Log
	keys  *idempotency.Keys
	wsp   core.WorkspaceID
	other core.WorkspaceID
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, ctx: t.Context(), db: testkit.NewDB(t, migrations.FS)}
	w.fix = team.New(t, w.db)
	var err error
	if w.st, err = store.Open(w.ctx, w.db.AppDSN, store.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.st.Close)
	if w.idn, err = store.OpenIdentity(w.ctx, w.db.IdentityDSN, w.db.IdentitySchema, store.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.idn.Close)
	km := keys.New(w.st, fakes.NewKeyWrapper())
	pins, err := audit.NewFilePins(t.TempDir(), km)
	if err != nil {
		t.Fatal(err)
	}
	if w.log, err = audit.New(w.st, km, audit.Config{Host: "kelso.test", Pins: pins}); err != nil {
		t.Fatal(err)
	}
	if w.keys, err = idempotency.New(w.st.WithWorkspace, nil, 0); err != nil {
		t.Fatal(err)
	}
	provision := func(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) error {
		return errors.Join(km.Backend(ctx, wsp), km.Provision(ctx, q, wsp))
	}
	w.wsp = storetest.NewWorkspace(t, w.db, w.st, "alice", provision).ID
	w.other = storetest.NewWorkspace(t, w.db, w.st, "bob", provision).ID
	return w
}

// gateway is one gateway process on the database.
type gateway struct {
	*callstart.Records
	lease *lease
	appr  *approvals
	store *database
	log   *bytes.Buffer
}

// lease is a gateway's lease that may be out of reach, or may not have heard of the others'.
type lease struct {
	*store.Lease
	broken error
	blind  bool
}

func (l *lease) Live(ctx context.Context) (map[string]bool, error) {
	if l.blind {
		return map[string]bool{}, nil
	}
	return l.Lease.Live(ctx)
}

func (l *lease) Hold(ctx context.Context) (string, error) {
	if l.broken != nil {
		return "", l.broken
	}
	return l.Lease.Hold(ctx)
}

// approvals records how approvals end; one with fail in its id can't, and one with hang in it waits for as long as it may.
type approvals struct{ ended, told []string }

func (a *approvals) FinishIn(ctx context.Context, _ *store.Queries, _ core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) (func(context.Context), error) {
	if strings.Contains(string(id), "fail") {
		return nil, errors.New("the approval can't end")
	}
	if strings.Contains(string(id), "hang") {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	a.ended = append(a.ended, string(id)+" "+string(r.Status)+" "+r.Code)
	return func(context.Context) { a.told = append(a.told, string(id)) }, nil
}

// database is the store of a gateway that may lose the answer to a commit. before runs at the end of each transaction that
// goes well, before its commit.
type database struct {
	*store.Store
	lose   bool
	before func(ctx context.Context, q *store.Queries)
}

func (d *database) WithWorkspace(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
	if err := d.Store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		err := fn(q)
		if err == nil && d.before != nil {
			d.before(ctx, q)
		}
		return err
	}); err != nil || !d.lose {
		return err
	}
	return errLost
}

func (d *database) Once(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
	if err := d.Store.Once(ctx, wsp, fn); err != nil || !d.lose {
		return err
	}
	return errLost
}

var errLost = errors.New("the answer to the commit was lost")

func (w *world) gateway() *gateway { return w.gatewayWith(0, 0) }

func (w *world) gatewayWith(wait, round time.Duration) *gateway {
	w.t.Helper()
	g := &gateway{lease: &lease{Lease: w.idn.NewLease()}, appr: &approvals{}, store: &database{Store: w.st}, log: &bytes.Buffer{}}
	if _, err := g.lease.Hold(w.ctx); err != nil {
		w.t.Fatal(err)
	}
	var err error
	if g.Records, err = callstart.New(callstart.Config{Store: g.store, Lease: g.lease, Audit: w.log, Approvals: g.appr, Keys: w.keys,
		Wait: wait, Round: round, Log: slog.New(slog.NewTextHandler(g.log, nil))}); err != nil {
		w.t.Fatal(err)
	}
	return g
}

// leasesEnd lets the time of every gateway's lease run out.
func (w *world) leasesEnd() {
	w.fix.Exec(`UPDATE ` + w.fix.Ident("gateway_leases") + ` SET until = clock_timestamp()`)
}

func (w *world) call(id core.CallID) callstart.Call {
	return callstart.Call{ID: id, Principal: core.Principal{Workspace: w.wsp, ID: "agt_a", Session: "ses_a", ClientID: "cli_a",
		Chain: core.Chain{IDs: []core.PrincipalID{"usr_a", "agt_a"}}}, Connection: core.ConnectionRef{ID: "con_a", Connector: "github"},
		Op: "github.issue.create@1", Tier: "op", Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r1"}}}
}

func (w *world) rows() int { return w.fix.Count(`SELECT count(*) FROM call_starts`) }

// entries returns the log's entries of a call.
func (w *world) entries(call core.CallID) (out []map[string]any) {
	w.t.Helper()
	raw := w.fix.Scalar(`SELECT coalesce(jsonb_agg(entry), '[]')::text FROM audit_entries WHERE entry->>'call' = $1`, string(call)).(string)
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// recovers checks what a search and a round of g find in the workspace.
func (w *world) recovers(g *gateway, want int) {
	w.t.Helper()
	found, err := g.LeftOver(w.ctx, []core.WorkspaceID{w.wsp, w.other})
	if err != nil || slices.Contains(found, w.wsp) != (want > 0) || slices.Contains(found, w.other) {
		w.t.Fatalf("searched: %v %v, want %d calls", found, err, want)
	}
	if n, err := g.Recover(w.ctx, w.wsp); err != nil || n != want {
		w.t.Fatalf("recovered %d, want %d: %v", n, want, err)
	}
}

func (w *world) grant(r *callstart.Record, gid string) {
	w.t.Helper()
	if err := r.Grant(w.ctx, "brk_a", []byte(gid)); err != nil {
		w.t.Fatal(err)
	}
}

// end ends the call in a transaction, which commits unless failed.
func (w *world) end(r *callstart.Record, failed error) (own bool) {
	w.t.Helper()
	err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) (err error) {
		if own, err = r.EndIn(w.ctx, q); err != nil {
			return err
		}
		return failed
	})
	if !errors.Is(err, failed) {
		w.t.Fatal(err)
	}
	return own
}

// A call is one use of its caller's access, from when its first request may leave, however many follow. One that was refused
// its start sent nothing and is none.
func TestACallIsOneUse(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	g := w.gateway()
	var used []core.PrincipalID
	rec, err := callstart.New(callstart.Config{Store: g.store, Lease: g.lease, Audit: w.log, Approvals: g.appr, Keys: w.keys,
		Used: func(_ context.Context, p core.Principal) { used = append(used, p.ID) }})
	if err != nil {
		t.Fatal(err)
	}
	r := rec.Open(w.call("call_a"))
	defer r.Close()
	if len(used) != 0 {
		t.Fatal("used before a request left")
	}
	w.grant(r, "one")
	w.grant(r, "two")
	if !slices.Equal(used, []core.PrincipalID{"agt_a"}) {
		t.Fatalf("used by %v", used)
	}
	w.end(r, nil)
	if err := r.Grant(w.ctx, "brk_a", []byte("three")); err == nil {
		t.Fatal("a grant after the end")
	}
	g.lease.broken = errors.New("no database")
	w.leasesEnd()
	refused := rec.Open(w.call("call_b"))
	defer refused.Close()
	if err := refused.Grant(w.ctx, "brk_a", []byte("four")); err == nil {
		t.Fatal("a call began without a lease")
	}
	if len(used) != 1 {
		t.Fatalf("used by %v", used)
	}
}

// A call whose gateway is gone gets its entry from another one, once: unknown, with every grant that may have run, and
// with it the approval and the Idempotency-Key it ran for. Until the lease has run out nobody touches it. The first
// gateway, should it go on after all, sends nothing more and ends nothing.
func TestLostCall(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.gateway(), w.gateway()
	scope, req := "scope", [32]byte{1}
	for _, key := range []string{"k", "another"} {
		if _, err := w.keys.Begin(w.ctx, w.wsp, scope, key, req); err != nil {
			t.Fatal(err)
		}
	}
	c := w.call("call_lost")
	c.Approval, c.Upload = "apr_a", true
	c.Key = &callstart.Key{Scope: scope, Key: "k", Hash: req}
	r := a.Open(c)
	defer r.Close()
	w.grant(r, "one")
	w.grant(r, "two")
	w.recovers(b, 0)
	b.lease.blind = true // the first one renewed its lease after b looked
	if n, err := b.Recover(w.ctx, w.wsp); err != nil || n != 0 {
		t.Fatalf("ended %d calls of a gateway that lives: %v", n, err)
	}
	b.lease.blind = false
	w.leasesEnd()
	w.recovers(a, 0) // it runs, whatever its lease says
	if n, err := b.Recover(w.ctx, w.other); err != nil || n != 0 {
		t.Fatalf("another workspace's round ended %d calls: %v", n, err)
	}
	w.recovers(b, 1)

	got := w.entries(c.ID)
	if len(got) != 1 {
		t.Fatalf("%d entries", len(got))
	}
	e := got[0]
	for _, k := range []string{"time", "started", "chain", "v"} {
		if e[k] == nil {
			t.Errorf("no %s", k)
		}
		delete(e, k)
	}
	before := len(e)
	maps.DeleteFunc(e, func(_ string, v any) bool { return v == string(w.wsp) })
	if len(e) != before-1 {
		t.Error("the entry doesn't name its workspace once")
	}
	want := map[string]any{"kind": "call", "event": "call.failed", "call": "call_lost", "session": "ses_a", "client_id": "cli_a",
		"connection": "con_a", "connector": "github", "op": "github.issue.create@1", "tier": "op", "broker": "brk_a", "approval": "apr_a",
		"decision": map[string]any{"outcome": "allow", "rules": []any{"r1"}}, "result": map[string]any{"status": "unknown"},
		"refusal": map[string]any{"code": "gateway_restart", "step": "execute"}, "grant": "74776f", "grants": []any{"6f6e65", "74776f"},
		"file": map[string]any{"direction": "upload", "unfinished": true}}
	if !reflect.DeepEqual(e, want) {
		t.Errorf("entry %v\nwant  %v", e, want)
	}
	if !slices.Equal(b.appr.ended, []string{"apr_a unknown gateway_restart"}) || !slices.Equal(b.appr.told, []string{"apr_a"}) {
		t.Errorf("approval: ended %v, told %v", b.appr.ended, b.appr.told)
	}
	if o, err := w.keys.Begin(w.ctx, w.wsp, scope, "k", req); err != nil || o == nil || o.Status != 502 || o.Ref != "call_lost" {
		t.Errorf("a retry with the key gets %+v %v", o, err)
	}
	if _, err := w.keys.Begin(w.ctx, w.wsp, scope, "another", req); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("another call's key: %v", err)
	}

	if err := r.Grant(w.ctx, "brk_a", []byte("three")); err == nil {
		t.Error("the first gateway may send another request")
	}
	if w.end(r, nil) {
		t.Error("the first gateway owns the end")
	}
	w.recovers(b, 0)
	if n := len(w.entries(c.ID)); n != 1 || w.rows() != 0 {
		t.Errorf("%d entries, %d records", n, w.rows())
	}
}

// Who ends its call in time owns the end, and leaves nothing to recover. A call that sent nothing never has a record.
func TestEndedCall(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.gateway(), w.gateway()
	r := a.Open(w.call("call_a"))
	none := a.Open(w.call("call_none"))
	if r.EntryID() != "" || !w.end(none, nil) {
		t.Error("a call that sent nothing has a record")
	}
	if err := none.Grant(w.ctx, "brk_a", []byte("late")); err == nil || w.rows() != 0 {
		t.Errorf("the first request of a call that has ended: %v, %d records", err, w.rows())
	}
	w.grant(r, "one")
	if id := r.EntryID(); w.fix.Count(`SELECT count(*) FROM call_starts WHERE id = $1`, id) != 1 {
		t.Errorf("the record isn't %q", id)
	}
	if !w.end(r, nil) {
		t.Fatal("the end isn't its own")
	}
	r.Ended()
	r.Close()
	w.leasesEnd()
	w.recovers(a, 0)
	w.recovers(b, 0)
	if err := r.Grant(w.ctx, "brk_a", []byte("late")); err == nil || w.rows() != 0 {
		t.Errorf("a request after the end: %v, %d records", err, w.rows())
	}
}

// A gateway without a lease records nothing, neither a start nor a further request. One whose lease only ran out while the
// database was away gets it back and goes on.
func TestNoRecordWithoutALease(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	g := w.gateway()
	r := g.Open(w.call("call_a"))
	defer r.Close()
	broken := errors.New("no database")
	w.leasesEnd()
	g.lease.broken = broken
	if err := r.Grant(w.ctx, "brk_a", []byte("one")); !errors.Is(err, broken) || w.rows() != 0 {
		t.Fatalf("a start: %v, %d records", err, w.rows())
	}
	g.lease.broken = nil
	w.grant(r, "one")
	w.leasesEnd()
	g.lease.broken = broken
	if err := r.Grant(w.ctx, "brk_a", []byte("two")); !errors.Is(err, broken) {
		t.Fatalf("a further request: %v", err)
	}
	if n := w.fix.Count(`SELECT cardinality(grants) FROM call_starts`); n != 1 {
		t.Fatalf("%d grants are recorded", n)
	}
	g.lease.broken = nil
	if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		return r.Grant(store.Join(w.ctx, q), "brk_a", []byte("two"))
	}); err == nil {
		t.Error("a request may leave before its record is committed")
	}
}

// A gateway ends its own call when it couldn't record the end, while others wait for its lease, and leaves alone the call
// beside it that still runs. A start whose commit was in doubt sent nothing: its record goes without an entry.
func TestGivenUpCall(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	g, b := w.gateway(), w.gateway()
	runs, failed, doubt := g.Open(w.call("call_runs")), g.Open(w.call("call_failed")), g.Open(w.call("call_doubt"))
	defer runs.Close()
	w.grant(runs, "one")
	w.grant(failed, "two")
	g.store.lose = true
	if err := doubt.Grant(w.ctx, "brk_a", []byte("three")); err == nil || w.rows() != 3 {
		t.Fatalf("the lost commit: %v, %d records", err, w.rows())
	}
	g.store.lose = false
	if doubt.Left() || !failed.Left() {
		t.Error("only a call that may have sent something is left to the recovery")
	}
	if !w.end(failed, errors.New("no commit")) || !w.end(doubt, errors.New("no commit")) {
		t.Fatal("the end isn't its own")
	}
	failed.Close()
	doubt.Close()
	w.recovers(b, 0)
	w.recovers(g, 1)
	if len(w.entries("call_failed")) != 1 || len(w.entries("call_doubt")) != 0 || len(w.entries("call_runs")) != 0 || w.rows() != 1 {
		t.Errorf("entries %v %v, %d records", w.entries("call_failed"), w.entries("call_doubt"), w.rows())
	}
	w.recovers(g, 0)
	if !w.end(runs, nil) {
		t.Error("the running call lost its end")
	}
}

// A call whose end can't be recorded keeps its record for the next round, and doesn't stop the others.
func TestRecoveryThatFails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.gateway(), w.gateway()
	for _, id := range []core.CallID{"call_1", "call_2", "call_3"} {
		c := w.call(id)
		if id == "call_2" {
			c.Approval = "apr_fail"
		}
		w.grant(a.Open(c), "one")
	}
	w.leasesEnd()
	if n, err := b.Recover(w.ctx, w.wsp); err == nil || n != 2 || w.rows() != 1 || len(w.entries("call_2")) != 0 {
		t.Fatalf("recovered %d (%v), %d records left", n, err, w.rows())
	}
	w.fix.Exec(`UPDATE call_starts SET approval_id = 'apr_ok'`)
	w.recovers(b, 1)
}

// hold runs fn in a transaction that stays open until release, which undoes it.
func (w *world) hold(fn func(ctx context.Context, q *store.Queries) error) (release func()) {
	w.t.Helper()
	held, free, done := make(chan error, 1), make(chan struct{}), make(chan struct{})
	undo := errors.New("undone")
	go func() {
		defer close(done)
		if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			if err := fn(w.ctx, q); err != nil {
				return err
			}
			held <- nil
			<-free
			return undo
		}); !errors.Is(err, undo) {
			held <- err
		}
	}()
	if err := <-held; err != nil {
		w.t.Fatal(err)
	}
	release = sync.OnceFunc(func() { close(free); <-done })
	w.t.Cleanup(release)
	return release
}

// The key of a call that has its record belongs to the call's end. However often another gateway sweeps, and whatever a new
// key in the same scope prunes, a retry never runs, also when the key had been taken for lost before the call began.
func TestTheKeyOfARecordedCallIsKept(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	g := w.gateway()
	clock := testkit.NewClock(time.Now())
	keysOf := func() *idempotency.Keys {
		k, err := idempotency.New(w.st.WithWorkspace, clock, idempotency.MinRetention)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	own, other := keysOf(), keysOf()
	const scope = "scope"
	req := [32]byte{1}
	sweep := func() {
		t.Helper()
		if _, err := other.Sweep(w.ctx, w.wsp); err != nil {
			t.Fatal(err)
		}
	}
	start := func(key string) *callstart.Record {
		c := w.call(core.CallID("call_" + key))
		c.Key = &callstart.Key{Scope: scope, Key: key, Hash: req}
		r := g.Open(c)
		w.grant(r, key)
		return r
	}
	for _, key := range []string{"early", "late"} {
		if _, err := own.Begin(w.ctx, w.wsp, scope, key, req); err != nil {
			t.Fatal(err)
		}
	}
	early := start("early")
	defer early.Close()
	clock.Advance(idempotency.Stale)
	sweep() // takes the late one for lost
	late := start("late")
	defer late.Close()
	for i := range 3 {
		clock.Advance(idempotency.MinRetention + time.Second)
		sweep()
		if _, err := other.Begin(w.ctx, w.wsp, scope, fmt.Sprint("new", i), req); err != nil { // prunes the scope
			t.Fatal(err)
		}
		for _, key := range []string{"early", "late"} {
			if o, err := other.Begin(w.ctx, w.wsp, scope, key, req); kelso.CodeOf(err) != problem.UnknownOutcome {
				t.Fatalf("round %d: a retry with the key %s of a running call: %+v %v", i, key, o, err)
			}
		}
	}
	if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		if own, err := early.EndIn(w.ctx, q); err != nil || !own {
			t.Errorf("the end isn't its own: %v", err)
		}
		return own.FinishIn(w.ctx, q, w.wsp, scope, "early", req, idempotency.Outcome{Status: 200, Ref: "call_early"})
	}); err != nil {
		t.Fatal(err)
	}
	early.Ended()
	if o, err := other.Begin(w.ctx, w.wsp, scope, "early", req); err != nil || o == nil || o.Status != 200 {
		t.Errorf("after the end: %+v %v", o, err)
	}
	clock.Advance(idempotency.MinRetention + time.Second)
	if o, err := other.Begin(w.ctx, w.wsp, scope, "early", req); err != nil || o != nil {
		t.Errorf("the retention counts from the end: %+v %v", o, err)
	}
}

// A sweep that already waits for a key's row when its call is recorded leaves the key alone.
func TestASweepBesideAStartLeavesTheKey(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	clock := testkit.NewClock(time.Now())
	k, err := idempotency.New(w.st.WithWorkspace, clock, idempotency.MinRetention)
	if err != nil {
		t.Fatal(err)
	}
	req := [32]byte{1}
	if _, err := k.Begin(w.ctx, w.wsp, "scope", "k", req); err != nil {
		t.Fatal(err)
	}
	clock.Advance(idempotency.Stale)
	w.fix.Exec(`CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(2); RETURN NEW; END'`)
	w.fix.Exec(`CREATE TRIGGER slow BEFORE INSERT ON call_starts FOR EACH ROW EXECUTE FUNCTION slow()`)
	waits := func(event string) {
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if w.fix.Count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND `+event) > 0 {
				return
			}
			if time.Now().After(end) {
				t.Error("nobody waits: " + event)
				return
			}
		}
	}
	swept := make(chan error, 1)
	go func() {
		waits(`wait_event = 'PgSleep'`) // the start has the key's row
		_, err := k.Sweep(w.ctx, w.wsp)
		swept <- err
	}()
	c := w.call("call_a")
	c.Key = &callstart.Key{Scope: "scope", Key: "k", Hash: req}
	r := w.gateway().Open(c)
	defer r.Close()
	go waits(`wait_event_type = 'Lock'`)
	w.grant(r, "one")
	if err := <-swept; err != nil {
		t.Fatal(err)
	}
	if n := w.fix.Count(`SELECT count(*) FROM idempotency_keys WHERE call_id = 'call_a' AND expires_at IS NULL`); n != 1 {
		t.Error("the sweep started the retention of a running call's key")
	}
}

// A database that doesn't answer keeps no request for longer than Wait, or than its caller's own limit, and none leaves.
func TestARecordHasLimitedTime(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	const wait = 300 * time.Millisecond
	g := w.gatewayWith(wait, 0)
	blocked := func(ctx context.Context, r *callstart.Record, limit time.Duration) {
		t.Helper()
		begun := time.Now()
		if err := r.Grant(ctx, "brk_a", []byte("two")); err == nil {
			t.Fatal("a blocked record was answered")
		}
		if d := time.Since(begun); d < limit/2 || d > limit+5*time.Second { // the database may stop a moment earlier
			t.Errorf("it took %s, want %s", d, limit)
		}
	}
	r := g.Open(w.call("call_a"))
	defer r.Close()
	w.grant(r, "one")
	release := w.hold(func(ctx context.Context, q *store.Queries) error {
		_, err := q.CallStartEnd(ctx, string(w.wsp), r.EntryID())
		return err
	})
	blocked(w.ctx, r, wait)
	short, cancel := context.WithTimeout(w.ctx, wait/3)
	defer cancel()
	blocked(short, r, wait/3)
	release()
	if !r.Left() || !w.end(r, nil) {
		t.Error("the call no longer has a request that may have run")
	}

	w.fix.Exec(`CREATE FUNCTION stall() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(60); RETURN NEW; END'`)
	w.fix.Exec(`CREATE TRIGGER stall BEFORE INSERT ON call_starts FOR EACH ROW EXECUTE FUNCTION stall()`)
	first := g.Open(w.call("call_b"))
	blocked(w.ctx, first, wait)
	if first.Left() {
		t.Error("nothing left, so there is nothing to recover")
	}
	first.Close()
	w.fix.Exec(`DROP TRIGGER stall ON call_starts`)
	time.Sleep(3 * wait)
	if n, err := g.Recover(w.ctx, w.wsp); err != nil || n != 0 || w.rows() != 0 {
		t.Errorf("a start the database gave up too: %d (%v), %d records", n, err, w.rows())
	}
	w.recovers(g, 0)
}

// stall holds what starts the trigger, `CREATE TRIGGER stall …` or a like constraint trigger, in the database until it is
// let go. The gateways opened after it can give a statement up, but not end it: their cancels never arrive. So a test
// waits for what happens, and no time has to be long enough for it.
func (w *world) stall(trigger string) (reached, letGo func()) {
	w.t.Helper()
	ctx, cancel := context.WithTimeout(w.ctx, limit)
	w.t.Cleanup(cancel)
	w.ctx = ctx
	st, err := store.Open(ctx, withoutCancels(w.t, w.db.AppDSN), store.Options{})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(st.Close)
	w.st = st
	w.fix.Exec(`CREATE TABLE gate (opened boolean)`)
	// Its lock is what others can see of a transaction that isn't committed.
	w.fix.Exec(`CREATE FUNCTION stall() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS 'BEGIN
		PERFORM pg_advisory_xact_lock_shared(''gate''::regclass::oid::bigint);
		WHILE NOT EXISTS (SELECT 1 FROM gate) LOOP PERFORM pg_sleep(0.02); END LOOP; RETURN NEW; END'`)
	w.fix.Exec(trigger)
	letGo = sync.OnceFunc(func() { w.fix.Exec(`INSERT INTO gate VALUES (true)`) })
	w.t.Cleanup(letGo)
	return func() {
		w.t.Helper()
		w.until("nothing waits at the gate", func() bool {
			return w.fix.Count(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = 'gate'::regclass::oid`) > 0
		})
	}, letGo
}

// withoutCancels returns dsn by way of a proxy that drops cancel requests. A trigger can't catch them all instead: one may
// arrive between two of its protected blocks.
func withoutCancels(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	db := u.Host
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go forward(c, db)
		}
	}()
	u.Host = l.Addr().String()
	return u.String()
}

// forward connects c to the database at addr, unless c brings a cancel request.
func forward(c net.Conn, addr string) {
	defer func() { _ = c.Close() }()
	const cancelRequest = 80877102 // the code after the length of a connection's first message
	first := make([]byte, 8)
	if _, err := io.ReadFull(c, first); err != nil || binary.BigEndian.Uint32(first[4:]) == cancelRequest {
		return
	}
	db, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		return
	}
	defer func() { _ = db.Close() }()
	go func() { _, _ = io.Copy(db, io.MultiReader(bytes.NewReader(first), c)) }()
	_, _ = io.Copy(c, db)
}

// limit only ends a test that has failed.
const limit = 2 * time.Minute

// until waits for what must happen.
func (w *world) until(otherwise string, done func() bool) {
	w.t.Helper()
	for end := time.Now().Add(limit); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			w.t.Fatal(otherwise)
		}
	}
}

// givenUp starts r, whose caller goes away once the start is held in the database.
func (w *world) givenUp(r *callstart.Record, reached func()) {
	w.t.Helper()
	ctx, leave := context.WithCancel(w.ctx)
	defer leave()
	answer := make(chan error, 1)
	go func() { answer <- r.Grant(ctx, "brk_a", []byte("one")) }()
	reached()
	leave()
	select {
	case err := <-answer:
		if err == nil {
			w.t.Fatal("the start was answered")
		}
	case <-time.After(limit):
		w.t.Fatal("the start goes on without its caller")
	}
}

// never is a Config.Wait that doesn't run out in a test.
const never = time.Hour

// The commit of a first record may come through after the gateway stopped waiting for it and ended the call. The request
// wasn't sent, so the record goes, and the call isn't entered a second time, whichever gateway finds it.
func TestALateCommitLeavesNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	reached, letGo := w.stall(`CREATE CONSTRAINT TRIGGER stall AFTER INSERT ON call_starts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION stall()`)
	g, b := w.gatewayWith(never, never), w.gateway()
	r := g.Open(w.call("call_a"))
	w.givenUp(r, reached)
	if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		if own, err := r.EndIn(w.ctx, q); err != nil || !own {
			t.Errorf("the end isn't its own: %v", err)
		}
		return w.log.Append(w.ctx, q, core.AuditEntry{ID: r.EntryID(), Workspace: w.wsp, Kind: core.AuditCall, Event: "call.failed", Time: time.Now(),
			Fields: map[string]any{"call": "call_a", "result": map[string]any{"status": "failed"}}})
	}); err != nil {
		t.Fatal(err)
	}
	r.Ended()
	r.Close()
	if n, err := g.Recover(w.ctx, w.wsp); err == nil || w.ctx.Err() != nil || n != 0 || w.rows() != 0 {
		t.Fatalf("while the commit is under way: %d (%v), %d records", n, err, w.rows())
	}
	letGo()
	w.until("the commit never came through", func() bool { return w.rows() > 0 })
	w.fix.Exec(`DROP TRIGGER stall ON call_starts`)
	w.fix.Exec(`CREATE TABLE kept AS SELECT * FROM call_starts`)
	if n, err := g.Recover(w.ctx, w.wsp); err != nil || n != 0 || w.rows() != 0 {
		t.Fatalf("its own gateway: %d (%v), %d records", n, err, w.rows())
	}
	w.recovers(g, 0)
	w.fix.Exec(`INSERT INTO call_starts SELECT * FROM kept`) // had the gateway ended before that
	w.leasesEnd()
	if n, err := b.Recover(w.ctx, w.wsp); err != nil || n != 0 || w.rows() != 0 {
		t.Fatalf("another gateway: %d (%v), %d records", n, err, w.rows())
	}
	if e := w.entries("call_a"); len(e) != 1 {
		t.Errorf("%d entries", len(e))
	}
	if n := strings.Count(b.log.String(), r.EntryID()); n != 1 {
		t.Errorf("the log says it %d times: %s", n, b.log)
	}

	// Erasure or the retention took the entry's content meanwhile.
	w.fix.Exec(`INSERT INTO call_starts SELECT * FROM kept`)
	w.fix.Exec(`CREATE TABLE full_entries AS SELECT * FROM audit_entries WHERE id = $1`, r.EntryID())
	w.fix.Exec(`ALTER TABLE audit_entries DISABLE TRIGGER audit_entries_guard`)
	w.fix.Exec(`UPDATE audit_entries SET body = NULL, entry = NULL, salt = NULL, pruned_at = now() WHERE id = $1`, r.EntryID())
	if n, err := b.Recover(w.ctx, w.wsp); err != nil || n != 0 || w.rows() != 0 {
		t.Fatalf("with a pruned entry: %d (%v), %d records", n, err, w.rows())
	}
	w.fix.Exec(`UPDATE audit_entries a SET body = f.body, entry = f.entry, salt = f.salt, pruned_at = NULL FROM full_entries f WHERE a.id = f.id`)

	// An entry of another call under that id, or this call's in another workspace, isn't this call's end.
	w.fix.Exec(`INSERT INTO call_starts SELECT * FROM kept`)
	w.fix.Exec(`UPDATE call_starts SET call_id = 'call_b'`)
	if n, err := b.Recover(w.ctx, w.wsp); err == nil || n != 0 || w.rows() != 1 {
		t.Fatalf("under another call's id: %d (%v), %d records", n, err, w.rows())
	}
	w.fix.Exec(`UPDATE call_starts SET call_id = 'call_a', workspace_id = $1`, string(w.other))
	if n, err := b.Recover(w.ctx, w.other); err != nil || n != 1 || len(w.entries("call_a")) != 2 {
		t.Fatalf("in another workspace: %d (%v), %d entries", n, err, len(w.entries("call_a")))
	}
}

// A key that isn't reserved for the request any more stops the call: without the link a retry could run beside it.
func TestNoRecordWithoutItsKey(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if _, err := w.keys.Begin(w.ctx, w.wsp, "scope", "k", [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]callstart.Key{"another request's": {Scope: "scope", Key: "k", Hash: [32]byte{2}}, "a freed one": {Scope: "scope", Key: "gone", Hash: [32]byte{1}}} {
		c := w.call("call_a")
		c.Key = &key
		if err := w.gateway().Open(c).Grant(w.ctx, "brk_a", []byte("one")); err == nil || w.rows() != 0 {
			t.Errorf("%s: %v, %d records", name, err, w.rows())
		}
	}
}

// A record that somebody holds is left alone, and the one behind it is ended all the same, in every round.
func TestRecoveryPassesALockedRecord(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.gateway(), w.gateway()
	w.grant(a.Open(w.call("call_1")), "one")
	first := "aud_" + strings.Repeat("2", 26)
	w.fix.Exec(`UPDATE call_starts SET id = $1`, first) // it always comes first
	release := w.hold(func(ctx context.Context, q *store.Queries) error {
		_, err := q.CallStartEnd(ctx, string(w.wsp), first)
		return err
	})
	for i := range 3 {
		a = w.gateway()
		w.grant(a.Open(w.call("call_healthy")), "one")
		w.leasesEnd()
		begun := time.Now()
		if n, err := b.Recover(w.ctx, w.wsp); err != nil || n != 1 || w.rows() != 1 {
			t.Fatalf("round %d ended %d (%v), %d records left", i, n, err, w.rows())
		}
		if d := time.Since(begun); d > callstart.DefaultWait {
			t.Errorf("round %d waited %s for the lock", i, d)
		}
	}
	release()
	w.recovers(b, 1)
}

// Calls that take all the time they get never keep the others from their turn: the next round goes on where the last ended.
func TestRecoveryGoesOnWhereItEnded(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.gateway(), w.gatewayWith(150*time.Millisecond, 200*time.Millisecond)
	for i := range 5 {
		w.grant(a.Open(w.call(core.CallID(fmt.Sprint("call_", i)))), "one")
	}
	w.fix.Exec(`UPDATE call_starts SET approval_id = 'apr_hang' WHERE id <> (SELECT max(id) FROM call_starts)`)
	w.leasesEnd()
	total, rounds := 0, 0
	for ; total == 0 && rounds < 4; rounds++ {
		n, err := b.Recover(w.ctx, w.wsp)
		if err == nil {
			t.Fatal("the calls that hang didn't fail")
		}
		total += n
	}
	if total != 1 || rounds < 2 || w.rows() != 4 {
		t.Fatalf("%d rounds ended %d calls, %d records left", rounds, total, w.rows())
	}
	w.fix.Exec(`UPDATE call_starts SET approval_id = NULL`)
	for range 4 {
		if _, err := b.Recover(w.ctx, w.wsp); err != nil {
			t.Fatal(err)
		}
	}
	if w.rows() != 0 {
		t.Errorf("%d records left", w.rows())
	}
}

// A start that still waits in the database when its caller has gone may be committed. Until that is out of the question the
// gateway keeps looking for it.
func TestAStartThatStillWaitsIsNotForgotten(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	reached, letGo := w.stall(`CREATE TRIGGER stall BEFORE INSERT ON call_starts FOR EACH ROW EXECUTE FUNCTION stall()`)
	g := w.gatewayWith(never, never)
	r := g.Open(w.call("call_a"))
	w.givenUp(r, reached)
	if !w.end(r, nil) {
		t.Fatal("the end isn't its own")
	}
	r.Ended()
	r.Close()
	// The recovery passes; the start is in the old function already.
	w.fix.Exec(`CREATE OR REPLACE FUNCTION stall() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'`)
	if n, err := g.Recover(w.ctx, w.wsp); err != nil || n != 0 {
		t.Fatalf("while it waits: %d %v", n, err)
	}
	letGo()
	w.until("it was never committed", func() bool { return w.rows() > 0 })
	if n, err := g.Recover(w.ctx, w.wsp); err != nil || n != 0 || w.rows() != 0 {
		t.Errorf("%d (%v), %d records", n, err, w.rows())
	}
}

// A start that arrives so late that a retry already runs for its key doesn't take the key away, and records nothing.
func TestALateStartLeavesTheKeyToTheRetry(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	g := w.gateway()
	if _, err := w.keys.Begin(w.ctx, w.wsp, "scope", "k", [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	start := func(id core.CallID) error {
		c := w.call(id)
		c.Key = &callstart.Key{Scope: "scope", Key: "k", Hash: [32]byte{1}}
		return g.Open(c).Grant(w.ctx, "brk_a", []byte(id))
	}
	if err := start("call_retry"); err != nil {
		t.Fatal(err)
	}
	if err := start("call_old"); err == nil || w.rows() != 1 {
		t.Errorf("the late start: %v, %d records", err, w.rows())
	}
	if n := w.fix.Count(`SELECT count(*) FROM idempotency_keys WHERE call_id = 'call_retry'`); n != 1 {
		t.Error("the key no longer names the call that runs for it")
	}
}

// A key that somebody holds keeps its own call only, and that for a moment, not for all the time a call has.
func TestRecoveryWaitsBrieflyForAKey(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.gateway(), w.gatewayWith(time.Minute, time.Minute)
	if _, err := w.keys.Begin(w.ctx, w.wsp, "scope", "k", [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	c := w.call("call_held")
	c.Key = &callstart.Key{Scope: "scope", Key: "k", Hash: [32]byte{1}}
	w.grant(a.Open(c), "one")
	w.grant(a.Open(w.call("call_free")), "two")
	release := w.hold(func(ctx context.Context, q *store.Queries) error {
		return w.keys.FinishCallIn(ctx, q, w.wsp, "call_held", idempotency.Outcome{Status: 200})
	})
	w.leasesEnd()
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	if n, err := b.Recover(ctx, w.wsp); err == nil || n != 1 || ctx.Err() != nil {
		t.Errorf("ended %d (%v), the round's time is over: %v", n, err, ctx.Err())
	}
	release()
	w.recovers(b, 1)
}
