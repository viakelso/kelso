package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/core"
	corefakes "viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// startWorld is a pipeline that records its calls in a real database, and a second gateway on it.
type startWorld struct {
	*world
	fix    *team.T
	log    *failingLog
	starts *callstart.Records
	second *callstart.Records
	told   []core.ApprovalStatus
	tx     func(context.Context, core.WorkspaceID, func(*store.Queries) error) error
	// unanswered: the pipeline doesn't hear that a transaction was committed.
	unanswered bool
}

// failingLog is the audit log while entries of an event can't be written.
type failingLog struct {
	core.AuditLog
	fail  string
	asked []string // the events it was asked to write
}

func (l *failingLog) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	l.asked = append(l.asked, e.Event)
	if l.fail == e.Event {
		return errors.New("the entry can't be written")
	}
	return l.AuditLog.Append(ctx, q, e)
}

// joined ends approvals with the transaction, as the real service does.
type joined struct {
	core.ApprovalService
	told *[]core.ApprovalStatus // the ends that were told of
}

func (a joined) FinishIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) (func(context.Context), error) {
	store.AfterCommit(store.Join(ctx, q), func(ctx context.Context) { _ = a.Finish(ctx, wsp, id, r) })
	return func(context.Context) { *a.told = append(*a.told, r.Status) }, nil
}

func newStartWorld(t *testing.T) *startWorld {
	t.Helper()
	ctx, db := t.Context(), testkit.NewDB(t, migrations.FS)
	w := &startWorld{world: newWorld(t), fix: team.New(t, db)}
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	idn, err := store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	w.wsp = storetest.NewWorkspace(t, db, st, "alice", nil).ID
	km := keys.New(st, corefakes.NewKeyWrapper())
	pins, err := audit.NewFilePins(t.TempDir(), km)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(st, km, audit.Config{Host: "kelso.test", Pins: pins})
	if err != nil {
		t.Fatal(err)
	}
	w.log = &failingLog{AuditLog: log}
	idem, err := idempotency.New(st.WithWorkspace, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	records := func() *callstart.Records {
		l := idn.NewLease()
		if _, err := l.Hold(ctx); err != nil {
			t.Fatal(err)
		}
		r, err := callstart.New(callstart.Config{Store: st, Lease: l, Audit: w.log, Approvals: joined{w.approvals, &w.told}, Keys: idem})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	w.starts, w.second = records(), records()
	w.tx = func(ctx context.Context, wsp core.WorkspaceID, fn func(*store.Queries) error) error {
		err := st.WithWorkspace(ctx, wsp, fn)
		if err == nil && w.unanswered {
			return errCommit
		}
		return err
	}
	w.p = w.with(func(c *pipeline.Config) {
		c.Audit, c.Tx, c.Starts, c.Approvals = w.log, w.tx, w.starts, joined{w.approvals, &w.told}
		c.RawConnections, c.RawClassifier, c.Patterns, c.MCPServers, c.Pins = w.cat, w.rt, w.patterns, w.rt, w.pins
	})
	w.policy.Func = allowAll
	return w
}

func (w *startWorld) records() int { return w.fix.Count(`SELECT count(*) FROM call_starts`) }

// takeOver lets the second gateway find the calls of the first, whose lease has run out.
func (w *startWorld) takeOver() {
	w.t.Helper()
	w.fix.Exec(`UPDATE ` + w.fix.Ident("gateway_leases") + ` SET until = clock_timestamp()`)
	if n, err := w.second.Recover(w.t.Context(), w.wsp); err != nil || n != 1 {
		w.t.Errorf("the second gateway ended %d calls: %v", n, err)
	}
}

// ends is how the log says the workspace's calls ended.
func (w *startWorld) ends() (out []string) {
	w.t.Helper()
	raw := w.fix.Scalar(`SELECT coalesce(jsonb_agg(entry->>'event' || ' ' || coalesce(entry->'result'->>'status', '')), '[]')::text
		FROM audit_entries WHERE entry->>'kind' IN ('call', 'refusal')`).(string)
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		w.t.Fatal(err)
	}
	return out
}

// While a broker has a call's request, the call is recorded with that very grant: an op, a raw request, a vendor tool and
// the listing before it. The record holds nothing the caller wrote. Once the call has ended only its entry is left, under
// the id the record promised.
func TestCallsAreRecordedWhileTheyRun(t *testing.T) {
	w := newStartWorld(t)
	secret := canary.New("argument")
	sent, ids := 0, []string{}
	watch := func(answer func(core.ExecRequest) (core.ExecResult, error)) {
		w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			sent++
			g := w.grantOf(len(w.router.Requests) - 1)
			if w.fix.Count(`SELECT count(*) FROM call_starts WHERE call_id = $1 AND $2 = ANY(grants)`, g.Call, g.Gid) != 1 {
				t.Errorf("%s: the request isn't recorded", g.Act.Op)
			}
			row := w.fix.Scalar(`SELECT string_agg(s::text, '') FROM call_starts s`).(string)
			if strings.Contains(row, canary.Marker) {
				t.Errorf("%s: the record holds what the caller wrote: %s", g.Act.Op, row)
			}
			ids = append(ids, w.fix.Scalar(`SELECT max(id) FROM call_starts`).(string))
			return answer(req)
		}
	}
	watch(okComment)
	if _, err := w.callOn(w.p, "github.issue.comment.create", map[string]any{"owner": "acme", "name": "api", "number": 7, "body": secret}); err != nil {
		t.Fatal(err)
	}
	watch(okJSON(`{}`))
	if _, err := w.raw(core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: []byte(`{"title":"` + secret + `"}`), ContentType: "application/json"}); err != nil {
		t.Fatal(err)
	}
	w.mcpServer(`{"content":[{"type":"text","text":"done"}]}`)
	watch(w.router.Func)
	if _, err := w.callTool("get_me", `{"query":"`+secret+`"}`); err != nil {
		t.Fatal(err)
	}
	if sent != 4 || w.records() != 0 {
		t.Errorf("%d requests, %d records left", sent, w.records())
	}
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		if w.fix.Count(`SELECT count(*) FROM audit_entries WHERE id = $1`, id) != 1 {
			t.Errorf("no entry has the record's id %s", id)
		}
	}
}

// Either the call's own gateway or another one ends a call, never both. When the other one was first, the answer of the
// service comes too late: the caller of a write hears unknown_outcome, no success is kept for the approval's requester, and
// the log has the one entry.
func TestOneGatewayEndsACall(t *testing.T) {
	for name, taken := range map[string]bool{"in time": false, "after the takeover": true} {
		t.Run(name, func(t *testing.T) {
			w := newStartWorld(t)
			id := w.held()
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				if taken {
					w.takeOver()
				}
				return okComment(req)
			}
			_, err := w.p.ExecuteApproved(t.Context(), w.wsp, id)
			a, gerr := w.approvals.Get(t.Context(), w.wsp, id)
			_, _, kept := w.results.Take(w.wsp, id)
			if gerr != nil {
				t.Fatal(gerr)
			}
			want, status, code := []string{"call.completed ok"}, core.ApprovalExecuted, problem.Code("")
			if taken {
				want, status, code = []string{"call.failed unknown"}, core.ApprovalUnknown, problem.UnknownOutcome
			}
			if !slices.Equal(w.ends(), want) || a.Status != status || kept == taken || w.records() != 0 {
				t.Errorf("log %v, approval %s, result kept %v, %d records", w.ends(), a.Status, kept, w.records())
			}
			if slices.Contains(w.log.asked, "call.completed") == taken {
				t.Errorf("the gateway that ran the call wrote %q", w.log.asked)
			}
			if (err != nil) != taken || taken && kelso.CodeOf(err) != code {
				t.Errorf("the caller hears %v", err)
			}
		})
	}
}

// held is an approved comment that may run.
func (w *startWorld) held() core.ApprovalID {
	w.t.Helper()
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if d.Op == nil || d.Op.ID != "github.issue.comment.create" {
			return allowAll(d, dc) // the write's own lookup
		}
		return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
	}
	resp, err := w.callOn(w.p, "github.issue.comment.create", commentIn)
	if err != nil || resp.Approval == nil {
		w.t.Fatalf("not held: %+v %v", resp, err)
	}
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(w.t.Context(), other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID}, Verdict: "approve",
		Evidence: []byte{1}}); err != nil {
		w.t.Fatal(err)
	}
	return resp.Approval.ID
}

// When a call's end can't be recorded nothing of it is: the approval still executes and no result is handed out. The next
// round of the same gateway ends both as unknown.
func TestAnEndThatFailsIsRecovered(t *testing.T) {
	w := newStartWorld(t)
	id := w.held()
	w.router.Func = okComment
	w.log.fail = "call.completed"
	if _, err := w.p.ExecuteApproved(t.Context(), w.wsp, id); kelso.CodeOf(err) != problem.UnknownOutcome {
		t.Fatalf("the caller hears %v", err)
	}
	if a, err := w.approvals.Get(t.Context(), w.wsp, id); err != nil || a.Status != core.ApprovalExecuting || w.records() != 1 {
		t.Fatalf("approval %s (%v), %d records", a.Status, err, w.records())
	}
	if _, _, ok := w.results.Take(w.wsp, id); ok {
		t.Error("a result is handed out")
	}
	if err := w.log.AuditLog.(*audit.Log).LossHealth(w.wsp)(t.Context()); err != nil {
		t.Errorf("the entry counts as lost, though the record keeps it: %v", err)
	}
	if n, err := w.starts.Recover(t.Context(), w.wsp); err != nil || n != 1 {
		t.Fatalf("recovered %d: %v", n, err)
	}
	if a, err := w.approvals.Get(t.Context(), w.wsp, id); err != nil || a.Status != core.ApprovalUnknown || !slices.Equal(w.ends(), []string{"call.failed unknown"}) {
		t.Errorf("approval %s (%v), log %v", a.Status, err, w.ends())
	}
}

// When only the answer to the commit was lost, the end is there and stays as it is. The next round tells of it, once.
func TestAnEndWithoutAnAnswerIsTold(t *testing.T) {
	w := newStartWorld(t)
	id := w.held()
	w.router.Func = okComment
	w.unanswered = true
	if _, err := w.p.ExecuteApproved(t.Context(), w.wsp, id); kelso.CodeOf(err) != problem.UnknownOutcome || len(w.told) != 0 {
		t.Fatalf("the caller hears %v, told %v", err, w.told)
	}
	for range 2 {
		if n, err := w.starts.Recover(t.Context(), w.wsp); err != nil || n != 0 {
			t.Fatalf("recovered %d: %v", n, err)
		}
	}
	if !slices.Equal(w.told, []core.ApprovalStatus{core.ApprovalExecuted}) || !slices.Equal(w.ends(), []string{"call.completed ok"}) {
		t.Errorf("told %v, log %v", w.told, w.ends())
	}
}

// What can't be recorded isn't sent, and the caller may repeat it: a write, a raw request, a vendor tool.
func TestNoRecordNoCall(t *testing.T) {
	for name, call := range map[string]func(*startWorld) error{
		"an op": func(w *startWorld) error {
			_, err := w.callOn(w.p, "github.issue.comment.create", commentIn)
			return err
		},
		"a raw request": func(w *startWorld) error {
			_, err := w.raw(core.TierHTTP, reach.Input{Method: "POST", Path: "/repos/acme/api/issues", Body: []byte(`{}`), ContentType: "application/json"})
			return err
		},
		"a vendor tool": func(w *startWorld) error {
			w.mcpServer(`{"content":[]}`)
			_, err := w.callTool("get_me", `{}`)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newStartWorld(t)
			w.fix.Exec(`ALTER TABLE call_starts ADD CONSTRAINT closed CHECK (false)`)
			err := call(w)
			var ke *kelso.Error
			if !errors.As(err, &ke) || ke.Code != problem.Transient || ke.Reached != kelso.ReachedNo || len(w.router.Requests) != 0 {
				t.Fatalf("%v, %d requests", err, len(w.router.Requests))
			}
		})
	}
}
