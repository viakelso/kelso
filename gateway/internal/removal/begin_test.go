package removal_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// used gives the workspace what a deletion ends: tokens, and connections that work, wait to be set up, and were disabled before.
func (w *world) used(wsp core.WorkspaceID) {
	w.t.Helper()
	w.fix.Exec(`INSERT INTO token_families (workspace_id, id, principal_id, level) VALUES ($1, 'fam_a', 'usr_a', 'standard')`, string(wsp))
	w.fix.Exec(`INSERT INTO pats (workspace_id, id, principal_id, secret_hash, expires_at) VALUES ($1, 'pat_a', 'usr_a', '\x00', now() + interval '1 h')`, string(wsp))
	w.fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_a', 'a')`, string(wsp))
	w.fix.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, stops)
		SELECT $1, 'con_' || s, s, 'demo', 1, 'bgr_a', s, 'tunnel', CASE s WHEN 'disabled' THEN 1 ELSE 0 END
		FROM unnest('{active,pending,disabled}'::text[]) s`, string(wsp))
}

// says returns one line of facts about the workspace, each true or a value.
func (w *world) says(wsp core.WorkspaceID) string {
	w.t.Helper()
	s, _ := w.fix.Scalar(`SELECT concat_ws(' ',
		(SELECT state || '/' || generation FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1),
		(SELECT state || '/' || generation FROM workspace_fences WHERE workspace_id = $1),
		(SELECT concat_ws('/', state, deleted_by, stops, CASE WHEN restorable_until IS NOT NULL THEN 'restorable' END) FROM `+w.fix.Ident("managed_workspaces")+` WHERE workspace_id = $1))`,
		string(wsp)).(string)
	return s
}

// connections says of each connection its status, its stops and the one that ended it.
func (w *world) connections(wsp core.WorkspaceID) string {
	w.t.Helper()
	s, _ := w.fix.Scalar(`SELECT string_agg(concat_ws(' ', label, status, stops, coalesce(end_stop, -1)), ', ' ORDER BY id) FROM connections WHERE workspace_id = $1`,
		string(wsp)).(string)
	return s
}

// works checks whether the workspace's tokens and sign-ins still count.
func (w *world) works(wsp core.WorkspaceID, want int) {
	w.t.Helper()
	for what, n := range map[string]int{
		"tokens":  w.fix.Count(`SELECT count(*) FROM token_families WHERE workspace_id = $1 AND revoked_at IS NULL`, string(wsp)),
		"PATs":    w.fix.Count(`SELECT count(*) FROM pats WHERE workspace_id = $1 AND revoked_at IS NULL`, string(wsp)),
		"sign-in": w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("session_grants")+` WHERE workspace_id = $1 AND ended_at IS NULL`, string(wsp)),
	} {
		if n != want {
			w.t.Errorf("%d %s work, want %d", n, what, want)
		}
	}
}

func (w *world) order(o removal.Order) {
	w.t.Helper()
	w.must(w.remover().Begin(w.t.Context(), o))
}

// A deletion ends tokens, sign-ins and approvals at once, stops the connections when the running calls have ended, then ends
// the drafts, and waits for the end of the grace period. Nothing of another workspace changes.
func TestBegin(t *testing.T) {
	w := newWorld(t)
	a, b := w.workspace("alice"), w.workspace("bob")
	w.used(a)
	w.used(b)
	w.calls(a)
	other := w.rows(b)
	w.kept = 1

	w.order(removal.Order{Workspace: a, By: "app_one"})
	if got := w.says(a); got != "closed/1 closed/1 deleting/by_app/1/restorable" {
		t.Errorf("begun: %s", got)
	}
	w.works(a, 0)
	if len(w.withdrawn) != 1 || w.withdrawn[0] != a {
		t.Errorf("approvals withdrawn in %v", w.withdrawn)
	}
	if n := w.woken.Load(); n != 1 {
		t.Errorf("the job was woken %d times", n)
	}
	if got := w.events(a); got != removal.EventBegun {
		t.Errorf("told the home workspace's log %q", got)
	}
	const before = "active active 0 -1, disabled disabled 1 -1, pending pending 0 -1"
	w.round(time.Millisecond, time.Second)
	if got := w.connections(a); got != before {
		t.Errorf("while calls run: %s", got)
	}
	w.fix.Exec(`DELETE FROM call_starts`)
	w.round(time.Second, time.Minute) // a draft is left
	if got := w.connections(a); got != "active disabled 1 1, disabled disabled 1 0, pending disabled 1 1" {
		t.Errorf("when they have ended: %s", got)
	}
	w.began(a, 2*time.Hour)
	w.round(time.Second, time.Minute) // and is tried for as long as the workspace can be restored
	w.kept = 0
	w.round(removal.LogAgain, removal.LogAgain)
	if w.last != 0 {
		t.Error("drafts were given up while there was time")
	}
	for name, sum := range w.rows(b) {
		if sum != other[name] {
			t.Errorf("%s of the other workspace changed", name)
		}
	}

	// It ends like any other.
	w.due(a, "rows")
	w.due(a, "log")
	w.round(0, 0)
	if got, want := w.events(a), removal.EventBegun+" "+allEvents; got != want {
		t.Errorf("told the home workspace's log %q, want %q", got, want)
	}
}

// Ordered again, a deletion keeps its times, unless the order skips the rest of the grace period. An operator's order makes an
// app's deletion theirs, which the home workspace's log says once, and not the other way round: the app can't end the grace
// period of that one. Its own it can.
func TestBeginAgain(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	until := func() any {
		return w.fix.Scalar(`SELECT rows_after::text || log_after::text || closed_at::text FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, string(a))
	}
	w.order(removal.Order{Workspace: a, By: "app_one"})
	first := until()
	w.order(removal.Order{Workspace: a, By: "app_one"})
	w.order(removal.Order{Workspace: a, By: "Olga"})
	w.order(removal.Order{Workspace: a, By: "Oleg"})
	w.order(removal.Order{Workspace: a, By: "app_one"})
	var ke *kelso.Error
	if err := w.remover().Begin(t.Context(), removal.Order{Workspace: a, By: "app_one", NoGrace: true}); !errors.As(err, &ke) || ke.Code != problem.WorkspaceDeleting || ke.Detail != "by_operator" || ke.Final {
		t.Errorf("the app ends the operator's grace period: %v", err)
	}
	if got := w.says(a); got != "closed/1 closed/1 deleting/by_operator/1/restorable" || until() != first {
		t.Errorf("ordered again: %s, %v, first %v", got, until(), first)
	}
	w.order(removal.Order{Workspace: a, By: "Olga", NoGrace: true})
	if got := w.says(a); got != "closed/1 closed/1 deleting/by_operator/1" {
		t.Errorf("without the rest of the grace period: %s", got)
	}
	for _, table := range []string{"workspace_fences", w.fix.Ident("workspace_removals")} {
		if n := w.fix.Count(`SELECT count(*) FROM `+table+` WHERE workspace_id = $1 AND rows_after <= now()
			AND log_after BETWEEN now() + interval '6 days' AND now() + interval '7 days 1 minute'`, string(a)); n != 1 {
			t.Errorf("%s: the rows may not go yet, or the log goes too soon", table)
		}
	}
	if got := w.events(a); got != strings.Join([]string{removal.EventBegun, removal.EventTakenOver, removal.EventBegun}, " ") {
		t.Errorf("told the home workspace's log %q", got)
	}
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("audit_outbox")+` WHERE entry ->> 'event' = $1 AND entry -> 'fields' ->> 'asked_by' = 'Olga'`, removal.EventTakenOver); n != 1 {
		t.Errorf("%d entries name who took the deletion over", n)
	}
	b := w.workspace("bob")
	w.order(removal.Order{Workspace: b, By: "app_one"})
	w.order(removal.Order{Workspace: b, By: "app_one", NoGrace: true})
	if got := w.says(b); got != "closed/1 closed/1 deleting/by_app/1" {
		t.Errorf("the app's own without the rest of the grace period: %s", got)
	}
	if err := w.remover().Restore(t.Context(), a, "Olga"); !final(err) {
		t.Errorf("restored without a grace period: %v", err)
	}
}

func final(err error) bool {
	var ke *kelso.Error
	return errors.As(err, &ke) && ke.Code == problem.WorkspaceDeleting && ke.Final
}

// Who may not order a deletion, and what can't be deleted. Nothing is changed by the attempt.
func TestBeginRefuses(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	ordinary := storetest.NewWorkspace(t, w.db, w.st, "ordinary", w.provision).ID
	for name, c := range map[string]struct {
		o    removal.Order
		code problem.Code
	}{
		"an ordinary one without grace": {removal.Order{Workspace: ordinary, By: "usr_a", NoGrace: true}, problem.InvalidInput},
		"an ordinary one by an app":     {removal.Order{Workspace: ordinary, By: "app_one"}, problem.NotFound},
		"another app's":                 {removal.Order{Workspace: a, By: "app_two"}, problem.NotFound},
		"by nobody":                     {removal.Order{Workspace: a}, problem.Internal},
		"the install's own":             {removal.Order{Workspace: w.home, By: "Olga"}, problem.Internal},
	} {
		if name == "the install's own" {
			w.fix.Exec(`UPDATE `+w.fix.Ident("instance")+` SET operator_workspace = $1`, string(w.home))
			if w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("instance")) == 0 {
				w.fix.Exec(`INSERT INTO `+w.fix.Ident("instance")+` (rp_id, origin, operator_workspace) VALUES ('kelso.test', 'https://kelso.test', $1)`, string(w.home))
			}
		}
		if err := w.remover().Begin(t.Context(), c.o); err == nil || kelso.CodeOf(err) != c.code {
			t.Errorf("%s: %v", name, err)
		}
		if got := w.says(c.o.Workspace); got != "" && got != "active/0" {
			t.Errorf("%s: %s", name, got)
		}
	}
	// An ordinary workspace has the grace period, and no state of its own.
	w.order(removal.Order{Workspace: ordinary, By: "usr_a"})
	if got := w.says(ordinary); got != "closed/1 closed/1" {
		t.Errorf("an ordinary one: %s", got)
	}
}

// A restore opens both sides and gives a managed workspace the state it had. What was ended stays so. The workspace can be
// deleted again, and that is a deletion of its own.
func TestRestore(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	storetest.SetManaged(t, w.db, string(a), `state = 'creating', suspended_by_app = true`)
	if err := w.remover().Restore(t.Context(), a, "app_one"); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("one that isn't being deleted: %v", err)
	}
	w.order(removal.Order{Workspace: a, By: "app_one"})
	w.round(removal.LogAgain, removal.LogAgain)
	w.woken.Store(0)
	w.must(w.remover().Restore(t.Context(), a, "app_one"))
	if got := w.says(a); got != "open/2 open/2 creating/1" || w.woken.Load() != 1 {
		t.Errorf("restored: %s, the job was woken %d times", got, w.woken.Load())
	}
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("managed_workspaces")+` WHERE workspace_id = $1 AND suspended_by_app`, string(a)); n != 1 {
		t.Error("the app's suspension is gone")
	}
	w.works(a, 0)
	if got := w.connections(a); strings.Contains(got, "active active") {
		t.Errorf("a connection works again: %s", got)
	}
	w.append(a, 9)
	w.round(0, 0) // nothing is left to do
	if n := w.fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND convert_from(body, 'UTF8') LIKE '%'||$2||'%'`, string(a), removal.EventRestored); n != 1 {
		t.Errorf("the workspace's own log tells of %d restores", n)
	}

	w.order(removal.Order{Workspace: a, By: "app_one"})
	if got := w.says(a); got != "closed/3 closed/3 deleting/by_app/2/restorable" {
		t.Errorf("deleted again: %s", got)
	}
	w.fix.Exec(`UPDATE token_families SET revoked_at = NULL, revoked_reason = NULL`) // as one issued after the restore
	w.round(removal.LogAgain, removal.LogAgain)
	if got, want := w.events(a), strings.Join([]string{removal.EventBegun, removal.EventRestored, removal.EventBegun}, " "); got != want {
		t.Errorf("told the home workspace's log %q, want %q", got, want)
	}

	// Its time is over, though no round has made it final yet.
	w.due(a, "rows")
	if err := w.remover().Restore(t.Context(), a, "app_one"); !final(err) {
		t.Errorf("after the grace period: %v", err)
	}
}

// What the operator deleted, or ordered too, no app restores, also when that order comes at the last moment.
func TestAnAppDoesNotRestoreTheOperatorsDeletion(t *testing.T) {
	w := newWorld(t)
	for i, name := range []string{"alice", "bob", "carol", "dave"} {
		wsp := w.workspace(name)
		w.order(removal.Order{Workspace: wsp, By: "app_one"})
		if i == 0 {
			w.order(removal.Order{Workspace: wsp, By: "Olga"})
			var ke *kelso.Error
			if err := w.remover().Restore(t.Context(), wsp, "app_one"); !errors.As(err, &ke) || ke.Code != problem.WorkspaceDeleting || ke.Detail != "by_operator" || ke.Final {
				t.Errorf("the app's restore: %v", err)
			}
			if got := w.says(wsp); got != "closed/1 closed/1 deleting/by_operator/1/restorable" {
				t.Errorf("after it: %s", got)
			}
			w.must(w.remover().Restore(t.Context(), wsp, "Olga"))
			continue
		}
		var wg sync.WaitGroup
		var ordered, restored error
		wg.Go(func() { ordered = w.remover().Begin(t.Context(), removal.Order{Workspace: wsp, By: "Olga"}) })
		wg.Go(func() { restored = w.remover().Restore(t.Context(), wsp, "app_one") })
		wg.Wait()
		if got := w.says(wsp); ordered == nil && (!strings.Contains(got, "deleting/by_operator") || !strings.HasPrefix(got, "closed/")) {
			t.Errorf("the operator's order was answered, and the workspace is %s; the restore said %v", got, restored)
		}
	}
}

// A gateway ends right after the order, or after the restore, was recorded. The next round does the rest.
func TestBeginAndRestoreGoOnAfterACrash(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	w.must(w.idn.BeginRemoval(t.Context(), a, 1, removal.Grace, 0, "app_one", store.HomeEntry{}))
	w.round(removal.LogAgain, removal.LogAgain)
	if got := w.says(a); got != "closed/1 closed/1 deleting/by_app/1/restorable" {
		t.Errorf("the deletion: %s", got)
	}
	w.works(a, 0)
	w.must(w.idn.UndoRemoval(t.Context(), a, 2, true, store.HomeEntry{}))
	// Ordered again before any round: the restore is finished on the way.
	w.order(removal.Order{Workspace: a, By: "Olga"})
	if got := w.says(a); got != "closed/3 closed/3 deleting/by_operator/2/restorable" {
		t.Errorf("deleted again: %s", got)
	}
	w.must(w.idn.UndoRemoval(t.Context(), a, 4, false, store.HomeEntry{}))
	w.round(0, 0)
	if got := w.says(a); got != "open/4 open/4 active/2" {
		t.Errorf("the restore: %s", got)
	}

	// Restored before the deletion had reached the workspace's own side. A step of it that comes late changes nothing.
	b := w.workspace("bob")
	w.used(b)
	w.must(w.idn.BeginRemoval(t.Context(), b, 1, removal.Grace, 0, "app_one", store.HomeEntry{}))
	list, err := w.idn.Removals(t.Context())
	if w.must(err); len(list) != 1 {
		t.Fatalf("deletions: %+v", list)
	}
	w.must(w.remover().Restore(t.Context(), b, "app_one"))
	for name, step := range map[string]error{
		"closing":              w.remover().CloseAndStop(t.Context(), list[0]),
		"ending sign-ins":      w.idn.EndSignIns(t.Context(), a, list[0].Generation),
		"stopping connections": w.remover().Settle(t.Context(), list[0]),
	} {
		if step == nil {
			t.Errorf("%s after the restore went through", name)
		}
	}
	if got := w.says(b); got != "open/2 open/2 active/0" {
		t.Errorf("restored: %s", got)
	}
	if got := w.connections(b); !strings.HasPrefix(got, "active active 0 -1") {
		t.Errorf("its connections: %s", got)
	}
	w.works(b, 1)
}

// A restore stops right after its record, and before it goes on the operator orders the deletion again. It must not open the
// workspace's own side at the number of that deletion, which could never close it then. The deletion goes on, and the operator
// can restore it.
func TestARestoreMeetsANewOrder(t *testing.T) {
	w := newWorld(t)
	for i, wsp := range []core.WorkspaceID{w.workspace("alice"), w.workspace("bob")} {
		w.used(wsp)
		w.order(removal.Order{Workspace: wsp, By: "app_one"})
		w.must(w.idn.UndoRemoval(t.Context(), wsp, 2, true, store.HomeEntry{}))
		w.must(w.idn.BeginRemoval(t.Context(), wsp, 3, removal.Grace, 0, "Olga", store.HomeEntry{}))
		list, err := w.idn.Removals(t.Context())
		w.must(err)
		for _, d := range list {
			if d.WorkspaceID == string(wsp) && w.remover().Reopen(t.Context(), d) == nil {
				t.Error("the restore went on in the new deletion")
			}
		}
		if i == 0 {
			w.round(removal.LogAgain, removal.LogAgain)
			if got := w.says(wsp); got != "closed/3 closed/3 deleting/by_operator/1/restorable" {
				t.Errorf("the deletion goes on: %s", got)
			}
			continue
		}
		w.must(w.remover().Restore(t.Context(), wsp, "Olga"))
		if got := w.says(wsp); !strings.HasPrefix(got, "open/4 open/4 active/") {
			t.Errorf("restored: %s", got)
		}
	}
}

// Who ordered a deletion is a fact of that deletion. What an earlier one left in the managed workspace's row, because its
// restore ended half way, neither lets the app take back the operator's nor keeps it from taking back its own.
func TestAnUnfinishedRestoreSaysNothingOfTheNextDeletion(t *testing.T) {
	w := newWorld(t)
	a, b := w.workspace("alice"), w.workspace("bob")
	w.order(removal.Order{Workspace: a, By: "app_one"})
	w.must(w.idn.UndoRemoval(t.Context(), a, 2, true, store.HomeEntry{}))
	w.must(w.idn.BeginRemoval(t.Context(), a, 3, removal.Grace, 0, "Olga", store.HomeEntry{})) // and that gateway ends here too
	var ke *kelso.Error
	if err := w.remover().Begin(t.Context(), removal.Order{Workspace: a, By: "app_one", NoGrace: true}); !errors.As(err, &ke) || ke.Detail != "by_operator" {
		t.Errorf("the app ends the grace period of the operator's deletion: %v", err)
	}
	if err := w.remover().Restore(t.Context(), a, "app_one"); !errors.As(err, &ke) || ke.Detail != "by_operator" {
		t.Errorf("the app restores the operator's deletion: %v", err)
	}
	if got := w.says(a); !strings.HasPrefix(got, "closed/3") {
		t.Errorf("after it: %s", got)
	}

	w.order(removal.Order{Workspace: b, By: "Olga"})
	w.must(w.idn.UndoRemoval(t.Context(), b, 2, false, store.HomeEntry{}))
	w.order(removal.Order{Workspace: b, By: "app_one"})
	if got := w.says(b); got != "closed/3 closed/3 deleting/by_app/2/restorable" {
		t.Errorf("the app's own deletion: %s", got)
	}
	w.must(w.remover().Restore(t.Context(), b, "app_one"))

	// One that can't be finished stops the next order before anything of it is written.
	w.order(removal.Order{Workspace: b, By: "app_one"})
	w.must(w.idn.UndoRemoval(t.Context(), b, 6, true, store.HomeEntry{}))
	w.fix.Exec(`UPDATE workspace_fences SET generation = 9 WHERE workspace_id = $1`, string(b))
	if err := w.remover().Begin(t.Context(), removal.Order{Workspace: b, By: "Olga"}); err == nil {
		t.Error("a deletion began before the restore had ended")
	}
	if got := w.says(b); !strings.HasPrefix(got, "open/6") {
		t.Errorf("after it: %s", got)
	}
}

// The workspace is restored and used again while a gateway is still on its way to cancel the approvals that waited in the
// deletion. It cancels only those.
func TestALateStepSparesNewApprovals(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	hold := func(id string) {
		w.fix.Exec(`INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, connection_id, op, tier, dh,
			summary, policy_version, approvers, expires_at) VALUES ($1, $2, 'c_' || $2, 'usr_a', 'usr_a', '{usr_a}', '\x00', 'fam_a', 'con_active', 'x.y@1', 'op', '\x00', 's', '\x00', '{}',
			now() + interval '1 h')`, string(a), id)
	}
	hold("apr_old")
	var cancelled []string
	w.cfg.Withdraw = func(ctx context.Context, wsp core.WorkspaceID, ids []string) error {
		w.must(w.remover().Restore(ctx, wsp, "app_one"))
		hold("apr_new")
		cancelled = ids
		return nil
	}
	w.order(removal.Order{Workspace: a, By: "app_one"})
	if len(cancelled) != 1 || cancelled[0] != "apr_old" {
		t.Errorf("cancelled: %v", cancelled)
	}
}

// A restore is asked for in time, and waits for the mark until the grace period is over. It is refused then.
func TestARestoreThatWaitsTooLong(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.order(removal.Order{Workspace: a, By: "app_one"})
	var restored error
	done := make(chan struct{})
	w.must(storetest.HoldRemoval(t.Context(), w.idn, a, func() error {
		go func() { defer close(done); restored = w.remover().Restore(t.Context(), a, "app_one") }()
		for w.fix.Count(`SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database WHERE d.datname = current_database() AND l.locktype = 'advisory' AND NOT l.granted`) == 0 {
			select {
			case <-done:
				return errors.New("the restore didn't wait")
			case <-time.After(5 * time.Millisecond):
			}
		}
		w.due(a, "rows")
		return nil
	}))
	<-done
	if !final(restored) {
		t.Errorf("the restore: %v", restored)
	}
	if got := w.says(a); !strings.HasPrefix(got, "closed/1") {
		t.Errorf("after it: %s", got)
	}
}

// A draft waits for the whole grace period, because its broker is away. A log that can't be signed to its end is found out all
// the same, at once and once, while the workspace can still be restored; also when the log breaks later on.
func TestAWaitingDraftHidesNoBrokenLog(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	var log bytes.Buffer
	w.cfg.Log = slog.New(slog.NewTextHandler(&log, nil))
	pin := filepath.Join(w.pins, string(a)+".pin")
	saved := pin + ".away"
	fails := func(r *removal.Remover, told int) {
		t.Helper()
		r.SetTimes(time.Minute, time.Minute)
		if _, err := r.Round(t.Context()); !errors.Is(err, audit.ErrNotAdopted) {
			t.Errorf("the round said %v", err)
		}
		if n := strings.Count(log.String(), "restorable_until="); n != told {
			t.Errorf("said %d times until when it can be restored, want %d: %s", n, told, &log)
		}
	}
	w.kept = 1
	w.must(w.cfg.Audit.Finish(t.Context(), a))
	w.order(removal.Order{Workspace: a, By: "app_one"})

	w.must(os.Rename(pin, saved))
	r := w.remover()
	fails(r, 1)
	if got := w.connections(a); !strings.Contains(got, "active active") {
		t.Errorf("connections were stopped for a deletion that can't end: %s", got)
	}
	time.Sleep(time.Second) // the pause after the failure
	fails(r, 1)
	w.must(os.Rename(saved, pin))

	w.round(time.Second, time.Minute)       // the draft holds it up
	w.began(a, removal.Grace-5*time.Minute) // and does so to the end of the grace period
	for _, table := range []string{"workspace_fences", w.fix.Ident("workspace_removals")} {
		w.fix.Exec(`UPDATE `+table+` SET rows_after = now() + interval '5 min' WHERE workspace_id = $1`, string(a))
	}
	w.round(time.Second, time.Minute)
	w.must(os.Rename(pin, saved))
	fails(w.remover(), 2)
	if w.last != 0 {
		t.Error("the draft was given up")
	}
	w.must(w.remover().Restore(t.Context(), a, "app_one"))
	if got := w.says(a); !strings.HasPrefix(got, "open/2 open/2") {
		t.Errorf("restored: %s", got)
	}
}

// A call that hangs and a draft that can't be ended hold a deletion up only for a time: then the call is named and the
// connections are stopped, and the draft is given up when the workspace can't be restored any more.
func TestWhatNeverEndsIsNamed(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	w.calls(a)
	w.kept = 1
	w.order(removal.Order{Workspace: a, By: "app_one", NoGrace: true})
	w.began(a, 9*time.Minute)
	w.round(time.Millisecond, time.Second)
	w.began(a, 10*time.Minute)
	w.round(time.Second, time.Minute)
	if got := w.connections(a); strings.Contains(got, "active active") {
		t.Errorf("a connection still works: %s", got)
	}
	if n := w.fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND convert_from(body, 'UTF8') LIKE '%'||$2||'%'
		AND convert_from(content, 'UTF8') LIKE '%call_old%'`, string(a), removal.EventStopped); n != 1 {
		t.Errorf("%d entries name the call", n)
	}
	w.began(a, 59*time.Minute)
	w.round(time.Second, time.Minute)
	if w.last != 0 {
		t.Error("the draft was given up before its hour was over")
	}
	w.began(a, time.Hour)
	if _, err := w.remover().Round(t.Context()); err == nil || !strings.Contains(err.Error(), "haven't ended") || w.last != 1 {
		t.Errorf("then: %v, given up %d times", err, w.last)
	}
}

// A sealed log isn't pruned, so it may not stay longer than any operator can have contents kept.
func TestTheLogGoesBeforeItsContentsWould(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.order(removal.Order{Workspace: a, By: "app_one"})
	if n := w.fix.Count(`SELECT count(*) FROM workspace_fences WHERE workspace_id = $1 AND log_after < now() + $2 * interval '1 day'`, string(a), audit.MinRetentionDays); n != 1 {
		t.Error("the log stays longer than the shortest retention")
	}
}
