package removal_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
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

const (
	untouched = "active active 0 -1, disabled disabled 1 -1, pending pending 0 -1"
	stopped   = "active disabled 1 1, disabled disabled 1 0, pending disabled 1 1"
)

// A deletion ends tokens, sign-ins and approvals at once, and nothing that a restore couldn't give back: connections and
// drafts stay as they are for the whole grace period. After it the workspace can't be restored any more, and only then the
// connections are stopped, when the running calls have ended, and then the drafts ended. Nothing of another workspace changes.
func TestBegin(t *testing.T) {
	w := newWorld(t)
	a, b := w.workspace("alice"), w.workspace("bob")
	w.used(a)
	w.used(b)
	w.calls(a)
	other := w.rows(b)
	w.kept = 1

	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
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
	w.fix.Exec(`UPDATE `+w.fix.Ident("workspace_removals")+` SET closed_at = now() - interval '6 days' WHERE workspace_id = $1`, string(a))
	w.round(removal.LogAgain, removal.LogAgain)
	if got := w.connections(a); got != untouched || w.tries != 0 {
		t.Errorf("in the grace period: %s, drafts to be ended %d times", got, w.tries)
	}

	w.due(a, "rows")
	w.round(time.Millisecond, time.Second)
	if got := w.connections(a); got != untouched || w.tries != 0 {
		t.Errorf("while calls run: %s, drafts to be ended %d times", got, w.tries)
	}
	if err := w.idn.UndoRemoval(t.Context(), a, 2, nil, store.HomeEntry{}); err == nil {
		t.Fatal("restored although its connections are about to be stopped")
	}
	w.fix.Exec(`DELETE FROM call_starts`)
	w.round(time.Second, time.Minute) // a draft is left
	if got := w.connections(a); got != stopped {
		t.Errorf("when they have ended: %s", got)
	}
	for name, sum := range w.rows(b) {
		if sum != other[name] {
			t.Errorf("%s of the other workspace changed", name)
		}
	}
	w.kept = 0
	w.due(a, "log")
	w.round(0, 0)
	if w.last != 0 {
		t.Error("drafts were given up while there was time")
	}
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
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	first := until()
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	w.order(removal.Order{Workspace: a, By: "Olga"})
	w.order(removal.Order{Workspace: a, By: "Oleg"})
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	var ke *kelso.Error
	if err := w.remover().Begin(t.Context(), removal.Order{Workspace: a, By: "app_one", Kid: "k1", NoGrace: true}); !errors.As(err, &ke) || ke.Code != problem.WorkspaceDeleting || ke.Detail != "by_operator" || ke.Final {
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
	w.order(removal.Order{Workspace: b, By: "app_one", Kid: "k1"})
	w.order(removal.Order{Workspace: b, By: "app_one", Kid: "k1", NoGrace: true})
	if got := w.says(b); got != "closed/1 closed/1 deleting/by_app/1" {
		t.Errorf("the app's own without the rest of the grace period: %s", got)
	}
	if err := w.remover().Restore(t.Context(), a, "Olga", ""); !final(err) {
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
		"an ordinary one by an app":     {removal.Order{Workspace: ordinary, By: "app_one", Kid: "k1"}, problem.NotFound},
		"another app's":                 {removal.Order{Workspace: a, By: "app_two", Kid: "k1"}, problem.NotFound},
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
	if err := w.remover().Restore(t.Context(), a, "app_one", "k1"); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("one that isn't being deleted: %v", err)
	}
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	w.round(removal.LogAgain, removal.LogAgain)
	w.woken.Store(0)
	w.must(w.remover().Restore(t.Context(), a, "app_one", "k1"))
	if got := w.says(a); got != "open/2 open/2 creating/1" || w.woken.Load() != 1 {
		t.Errorf("restored: %s, the job was woken %d times", got, w.woken.Load())
	}
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("managed_workspaces")+` WHERE workspace_id = $1 AND suspended_by_app`, string(a)); n != 1 {
		t.Error("the app's suspension is gone")
	}
	w.works(a, 0)
	if got := w.connections(a); got != untouched || w.tries != 0 {
		t.Errorf("a restore gave back %s, and drafts were to be ended %d times", got, w.tries)
	}
	w.append(a, 9)
	w.round(0, 0) // nothing is left to do
	if n := w.fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND convert_from(body, 'UTF8') LIKE '%'||$2||'%'`, string(a), removal.EventRestored); n != 1 {
		t.Errorf("the workspace's own log tells of %d restores", n)
	}

	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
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
	if err := w.remover().Restore(t.Context(), a, "app_one", "k1"); !final(err) {
		t.Errorf("after the grace period: %v", err)
	}
}

// What the operator deleted, or ordered too, no app restores, also when that order comes at the last moment.
func TestAnAppDoesNotRestoreTheOperatorsDeletion(t *testing.T) {
	w := newWorld(t)
	for i, name := range []string{"alice", "bob", "carol", "dave"} {
		wsp := w.workspace(name)
		w.order(removal.Order{Workspace: wsp, By: "app_one", Kid: "k1"})
		if i == 0 {
			w.order(removal.Order{Workspace: wsp, By: "Olga"})
			var ke *kelso.Error
			if err := w.remover().Restore(t.Context(), wsp, "app_one", "k1"); !errors.As(err, &ke) || ke.Code != problem.WorkspaceDeleting || ke.Detail != "by_operator" || ke.Final {
				t.Errorf("the app's restore: %v", err)
			}
			if got := w.says(wsp); got != "closed/1 closed/1 deleting/by_operator/1/restorable" {
				t.Errorf("after it: %s", got)
			}
			w.must(w.remover().Restore(t.Context(), wsp, "Olga", ""))
			continue
		}
		var wg sync.WaitGroup
		var ordered, restored error
		wg.Go(func() { ordered = w.remover().Begin(t.Context(), removal.Order{Workspace: wsp, By: "Olga"}) })
		wg.Go(func() { restored = w.remover().Restore(t.Context(), wsp, "app_one", "k1") })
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
	w.must(w.idn.BeginRemoval(t.Context(), a, 1, removal.Grace, 0, "app_one", nil, store.HomeEntry{}))
	w.round(removal.LogAgain, removal.LogAgain)
	if got := w.says(a); got != "closed/1 closed/1 deleting/by_app/1/restorable" {
		t.Errorf("the deletion: %s", got)
	}
	w.works(a, 0)
	w.must(w.idn.UndoRemoval(t.Context(), a, 2, byAppOne, store.HomeEntry{}))
	// Ordered again before any round: the restore is finished on the way.
	w.order(removal.Order{Workspace: a, By: "Olga"})
	if got := w.says(a); got != "closed/3 closed/3 deleting/by_operator/2/restorable" {
		t.Errorf("deleted again: %s", got)
	}
	w.must(w.idn.UndoRemoval(t.Context(), a, 4, nil, store.HomeEntry{}))
	w.round(0, 0)
	if got := w.says(a); got != "open/4 open/4 active/2" {
		t.Errorf("the restore: %s", got)
	}

	// Restored before the deletion had reached the workspace's own side. What it ends is ended all the same, and a step of it that
	// comes late changes nothing.
	b := w.workspace("bob")
	w.used(b)
	w.must(w.idn.BeginRemoval(t.Context(), b, 1, removal.Grace, 0, "app_one", nil, store.HomeEntry{}))
	list, err := w.idn.Removals(t.Context())
	if w.must(err); len(list) != 1 {
		t.Fatalf("deletions: %+v", list)
	}
	w.must(w.remover().Restore(t.Context(), b, "app_one", "k1"))
	for name, step := range map[string]error{
		"closing":              w.remover().CloseAndStop(t.Context(), list[0]),
		"ending sign-ins":      w.idn.EndSignIns(t.Context(), b, list[0].Generation),
		"stopping connections": w.remover().Settle(t.Context(), list[0]),
	} {
		if step == nil {
			t.Errorf("%s after the restore went through", name)
		}
	}
	if got := w.says(b); got != "open/2 open/2 active/1" {
		t.Errorf("restored: %s", got)
	}
	if got := w.connections(b); !strings.HasPrefix(got, "active active 0 -1") {
		t.Errorf("its connections: %s", got)
	}
	w.works(b, 0)
	if !slices.Contains(w.withdrawn, b) {
		t.Error("the approvals that waited weren't cancelled")
	}
}

// While what a deletion ends can't be ended, the workspace isn't opened again: it stays in deletion, and can be restored later.
func TestARestoreWaitsForWhatTheDeletionEnds(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	w.must(w.idn.BeginRemoval(t.Context(), a, 1, removal.Grace, 0, "app_one", nil, store.HomeEntry{}))
	withdraw := w.cfg.Withdraw
	w.cfg.Withdraw = func(context.Context, core.WorkspaceID, []string) error { return errors.New("not now") }
	if err := w.remover().Restore(t.Context(), a, "app_one", "k1"); err == nil {
		t.Error("restored with approvals that still wait")
	}
	if got := w.says(a); got != "closed/1 closed/1 deleting/by_app/1/restorable" {
		t.Errorf("after the attempt: %s", got)
	}
	w.cfg.Withdraw = withdraw
	w.must(w.remover().Restore(t.Context(), a, "app_one", "k1"))
	if got := w.says(a); got != "open/2 open/2 active/1" {
		t.Errorf("restored: %s", got)
	}
	w.works(a, 0)
}

// The same order given twice at one moment is one order, and the log tells of one.
func TestSameOrderAtOnce(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	both := func(order func() error) {
		t.Helper()
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				// Whoever comes late to a restore is told so.
				if err := order(); err != nil && kelso.CodeOf(err) != problem.Conflict {
					t.Error(err)
				}
			})
		}
		wg.Wait()
	}
	begin := func(noGrace bool) func() error {
		return func() error {
			return w.remover().Begin(t.Context(), removal.Order{Workspace: a, By: "app_one", Kid: "k1", NoGrace: noGrace})
		}
	}
	both(begin(false))
	both(func() error { return w.remover().Restore(t.Context(), a, "app_one", "k1") })
	both(begin(false))
	both(begin(true))
	if got, want := w.events(a), strings.Join([]string{removal.EventBegun, removal.EventRestored, removal.EventBegun, removal.EventBegun}, " "); got != want {
		t.Errorf("told the home workspace's log %q, want %q", got, want)
	}

	// Both read how the workspace stood before either was recorded, so both carry the same number.
	b := w.workspace("bob")
	told := store.HomeEntry{Home: w.home, Entry: []byte(`{"event":"told","fields":{"workspace":"` + string(b) + `"}}`)}
	for range 2 {
		w.must(w.idn.BeginRemoval(t.Context(), b, 1, removal.Grace, 0, "app_one", byAppOne, told))
	}
	for range 2 {
		w.must(w.idn.UndoRemoval(t.Context(), b, 2, byAppOne, told))
	}
	if got := w.events(b); got != "told told" {
		t.Errorf("a deletion and a restore, each twice, are in the log as %q", got)
	}
}

// A key that is being retired while an app orders a deletion is gone for it: the order waits for the change, and sees it.
func TestOrderWaitsForAKeyBeingRetired(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	retired := storetest.RetiringKey(t, w.db, "app_one", "k1")
	ordered := make(chan error, 1)
	go func() {
		ordered <- w.remover().Begin(t.Context(), removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	}()
	for w.fix.Count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'
		AND query LIKE '%HoldManagingAppForOrder%'`) == 0 {
		select {
		case err := <-ordered:
			t.Fatalf("it didn't wait: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	retired()
	if err := <-ordered; kelso.CodeOf(err) != problem.Unauthenticated {
		t.Errorf("ordered with a retired key: %v", err)
	}
	if got := w.events(a); got != "" {
		t.Errorf("told the home workspace's log %q", got)
	}
	// Nor with a key for other things, or with none.
	for _, kid := range []string{"a1", ""} {
		if err := w.remover().Begin(t.Context(), removal.Order{Workspace: a, By: "app_one", Kid: kid}); kelso.CodeOf(err) != problem.Unauthenticated {
			t.Errorf("ordered with the key %q: %v", kid, err)
		}
	}
}

// A restore stops right after its record, and before it goes on the operator orders the deletion again. It must not open the
// workspace's own side at the number of that deletion, which could never close it then. The deletion goes on, and the operator
// can restore it.
func TestARestoreMeetsANewOrder(t *testing.T) {
	w := newWorld(t)
	for i, wsp := range []core.WorkspaceID{w.workspace("alice"), w.workspace("bob")} {
		w.used(wsp)
		w.order(removal.Order{Workspace: wsp, By: "app_one", Kid: "k1"})
		w.must(w.idn.UndoRemoval(t.Context(), wsp, 2, byAppOne, store.HomeEntry{}))
		w.must(w.idn.BeginRemoval(t.Context(), wsp, 3, removal.Grace, 0, "Olga", nil, store.HomeEntry{}))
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
		w.must(w.remover().Restore(t.Context(), wsp, "Olga", ""))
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
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	w.must(w.idn.UndoRemoval(t.Context(), a, 2, byAppOne, store.HomeEntry{}))
	w.must(w.idn.BeginRemoval(t.Context(), a, 3, removal.Grace, 0, "Olga", nil, store.HomeEntry{})) // and that gateway ends here too
	var ke *kelso.Error
	if err := w.remover().Begin(t.Context(), removal.Order{Workspace: a, By: "app_one", Kid: "k1", NoGrace: true}); !errors.As(err, &ke) || ke.Detail != "by_operator" {
		t.Errorf("the app ends the grace period of the operator's deletion: %v", err)
	}
	if err := w.remover().Restore(t.Context(), a, "app_one", "k1"); !errors.As(err, &ke) || ke.Detail != "by_operator" {
		t.Errorf("the app restores the operator's deletion: %v", err)
	}
	if got := w.says(a); !strings.HasPrefix(got, "closed/3") {
		t.Errorf("after it: %s", got)
	}

	w.order(removal.Order{Workspace: b, By: "Olga"})
	w.must(w.idn.UndoRemoval(t.Context(), b, 2, nil, store.HomeEntry{}))
	w.order(removal.Order{Workspace: b, By: "app_one", Kid: "k1"})
	if got := w.says(b); got != "closed/3 closed/3 deleting/by_app/2/restorable" {
		t.Errorf("the app's own deletion: %s", got)
	}
	w.must(w.remover().Restore(t.Context(), b, "app_one", "k1"))

	// One that can't be finished stops the next order before anything of it is written.
	w.order(removal.Order{Workspace: b, By: "app_one", Kid: "k1"})
	w.must(w.idn.UndoRemoval(t.Context(), b, 6, byAppOne, store.HomeEntry{}))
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
	var late, first []string
	w.cfg.Withdraw = func(ctx context.Context, wsp core.WorkspaceID, ids []string) error {
		w.cfg.Withdraw = func(_ context.Context, _ core.WorkspaceID, ids []string) error { // the restore's own, before it opens
			first = ids
			return nil
		}
		w.must(w.remover().Restore(ctx, wsp, "app_one", "k1"))
		hold("apr_new")
		late = ids
		return nil
	}
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	for by, got := range map[string][]string{"the late gateway": late, "the restore": first} {
		if !slices.Equal(got, []string{"apr_old"}) {
			t.Errorf("%s cancelled %v", by, got)
		}
	}
}

// A restore is asked for in time, and waits for the mark until the grace period is over. It is refused then.
func TestARestoreThatWaitsTooLong(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	var restored error
	done := make(chan struct{})
	w.must(storetest.HoldRemoval(t.Context(), w.idn, a, func() error {
		go func() { defer close(done); restored = w.remover().Restore(t.Context(), a, "app_one", "k1") }()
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

// A log that can't be signed to its end is found out at once, and said once, while the workspace can still be restored; also when
// it breaks later in the grace period. A draft whose broker is away hides that no more than anything else.
func TestABrokenLogIsFoundInTime(t *testing.T) {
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
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})

	w.must(os.Rename(pin, saved))
	r := w.remover()
	fails(r, 1)
	if got := w.connections(a); !strings.Contains(got, "active active") {
		t.Errorf("connections were stopped for a deletion that can't end: %s", got)
	}
	time.Sleep(time.Second) // the pause after the failure
	fails(r, 1)
	w.must(os.Rename(saved, pin))

	w.round(removal.LogAgain, removal.LogAgain)
	for _, table := range []string{"workspace_fences", w.fix.Ident("workspace_removals")} {
		w.fix.Exec(`UPDATE `+table+` SET rows_after = now() + interval '5 min' WHERE workspace_id = $1`, string(a))
	}
	w.round(4*time.Minute, 5*time.Minute)
	w.must(os.Rename(pin, saved))
	fails(w.remover(), 2)
	if w.tries != 0 {
		t.Error("drafts were to be ended")
	}
	w.must(w.remover().Restore(t.Context(), a, "app_one", "k1"))
	if got := w.says(a); !strings.HasPrefix(got, "open/2 open/2") {
		t.Errorf("restored: %s", got)
	}
}

// Nothing is ended that a restore can't give back before the deletion is final: a restore that comes after the grace period, but
// before that, still finds everything.
func TestNothingEndsBeforeItIsFinal(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	w.kept = 1
	w.must(w.cfg.Audit.Finish(t.Context(), a))
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	before := w.connections(a)
	w.due(a, "rows")
	w.must(os.Rename(filepath.Join(w.pins, string(a)+".pin"), filepath.Join(w.pins, "away"))) // so its log can't be signed to the end
	if _, err := w.remover().Round(t.Context()); !errors.Is(err, audit.ErrNotAdopted) {
		t.Fatalf("the round said %v", err)
	}
	if got := w.connections(a); got != before || !strings.Contains(got, "active active") || w.tries != 0 {
		t.Errorf("connections: %s, before: %s; asked %d times to end drafts", got, before, w.tries)
	}
}

func TestExpiredDeletionsAreNamedOnStartup(t *testing.T) {
	w := newWorld(t)
	expired, future := w.workspace("alice"), w.workspace("bob")
	w.begin(expired, 0)
	w.begin(future, time.Hour)
	w.pool = func(core.WorkspaceID) (bool, error) { return false, nil }
	var log bytes.Buffer
	w.cfg.Log = slog.New(slog.NewTextHandler(&log, nil))
	r := w.remover()
	for range 2 {
		_, err := r.Round(t.Context())
		w.must(err)
	}
	message := "a pending workspace deletion is past its grace period and will continue; it cannot be restored"
	var announcements []string
	for _, line := range strings.Split(log.String(), "\n") {
		if strings.Contains(line, message) {
			announcements = append(announcements, line)
		}
	}
	if len(announcements) != 1 || !strings.Contains(announcements[0], "workspace="+string(expired)) || strings.Contains(announcements[0], string(future)) {
		t.Errorf("startup announcements: %v", announcements)
	}
}

// The workspace's store in a broker pool, and the credentials in it, go before anything of the workspace is sealed, however long the
// pool is away. Its word counts only at the connection it was given at: a pool that came back from a backup since has the store again.
func TestTheDeletionWaitsForTheStore(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.begin(a, 0)
	waits := func(when string) {
		t.Helper()
		w.round(-1, -1)
		if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1 AND final_at IS NOT NULL
			AND num_nonnulls(credentials, credentials_destroyed_at, outside_at, sealed_at) = 0`, string(a)); n != 1 {
			t.Errorf("%s: the record says more than that the deletion is final", when)
		}
		if n := w.fix.Count(`SELECT count(*) FROM workspace_fences WHERE workspace_id = $1 AND state = 'closed' AND outside_at IS NULL`, string(a)); n != 1 {
			t.Errorf("%s: the workspace isn't closed any more", when)
		}
	}
	w.pool = func(core.WorkspaceID) (bool, error) { return false, nil }
	waits("the pool is away")
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("pool_stores")+` WHERE workspace_id = $1 AND state = 'removing'`, string(a)); n != 1 {
		t.Error("the store isn't ordered removed")
	}
	_, err := w.pools.Gone(t.Context(), a, 1, time.Now(), func(brokerpools.Store) bool { return true }, nil)
	w.must(err)
	w.fix.Exec(`UPDATE ` + w.fix.Ident("broker_pools") + ` SET epoch = 2`)
	waits("the pool connected again")
	w.pool = func(core.WorkspaceID) (bool, error) { return true, nil }
	before := time.Now().Add(-time.Second)
	w.round(week-time.Hour, week)
	if got := w.credentials(a); got != "destroyed/true/0/0" {
		t.Errorf("the record and the home log say %s", got)
	}
	at, _ := w.fix.Scalar(`SELECT credentials_destroyed_at FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, string(a)).(time.Time)
	if at.Before(before) || at.After(time.Now()) {
		t.Errorf("destroyed at %v", at)
	}
}

// credentials returns what the record and the entry in the home workspace's log say became of the workspace's credentials: the
// word, whether there is a time, and how many authorizations were and weren't ended at their services.
func (w *world) credentials(wsp core.WorkspaceID) string {
	w.t.Helper()
	s, _ := w.fix.Scalar(`SELECT concat_ws('/', r.credentials, (r.credentials_destroyed_at IS NOT NULL)::text, o.entry -> 'fields' ->> 'ended_at_service',
			o.entry -> 'fields' ->> 'not_ended_at_service', o.entry -> 'fields' ->> 'browser_profiles_left')
		FROM `+w.fix.Ident("workspace_removals")+` r JOIN `+w.fix.Ident("audit_outbox")+` o ON o.workspace_id = $1 AND o.entry ->> 'event' = $3
			AND o.entry -> 'fields' ->> 'workspace' = r.workspace_id AND o.entry -> 'fields' ->> 'credentials' = r.credentials
		WHERE r.workspace_id = $2`, string(w.home), string(wsp), removal.EventCredentials).(string)
	return s
}

// The record says of the credentials what kelso knows, and gives a time only when every one was destroyed by a pool's word. What
// nobody can confirm doesn't hold the deletion up.
func TestTheRecordSaysWhatBecameOfTheCredentials(t *testing.T) {
	const (
		broker = `INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
			VALUES ('@w', 'brk_own', 'bgr_a', '\x00', '\x00', '\x00', '@s', 'sas', 'join_own')`
		former = `INSERT INTO @i.former_pool_stores (enrolment_id, workspace_id, pool_id, app_id, broker_id, state, replaced_at)
			VALUES ('enr_former', '@w', 'brk_pool', 'app_one', 'brk_former', '@s', now())`
		noStore = `DELETE FROM @i.pool_stores WHERE workspace_id = '@w'`
	)
	for name, c := range map[string]struct {
		set  []string
		want string
	}{
		"a store": {nil, "destroyed/true/0/0"},
		"and a former one that went": {[]string{strings.ReplaceAll(former, "@s", "removed"),
			`UPDATE @i.former_pool_stores SET gone_epoch = 1, gone_at = now() WHERE enrolment_id = 'enr_former'`}, "destroyed/true/0/0"},
		"and one the operator settled": {[]string{strings.ReplaceAll(former, "@s", "active"),
			`UPDATE @i.former_pool_stores SET settled_at = now() WHERE enrolment_id = 'enr_former'`}, "not_confirmed/false/0/0"},
		"and a broker of their own":      {[]string{strings.ReplaceAll(broker, "@s", "active")}, "not_confirmed/false/0/0"},
		"and a broker that never got in": {[]string{strings.ReplaceAll(broker, "@s", "pending")}, "destroyed/true/0/0"},
		"a store that was never made":    {[]string{`UPDATE @i.pool_stores SET state = 'wanted', enrolment_id = NULL, broker_id = NULL, sealing_pub = NULL WHERE workspace_id = '@w'`}, "none/false/0/0"},
		"a store that its host removes":  {[]string{`UPDATE @i.pool_stores SET app_id = '' WHERE workspace_id = '@w'`}, "not_confirmed/false/0/0"},
		"a broker of their own":          {[]string{noStore, strings.ReplaceAll(broker, "@s", "active")}, "not_confirmed/false/0/0"},
		"one that was revoked":           {[]string{noStore, strings.ReplaceAll(broker, "@s", "revoked")}, "not_confirmed/false/0/0"},
		"nobody ever had any":            {[]string{noStore}, "none/false/0/0"},
		"two services": {[]string{strings.ReplaceAll(broker, "@s", "active"),
			`UPDATE connections SET broker_id = 'brk_own', connector = CASE id WHEN 'con_active' THEN 'github' ELSE 'slack' END WHERE workspace_id = '@w' AND id IN ('con_active', 'con_disabled')`}, "not_confirmed/false/0/2"},
		"an odd service name": {[]string{strings.ReplaceAll(broker, "@s", "active"),
			`UPDATE connections SET broker_id = 'brk_own', connector = 'Odd service / legacy' WHERE workspace_id = '@w' AND id = 'con_active'`}, "not_confirmed/false/0/1"},
		"an abandoned creation": {[]string{strings.ReplaceAll(broker, "@s", "active"),
			`UPDATE connections SET broker_id = 'brk_own', status = 'removed', label = id WHERE workspace_id = '@w' AND id = 'con_pending'`}, "not_confirmed/false/0/0"},
		"connections, one of them removed": {[]string{strings.ReplaceAll(broker, "@s", "active"),
			`UPDATE connections SET broker_id = 'brk_own', connector = 'github' WHERE workspace_id = '@w' AND id IN ('con_active', 'con_disabled')`,
			`UPDATE connections SET status = 'removed' WHERE workspace_id = '@w' AND id = 'con_disabled'`}, "not_confirmed/false/0/2"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.workspace("alice")
			w.used(a)
			for _, sql := range c.set {
				w.fix.Exec(strings.NewReplacer("@w", string(a), "@i.", w.db.IdentitySchema+".").Replace(sql))
			}
			w.begin(a, 0)
			w.round(week-time.Hour, week)
			if got := w.credentials(a); got != c.want {
				t.Errorf("the record and the home log say %q, want %q", got, c.want)
			}
			if name == "an odd service name" {
				n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1
                    AND service_access @> '[{"service":"Odd service / legacy","not_ended":1,"page":""}]'`, string(a))
				if n != 1 {
					t.Fatal("odd service name held up the deletion or lost its guidance")
				}
			}
			if name == "two services" {
				n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1
                    AND jsonb_array_length(service_access) = 2 AND service_access @> '[{"service":"github","not_ended":1},{"service":"slack","not_ended":1}]'`, string(a))
				if n != 1 {
					t.Fatal("accesses were not grouped by service")
				}
			}
			if name == "an abandoned creation" {
				n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1 AND service_access = '[]'`, string(a))
				if n != 1 {
					t.Fatal("an abandoned creation became service access")
				}
			}
			if name == "connections, one of them removed" {
				// The workspace rows have gone; its permanent record and home log still agree without any account identity.
				n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` r
                    JOIN `+w.fix.Ident("audit_outbox")+` o ON o.entry->>'event' = $2 AND o.entry->'fields'->>'workspace' = r.workspace_id
                    WHERE r.workspace_id = $1 AND r.service_access = o.entry->'fields'->'service_access'
                    AND jsonb_array_length(r.service_access) = 1
                    AND r.service_access->0->>'service' = 'github' AND r.service_access->0->>'not_ended' = '2'
                    AND r.service_access->0->>'page' = 'https://github.com/settings/applications'
                    AND r.service_access->0->>'ended' = '0' AND r.service_access->0->>'not_known' = '0'
                    AND (r.service_access->0) - 'service' - 'not_ended' - 'ended' - 'not_known' - 'page' - 'instructions' = '{}'`, string(a), removal.EventCredentials)
				if n != 1 {
					t.Fatalf("missing permanent service guidance: %d", n)
				}
			}
		})
	}
}

// The pool is revoked and the operator settles the store. The deletion goes on, and doesn't say that the credentials are gone.
func TestASettledStoreIsNotADestroyedOne(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.pool = func(core.WorkspaceID) (bool, error) { return false, nil }
	w.begin(a, 0)
	w.round(-1, -1)
	w.fix.Exec(`UPDATE ` + w.fix.Ident("broker_pools") + ` SET status = 'revoked'`)
	w.must(w.pools.Settle(t.Context(), a, time.Now()))
	w.round(week-time.Hour, week)
	if got := w.credentials(a); got != "not_confirmed/false/0/0" {
		t.Errorf("the record and the home log say %s", got)
	}
}

// Whatever the job believes, the database refuses to go on before the store has ended.
func TestTheDatabaseLooksForTheStore(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.begin(a, 0)
	w.cfg.EndStore = func(context.Context, core.WorkspaceID) (bool, error) { return true, nil }
	if _, err := w.remover().Round(t.Context()); err == nil || !strings.Contains(err.Error(), "its store in a broker pool hasn't ended") {
		t.Fatalf("the round said %v", err)
	}
	if got := w.says(a); !strings.HasPrefix(got, "closed/1 closed/1") {
		t.Errorf("after it: %s", got)
	}
}

// workers gives the workspace two browser hosts with a profile on each.
func (w *world) workers(wsp core.WorkspaceID) {
	w.t.Helper()
	for host, con := range map[string]string{"brh_a": "con_active", "brh_b": "con_disabled"} {
		w.fix.Exec(`INSERT INTO browser_hosts SELECT (jsonb_populate_record(NULL::browser_hosts, jsonb_build_object('workspace_id', $1::text, 'id', $2::text, 'name', $2::text,
			'status', 'active', 'scope', 'shared', 'key_id', 'brk_' || $2::text, 'identity_pub', '\x' || repeat('00', 32), 'join_token_id', 'join_b', 'join_gid', '\x00', 'sas', 's', 'version', 'v',
			'registered_from', '', 'connection', 0, 'last_connection', 0, 'events_stored', 0, 'created_at', now()))).*`, string(wsp), host)
		w.fix.Exec(`UPDATE connections SET broker_group_id = NULL, connector = 'browser', browser_host_id = $2 WHERE workspace_id = $1 AND id = $3`, string(wsp), host, con)
		w.fix.Exec(`INSERT INTO browser_profiles (workspace_id, connection_id, hosts, max_file_bytes) VALUES ($1, $2, '{example.test}', 0)`, string(wsp), con)
	}
}

// Every browser host gets the order to delete the workspace's profiles once the deletion is final, and the deletion waits for the word
// of each. One that is away holds up neither the other nor the store in the pool, and the error says what helps. One that confirmed
// isn't asked again, so it may be switched off.
func TestTheDeletionWaitsForTheBrowserHosts(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	w.workers(a)
	w.begin(a, time.Hour)
	w.round(time.Minute, time.Hour) // w.host is nil: no order during the grace period

	var mu sync.Mutex
	var asked []string
	away := true
	w.host = func(id string) error {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, id)
		if id == "brh_b" && away {
			return errors.New("no answer")
		}
		return nil
	}
	w.due(a, "rows")
	_, err := w.remover().Round(t.Context())
	if err == nil || strings.Contains(err.Error(), "brh_a") || !strings.Contains(err.Error(), "brh_b hasn't confirmed that it deleted its 1 profiles (no answer)") ||
		!strings.Contains(err.Error(), "admin browser-gone --workspace "+string(a)+" --worker brh_b") {
		t.Fatalf("the round said %v", err)
	}
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("pool_stores")+` WHERE workspace_id = $1 AND state = 'removed'`, string(a)); n != 1 || !strings.HasPrefix(w.says(a), "closed/1 closed/1") {
		t.Errorf("%d stores removed, %s", n, w.says(a))
	}
	slices.Sort(asked)
	if !slices.Equal(asked, []string{"brh_a", "brh_b"}) {
		t.Errorf("asked %v", asked)
	}
	asked, away = nil, false
	before := time.Now()
	w.round(week-time.Hour, week)
	if !slices.Equal(asked, []string{"brh_b"}) {
		t.Errorf("then asked %v", asked)
	}
	if got := w.credentials(a); got != "destroyed/true/0/0" {
		t.Errorf("the record and the home log say %s", got)
	}
	// The pool confirmed in the round before.
	if n := w.fix.Count(`SELECT count(*) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1 AND credentials_destroyed_at >= $2`, string(a), before); n != 1 {
		t.Error("the record has a time before the last host confirmed")
	}
}

// A host that isn't let in can't get the order, and only the word that it doesn't come back ends the wait. Then the record doesn't say
// that the credentials are gone, and the home log counts the profiles of that host alone.
func TestABrowserHostThatIsGoneIsNotAConfirmation(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	w.workers(a)
	w.fix.Exec(`UPDATE browser_hosts SET status = 'removed', withdrawn_by = 'Olga', withdrawn_at = now() WHERE id = 'brh_b'`)
	w.host = func(id string) error {
		if id != "brh_a" {
			t.Errorf("%s was asked", id)
		}
		return nil
	}
	w.begin(a, 0)
	if _, err := w.remover().Round(t.Context()); err == nil || !strings.Contains(err.Error(), "brh_b hasn't confirmed that it deleted its 1 profiles (it is removed") {
		t.Fatalf("the round said %v", err)
	}
	w.fix.Exec(`UPDATE browser_hosts SET status = 'gone'`) // also the one that confirmed
	w.round(week-time.Hour, week)
	if got := w.credentials(a); got != "not_confirmed/false/0/0/1" {
		t.Errorf("the record and the home log say %s", got)
	}
}

// Sign-ins in browser profiles are credentials: where a browser host had the only ones, they were destroyed and not "none".
func TestProfilesAloneAreCredentialsToo(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	w.workers(a)
	w.fix.Exec(`DELETE FROM `+w.fix.Ident("pool_stores")+` WHERE workspace_id = $1`, string(a))
	w.host = func(string) error { return nil }
	w.begin(a, 0)
	w.round(week-time.Hour, week)
	if got := w.credentials(a); got != "destroyed/true/0/0" {
		t.Errorf("the record and the home log say %s", got)
	}
}

// The record outlives the workspace, so the database itself takes nothing of a scheduled item but its connection and time, only for the
// deletion that runs, and nothing once its step "drafts" is done.
func TestTheRecordTakesOnlyConnectionAndTime(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.begin(a, 0)
	record := func(gen, n int, items string) error {
		return storetest.TryAdmin(t, w.db, fmt.Sprintf(`SELECT %s('%s', %d, %d, '%s')`, w.fix.Ident("kelso_removal_scheduled"), a, gen, n, items))
	}
	says := func() string {
		s, _ := w.fix.Scalar(`SELECT concat_ws(' ', scheduled_left, scheduled_items) FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, string(a)).(string)
		return s
	}
	gen := w.fix.Count(`SELECT generation FROM `+w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, string(a))
	for _, items := range []string{`{}`, `null`, `["con_a"]`, `[{}]`, `[{"acts_at": null}]`, `[{"connection": "con_a", "item": "Q1"}]`, `[{"connection": {"text": "hello"}}]`, `[{"connection": null}]`,
		`[{"connection": "con_a", "acts_at": "hello"}]`, `[{"connection": "con_a", "acts_at": 5}]`, `[{"connection": "con_a", "acts_at": "now"}]`,
		`[{"connection": "con_a"}, {"connection": "con_a", "text": "hello"}]`} {
		if err := record(gen, 1, items); err == nil || !strings.Contains(err.Error(), "bad arguments") {
			t.Errorf("%s: %v", items, err)
		}
	}
	if err := record(gen+1, 1, `[{"connection": "con_a"}]`); err != nil || says() != "" {
		t.Errorf("for another deletion: %v, the record says %s", err, says())
	}
	const good = `[{"connection": "con_a", "acts_at": "2030-01-02T03:04:05.123456Z"}, {"connection": "con_a", "acts_at": null}, {"connection": "con_b"}]`
	if err := record(gen, 3, good); err != nil || !strings.HasPrefix(says(), "3 ") {
		t.Errorf("%v, the record says %s", err, says())
	}
	was := says()
	w.fix.Exec(`UPDATE `+w.fix.Ident("workspace_removals")+` SET drafts_in = generation WHERE workspace_id = $1`, string(a))
	if err := record(gen, 1, `[{"connection": "con_late"}]`); err != nil || says() != was {
		t.Errorf("after the step: %v, the record says %s", err, says())
	}
}

// A call that hangs and a draft that can't be ended hold a deletion up only for a time: then the call is named and the
// connections are stopped, and the draft is given up a day after the grace period.
func TestWhatNeverEndsIsNamed(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	w.calls(a)
	w.kept = 1
	const left = `INSERT INTO kept_items (workspace_id, connection_id, op, item, input, renew_at, next_try, call_id, chain, created_at, ending_since, left_code, acts_at) `
	w.fix.Exec(left+`VALUES ($1, 'con_active', 'o', 'Q_late', '{"channel": "C1", "text": "hello"}', now(), now(), 'call_a', '{usr_a}', now(), now(), 'broker_revoked', '2030-01-02T03:04:05Z'),
		($1, 'con_active', 'o', $2, '{}', now(), now(), 'call_b', '{usr_a}', now(), now(), 'broker_revoked', NULL)`, string(a), pipeline.TentativeItem("call_b"))
	w.fix.Exec(left+`SELECT $1, 'con_active', 'o', 'Q' || n, '{}', now(), now(), 'call_a', '{usr_a}', now(), now(), 'broker_revoked', now() FROM generate_series(1, 100) n`, string(a))
	// For its app: a hundred and one that go out, one of an unknown time, and one that went out long before.
	w.fix.Exec(`INSERT INTO scheduled_left (workspace_id, connection_id, acts_at) SELECT $1, 'con_ended', CASE WHEN n > 0 THEN now() + n * interval '1 day' END
		FROM generate_series(0, 101) n UNION ALL SELECT $1, 'con_ended', now() - interval '30 days'`, string(a))
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1", NoGrace: true})
	w.over(a, 9*time.Minute)
	w.round(time.Millisecond, time.Second)
	w.over(a, 10*time.Minute)
	w.round(time.Second, time.Minute)
	if got := w.connections(a); strings.Contains(got, "active active") {
		t.Errorf("a connection still works: %s", got)
	}
	if n := w.fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND convert_from(body, 'UTF8') LIKE '%'||$2||'%'
		AND convert_from(content, 'UTF8') LIKE '%call_old%'`, string(a), removal.EventStopped); n != 1 {
		t.Errorf("%d entries name the call", n)
	}
	w.over(a, 23*time.Hour)
	w.round(time.Second, time.Minute)
	if w.last != 0 {
		t.Error("the draft was given up before its day was over")
	}
	w.over(a, 24*time.Hour)
	if _, err := w.remover().Round(t.Context()); err == nil || !strings.Contains(err.Error(), "haven't ended") || w.last != 1 {
		t.Errorf("then: %v, given up %d times", err, w.last)
	}
	items := `SELECT jsonb_array_elements(entry -> 'fields' -> 'items') i FROM ` + w.fix.Ident("audit_outbox") + `
		WHERE workspace_id = $1 AND entry ->> 'event' = $2 AND entry -> 'fields' ->> 'workspace' = $3`
	for what, c := range map[string]struct {
		where string
		want  int
	}{
		"every draft that is left":        {`i ->> 'connection' = 'con_active' AND i ->> 'code' = 'broker_revoked'`, 102},
		"the one at the service":          {`i ->> 'item' = 'Q_late' AND (i ->> 'acts_at')::timestamptz = '2030-01-02T03:04:05Z'`, 1},
		"the one whose id nobody learned": {`i ->> 'item' = '' AND NOT i ? 'acts_at'`, 1},
		"anything else of a draft":        {`i - 'connection' - 'code' - 'item' - 'acts_at' <> '{}'`, 0},
	} {
		if n := w.fix.Count(`SELECT count(*) FROM (`+items+`) x WHERE `+c.where, string(w.home), removal.EventDraftsLeft, string(a)); n != c.want {
			t.Errorf("%s: named %d times in the home workspace's log, want %d", what, n, c.want)
		}
	}
	// The record that outlives the workspace has the soonest of them for its app, with connection and time alone.
	record := `SELECT x.i, x.n FROM ` + w.fix.Ident("workspace_removals") + ` r, jsonb_array_elements(r.scheduled_items) WITH ORDINALITY x(i, n)
		WHERE r.workspace_id = $1 AND r.scheduled_left = 102`
	for where, want := range map[string]int{`true`: 100, `i - 'connection' - 'acts_at' <> '{}'`: 0,
		`i ->> 'connection' = 'con_ended' AND (i ->> 'acts_at')::timestamptz > now()`: 100} {
		if n := w.fix.Count(`SELECT count(*) FROM (`+record+`) x WHERE `+where, string(a)); n != want {
			t.Errorf("the record has %d where %s, want %d", n, where, want)
		}
	}
	if _, err := w.remover().Round(t.Context()); err == nil || strings.Count(w.events(a), removal.EventDraftsLeft) != 2 {
		t.Errorf("a round later: %v, entries %s", err, w.events(a))
	}
}

// A sealed log isn't pruned, so it may not stay longer than any operator can have contents kept.
func TestTheLogGoesBeforeItsContentsWould(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
	if n := w.fix.Count(`SELECT count(*) FROM workspace_fences WHERE workspace_id = $1 AND log_after < now() + $2 * interval '1 day'`, string(a), audit.MinRetentionDays); n != 1 {
		t.Error("the log stays longer than the shortest retention")
	}
}

// A browser at a provider can be ended only with the provider's key. So while one runs or may still run, its provider's
// connection isn't stopped and nothing outside is removed, however long it takes. An operator's word ends the wait, and the
// seal then goes by the same rule.
func TestBrowsersEndBeforeTheirProvidersKeyGoes(t *testing.T) {
	for name, c := range map[string]struct {
		set  string // the run's state as it is found
		open bool
	}{
		"end not confirmed":       {`state = 'ending', external_id = 'b1'`, true},
		"running":                 {`state = 'running', external_id = 'b1'`, true},
		"start unclear":           {`state = 'unclear'`, true},
		"start being sent":        {`state = 'sending'`, true},
		"freed early by a person": {`state = 'freed', freed_by = 'usr_a'`, true},
		"freed early, not over":   {`state = 'freed', freed_by = 'usr_a', over_at = now() + interval '1 h'`, true},
		"freed early, over":       {`state = 'freed', freed_by = 'usr_a', over_at = now() - interval '1 s'`, false},
		"freed by itself":         {`state = 'freed'`, false},
		"refused":                 {`state = 'refused'`, false},
		"ended":                   {`state = 'ended', external_id = 'b1'`, false},
		"saved":                   {`state = 'saved', external_id = 'b1'`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			a := w.workspace("alice")
			w.used(a)
			w.fix.Exec(`INSERT INTO browser_runs SELECT (jsonb_populate_record(NULL::browser_runs, jsonb_build_object('workspace_id', $1::text,
				'id', 'brr_a', 'provider_id', 'con_active', 'root', 'usr_a', 'holds', false, 'tries', 0, 'state', 'unclear', 'sent_at', now() - interval '3 h'))).*`, string(a))
			w.fix.Exec(`ALTER TABLE browser_runs DISABLE TRIGGER USER`)
			w.fix.Exec(`UPDATE browser_runs SET ` + c.set)
			w.fix.Exec(`ALTER TABLE browser_runs ENABLE TRIGGER USER`)
			asked, connections := 0, ""
			w.pool = func(core.WorkspaceID) (bool, error) {
				asked++
				connections = w.connections(a) // the rows go right after this
				return true, nil
			}
			const kept = "active active 0 -1, disabled disabled 1 0, pending disabled 1 1"
			w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1"})
			w.due(a, "rows")
			if c.open {
				w.round(time.Second, time.Minute)
				if got := w.connections(a); got != kept {
					t.Errorf("while it may run: %s", got)
				}
				w.over(a, 24*time.Hour)
				for range 2 {
					if _, err := w.remover().Round(t.Context()); err == nil || !strings.Contains(err.Error(), "brr_a at the provider con_active") {
						t.Fatalf("a day after the grace period: %v", err)
					}
				}
				if asked != 0 || w.says(a) != "closed/1 closed/1 deleting/by_app/1/restorable" {
					t.Fatalf("asked the pool %d times, %s", asked, w.says(a))
				}
				w.fix.Exec(`UPDATE browser_runs SET gone_by = 'Olga'`)
			}
			w.round(week-time.Hour, week) // for its log
			if asked != 1 || connections != stopped || !strings.HasPrefix(w.says(a), "sealed/1 sealed/1") {
				t.Errorf("asked the pool %d times with %q, now %s", asked, connections, w.says(a))
			}
		})
	}
}

// One that is found after the deletion became final is waited for too.
func TestABrowserThatIsFoundLate(t *testing.T) {
	w := newWorld(t)
	a := w.workspace("alice")
	w.used(a)
	asked, confirmed := 0, false
	w.pool = func(core.WorkspaceID) (bool, error) {
		asked++
		return confirmed, nil
	}
	w.order(removal.Order{Workspace: a, By: "app_one", Kid: "k1", NoGrace: true})
	w.round(-1, -1) // nobody has confirmed yet
	w.fix.Exec(`INSERT INTO browser_runs (workspace_id, id, provider_id, root, external_id, state, holds, sent_at)
		VALUES ($1, 'brr_late', 'con_active', 'usr_a', 'b1', 'ending', false, now())`, string(a))
	confirmed = true
	w.over(a, 24*time.Hour)
	if _, err := w.remover().Round(t.Context()); err == nil || !strings.Contains(err.Error(), "brr_late") || asked != 1 {
		t.Fatalf("asked the pool %d times: %v", asked, err)
	}
}
