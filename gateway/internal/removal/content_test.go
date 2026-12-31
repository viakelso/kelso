package removal_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/tlog"
)

// sealedLog makes a workspace with a call of each of these connections in its log and seals it. The first call is entry 4.
func (w *world) sealedLog(handle string, connections ...string) core.WorkspaceID {
	w.t.Helper()
	wsp := w.workspace(handle)
	w.must(w.st.WithWorkspace(w.t.Context(), wsp, func(q *store.Queries) error {
		for _, con := range connections {
			if err := w.cfg.Audit.Append(w.t.Context(), q, core.AuditEntry{Workspace: wsp, Kind: core.AuditCall, Event: "call", Time: time.Now(),
				Fields: map[string]any{"connection": con, "call": "call_" + con, "summary": "words of " + handle + " by " + con}}); err != nil {
				return err
			}
		}
		return nil
	}))
	w.begin(wsp, 0)
	w.round(week-time.Hour, week)
	return wsp
}

// contents are the numbers of the entries that still have a content or a salt of one.
func (w *world) contents(wsp core.WorkspaceID) string {
	w.t.Helper()
	s, _ := w.fix.Scalar(`SELECT coalesce(string_agg(seq::text, ' ' ORDER BY seq), '') FROM audit_entries
		WHERE workspace_id = $1 AND (content IS NOT NULL OR content_salt IS NOT NULL)`, string(wsp)).(string)
	return s
}

// evidence is everything of the log but its contents.
func (w *world) evidence(wsp core.WorkspaceID) string {
	w.t.Helper()
	s, _ := w.fix.Scalar(`SELECT md5(string_agg((to_jsonb(e) - 'content' - 'content_salt')::text, ' ' ORDER BY seq)) FROM audit_entries e
		WHERE workspace_id = $1`, string(wsp)).(string)
	return s
}

// verify verifies the log that stays, with the records of the home workspace or without them.
func (w *world) verify(wsp core.WorkspaceID, records bool) tlog.Report {
	w.t.Helper()
	var opts audit.VerifyOptions
	if records {
		var err error
		opts.ContentDeleted, err = w.cfg.Audit.SealedContentDeleted(w.t.Context(), w.home, wsp)
		w.must(err)
	}
	var pin audit.Pin
	w.must(json.Unmarshal([]byte(w.fix.Scalar(`SELECT jsonb_build_object('checkpoint', log_checkpoint, 'keys', log_keys)::text FROM `+
		w.fix.Ident("workspace_removals")+` WHERE workspace_id = $1`, string(wsp)).(string)), &pin))
	mem := audit.NewMemoryPins()
	w.must(mem.Save(w.t.Context(), wsp, pin))
	l, err := audit.New(w.st, w.km, audit.Config{Host: "kelso.test", Pins: mem})
	w.must(err)
	rep, _, err := l.VerifyLog(w.t.Context(), wsp, opts)
	w.must(err)
	return rep
}

// What came from one connection can go from a sealed log while everything else stays as it was, and the log still verifies:
// with the record, and only with it.
func TestContentsOfOneConnectionGo(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	a, b := w.sealedLog("alice", "con_one", "con_two", "con_one"), w.sealedLog("bob", "con_one")
	all, other, evidence := w.contents(a), w.contents(b), w.evidence(a)
	if !strings.HasPrefix(all, "1 2 3 4 5 6 ") {
		t.Fatalf("contents of %s: this test shows nothing", all)
	}
	const words = "words of alice by con_one"
	if found := storetest.TablesContaining(t, w.db, words); !slices.Equal(found, []string{"audit_entries"}) {
		t.Fatalf("the content is in %v: this test shows nothing", found)
	}
	order := removal.Contents{Workspace: a, Connection: "con_one", By: "Olga", Reason: "asked for by the service"}
	if n, err := w.remover().RemoveContents(ctx, order); err != nil || n != 2 {
		t.Fatalf("%d, %v", n, err)
	}
	if got, want := w.contents(a), strings.NewReplacer(" 4 ", " ", " 6 ", " ").Replace(all); got != want {
		t.Errorf("contents of %s are left, want %s", got, want)
	}
	if w.contents(b) != other {
		t.Error("another workspace's contents went")
	}
	if w.evidence(a) != evidence {
		t.Error("more than the contents changed")
	}
	if found := storetest.TablesContaining(t, w.db, words); len(found) > 0 {
		t.Errorf("the content is still in %v", found)
	}
	if rep := w.verify(a, true); !rep.OK() || !slices.Equal(rep.ContentDeleted, []uint64{4, 6}) || rep.Covered != rep.Entries {
		t.Errorf("with the record: %+v", rep)
	}
	rep := w.verify(a, false)
	if len(rep.Problems) != 2 || rep.Problems[0].Code != tlog.ProblemContentUnrecorded || rep.Problems[0].Seq != 4 || rep.Problems[1].Seq != 6 {
		t.Errorf("without the record: %+v", rep.Problems)
	}
	if home, _, err := w.cfg.Audit.VerifyLog(ctx, w.home, audit.VerifyOptions{}); err != nil || !home.OK() {
		t.Errorf("the log with the record: %+v, %v", home, err)
	}
	// It excuses no other entry, and nothing in another workspace.
	if deleted, err := w.cfg.Audit.SealedContentDeleted(ctx, w.home, a); err != nil || !deleted(4) || deleted(5) || !deleted(6) {
		t.Errorf("counts for other entries than 4 and 6, %v", err)
	}
	if deleted, err := w.cfg.Audit.SealedContentDeleted(ctx, w.home, b); err != nil || deleted(4) {
		t.Errorf("counts for another workspace too, %v", err)
	}
	// Asked again there is nothing to do and nothing to record.
	if n, err := w.remover().RemoveContents(ctx, order); err != nil || n != 0 || w.records() != 1 {
		t.Errorf("again: %d, %v, %d records", n, err, w.records())
	}
	// The record can't be taken away, or the content would be missing without one.
	seq := w.fix.Count(`SELECT seq::int FROM audit_entries WHERE workspace_id = $1 AND entry ->> 'event' = $2`, string(w.home), audit.EventSealedContentDeleted)
	if err := w.cfg.Audit.Erase(ctx, w.home, uint64(seq), "usr_x", "no"); err == nil { // #nosec G115 -- a sequence number
		t.Error("the record was erased")
	}
}

// records counts the entries about deleted contents in the home workspace's log.
func (w *world) records() int {
	w.t.Helper()
	return w.fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND entry ->> 'event' = $2`, string(w.home), audit.EventSealedContentDeleted)
}

// Single entries can be named by their numbers, whether they belong to a connection or not.
func TestContentsOfSingleEntriesGo(t *testing.T) {
	w := newWorld(t)
	a := w.sealedLog("alice", "con_one")
	n, err := w.remover().RemoveContents(t.Context(), removal.Contents{Workspace: a, Entries: []int64{2, 4, 9999}, By: "Olga", Reason: "r"})
	if err != nil || n != 2 {
		t.Fatalf("%d, %v", n, err)
	}
	if rep := w.verify(a, true); !rep.OK() || !slices.Equal(rep.ContentDeleted, []uint64{2, 4}) {
		t.Errorf("%+v", rep)
	}
}

// More than one batch goes in one order, each with a record of its own, and no entry between two batches is passed over.
func TestContentsOfALargeLogGo(t *testing.T) {
	w := newWorld(t)
	const calls = store.RemovalBatch + 2
	a := w.sealedLog("alice", slices.Repeat([]string{"con_one"}, calls)...)
	if n, err := w.remover().RemoveContents(t.Context(), removal.Contents{Workspace: a, Connection: "con_one", By: "Olga", Reason: "r"}); err != nil || n != calls {
		t.Fatalf("%d of %d, %v", n, calls, err)
	}
	if rep := w.verify(a, true); !rep.OK() || rep.NContentDeleted != calls || w.records() != 2 {
		t.Errorf("%d records: %+v", w.records(), rep.Problems)
	}
}

// No content goes before its record is in the log, and what a gateway that died in between left is taken the next time.
func TestNoContentGoesWithoutItsRecord(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	a := w.sealedLog("alice", "con_one")
	all := w.contents(a)
	order := removal.Contents{Workspace: a, Connection: "con_one", By: "Olga", Reason: "r"}

	home := w.cfg.Home
	w.cfg.Home = "wsp_nothere0000000000000000"
	if n, err := w.remover().RemoveContents(ctx, order); err == nil || n != 0 || w.contents(a) != all {
		t.Fatalf("removed %d without a record, %v", n, err)
	}
	w.cfg.Home = home

	w.must(w.cfg.Audit.RecordSealedContent(ctx, w.home, a, []int64{4}, map[string]any{"by": "Olga", "reason": "r"}))
	if rep := w.verify(a, true); !rep.OK() || rep.NContentDeleted != 0 {
		t.Errorf("recorded and still there: %+v", rep)
	}
	if n, err := w.remover().RemoveContents(ctx, order); err != nil || n != 1 {
		t.Fatalf("%d, %v", n, err)
	}
	if rep := w.verify(a, true); !rep.OK() || rep.NContentDeleted != 1 {
		t.Errorf("%+v", rep)
	}
}

// Only a sealed log gives up contents, and only through the function: a living one has rules of its own.
func TestContentsStayWhileTheLogLives(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	living, closed, a := w.workspace("alice"), w.workspace("bob"), w.sealedLog("carol", "con_one")
	w.must(w.cfg.Audit.Finish(ctx, living))
	w.must(w.cfg.Audit.Finish(ctx, closed))
	w.begin(closed, time.Hour)
	kept := w.contents(a)
	for _, wsp := range []core.WorkspaceID{living, closed} {
		before := w.contents(wsp)
		if _, err := w.remover().RemoveContents(ctx, removal.Contents{Workspace: wsp, Entries: []int64{1}, By: "Olga", Reason: "r"}); err == nil {
			t.Errorf("%s: accepted", wsp)
		}
		if _, err := w.st.RemoveLogContent(ctx, wsp, 1, []int64{1}); err == nil || !strings.Contains(err.Error(), "isn't sealed") {
			t.Errorf("%s: the database says %v", wsp, err)
		}
		if w.contents(wsp) != before || before == "" {
			t.Errorf("%s: contents went", wsp)
		}
	}
	for name, c := range map[string]removal.Contents{
		"nothing named": {Workspace: a, By: "Olga", Reason: "r"},
		"both named":    {Workspace: a, Connection: "con_one", Entries: []int64{1}, By: "Olga", Reason: "r"},
		"nobody asks":   {Workspace: a, Connection: "con_one", By: " ", Reason: "r"},
		"no reason":     {Workspace: a, Connection: "con_one", By: "Olga"},
	} {
		if _, err := w.remover().RemoveContents(ctx, c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := w.st.RemoveLogContent(ctx, a, 2, []int64{1}); err == nil {
		t.Error("removed for another deletion")
	}
	if _, err := w.st.RemoveLogContent(ctx, a, 1, make([]int64, store.RemovalBatch+1)); err == nil {
		t.Error("more than one batch at once")
	}
	if _, err := w.fix.AsApp(string(a), `UPDATE audit_entries SET content = NULL, content_salt = NULL WHERE workspace_id = $1 AND seq = 1`); err == nil {
		t.Error("the gateway's login removed a content without the function")
	}
	// The table's owner, as whom the function runs, is held to the same.
	for name, c := range map[string]struct {
		wsp core.WorkspaceID
		set string
	}{
		"removed from a living log":     {living, `content = NULL, content_salt = NULL`},
		"removed from a closed log":     {closed, `content = NULL, content_salt = NULL`},
		"changed in a sealed log":       {a, `content = '\x7b7d'`},
		"the salt left in a sealed log": {a, `content = NULL`},
	} {
		err := storetest.TryAdmin(t, w.db, `DO $$ BEGIN PERFORM set_config('kelso.workspace', '`+string(c.wsp)+`', true), set_config('role', '`+testkit.OwnerRole+`', true);
			UPDATE audit_entries SET `+c.set+` WHERE seq = 1; END $$`)
		if err == nil || !strings.Contains(err.Error(), "content is immutable") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if w.contents(a) != kept {
		t.Error("contents went")
	}
}
