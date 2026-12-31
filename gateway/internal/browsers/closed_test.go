package browsers

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/store"
)

// closes begins the deletion of the workspace, whose grace period is over at once. The install's own can't be deleted, so it
// stops being that.
func (w *world) closes() {
	w.Helper()
	w.exec(`UPDATE "%s".instance SET operator_workspace = 'wsp_other'`, w.db.IdentitySchema)
	if err := w.st.CloseWorkspace(w.ctx, w.wsp, 1, 0, 0); err != nil {
		w.Fatal(err)
	}
	if err := w.st.OutsideRemoved(w.ctx, w.wsp, 1, "confirmed"); err != nil {
		w.Fatal(err)
	}
}

// unsealed fails unless the workspace can't be sealed because of the run.
func (w *world) unsealed(run string) {
	w.Helper()
	if err := w.st.SealWorkspace(w.ctx, w.wsp, 1); err == nil || !strings.Contains(err.Error(), "the browser "+run+" runs or may still run") {
		w.Errorf("sealed, or for another reason not: %v", err)
	}
}

func (w *world) seals() {
	w.Helper()
	if err := w.st.SealWorkspace(w.ctx, w.wsp, 1); err != nil {
		w.Error(err)
	}
}

// After the seal nobody could end a browser. So a workspace that is being deleted ends the one that runs, starts none for who
// was waiting, and is sealed only then.
func TestClosedWorkspaceEndsItsBrowsers(t *testing.T) {
	w, f, con := provided(t)
	id, next := w.open(w.agent(w.owner.ID)), w.open(w.agent(w.owner.ID))
	run := w.one("SELECT id FROM browser_runs")
	w.closes()
	w.unsealed(run)
	w.round(checkTime)
	w.isOver(id, stateEnding, "workspace_closed")
	w.unsealed(run)
	w.round(0)
	w.isOver(id, stateEnded, "workspace_closed")
	w.isOver(next, stateEnded, "workspace_closed")
	w.has(con, "saved")
	if f.sent() != 1 || len(f.ended) != 1 {
		t.Errorf("%d started, ended %q", f.sent(), f.ended)
	}
	w.seals()
}

// A start that was never sent isn't sent once the workspace is closed.
func TestClosedWorkspaceStartsNoBrowser(t *testing.T) {
	w, f, _ := provided(t)
	f.start = func(Run) (bool, error) { return false, ErrNotSent }
	id := w.open(w.agent(w.owner.ID))
	w.closes()
	w.round(2 * notSentPause)
	w.isOver(id, stateEnded, "workspace_closed")
	if f.sent() != 1 {
		t.Errorf("sent %d times", f.sent())
	}
	w.seals()
}

// Nobody of the workspace may be left to settle an unclear start, so an operator can. If the browser turns up after that, it
// counts and not what was said.
func TestGoneInAClosedWorkspace(t *testing.T) {
	for name, freed := range map[string]bool{"unclear": false, "freed early": true} {
		t.Run(name, func(t *testing.T) {
			w, f, _ := provided(t)
			f.longest = 0 // no limit, so no time settles it
			f.start = func(Run) (bool, error) { return false, errLost }
			w.open(w.agent(w.owner.ID))
			run := w.one("SELECT id FROM browser_runs")
			if freed {
				f.start = func(Run) (bool, error) { return false, ErrRefused } // the next one, which follows at once
				if err := w.s().Free(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
					t.Fatal(err)
				}
				w.s().starts.Wait()
			}
			w.refused(w.s().SayGone(w.ctx, run, "operator"), problem.Conflict) // its people decide
			w.closes()
			w.unsealed(run)
			w.refused(w.s().SayGone(w.ctx, "brr_other", "operator"), problem.NotFound)
			say := func() {
				t.Helper()
				if err := w.s().SayGone(w.ctx, run, "operator"); err != nil {
					t.Fatal(err)
				}
				said := append(w.said(EventSaidEnded), w.said(EventProfileFreed)...)
				if !slices.ContainsFunc(said, func(f map[string]any) bool { return f["run"] == run && f["actor"] == "operator" }) {
					t.Errorf("the log has %v", said)
				}
				// The same command again, after a lost answer, is no second word.
				if err := w.s().SayGone(w.ctx, run, "operator"); err != nil {
					t.Error(err)
				}
				if n := len(w.said(EventSaidEnded)) + len(w.said(EventProfileFreed)); n != len(said) {
					t.Errorf("%d entries, %d after the first word", n, len(said))
				}
			}
			say()
			first := f.asked[0]
			f.runs = append(f.runs, Browser{ID: "late", Namespace: first.Namespace, Run: first.ID, Profile: "external", Started: w.clock.Now()})
			f.stuck, f.unsaid = errLost, errLost
			w.round(searchEvery)
			w.unsealed(run)
			f.stuck, f.unsaid = nil, nil
			w.round(longestPause)
			if len(f.ended) == 0 {
				t.Error("the late browser wasn't ended")
			}
			w.seals()
		})
	}
}

// After a restore a profile waits for starts that may have been lost, once its known browser is gone. When the workspace is being
// deleted the operator's word counts for those too, or a second one would be needed.
func TestGoneOnceAfterARestore(t *testing.T) {
	w, f, con := provided(t)
	f.longest, f.stuck, f.unsaid = 0, errLost, errLost
	w.open(w.agent(w.owner.ID))
	if err := w.s().Restored(w.ctx); err != nil {
		t.Fatal(err)
	}
	run := w.one("SELECT id FROM browser_runs")
	w.closes()
	w.unsealed(run)
	if err := w.s().SayGone(w.ctx, run, "operator"); err != nil {
		t.Fatal(err)
	}
	if err := w.s().SayGone(w.ctx, run, "operator"); err != nil {
		t.Errorf("the same command again: %v", err)
	}
	if said := w.said(EventSaidEnded); len(said) != 1 {
		t.Errorf("the log has %v", said)
	}
	w.has(con, "saved")
	w.seals()
}

// Also when a gateway missed the closing, the database takes no start.
func TestDatabaseRefusesAStartInAClosedWorkspace(t *testing.T) {
	w, f, _ := provided(t)
	f.start = func(Run) (bool, error) { return false, ErrRefused }
	w.open(w.agent(w.owner.ID))
	w.closes()
	again := func(id, state string) error {
		return w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			_, err := q.BrowserRunInsert(w.ctx, store.BrowserRunInsertParams{WorkspaceID: string(w.wsp), ID: id,
				ProviderID: w.one("SELECT provider_id FROM browser_runs LIMIT 1"), Root: string(w.owner.ID), State: state, ExternalID: &id,
				SentAt: w.clock.Now(), NextTry: w.clock.Now()})
			return err
		})
	}
	if err := again("brr_a", "sending"); !store.IsDeleting(err) {
		t.Errorf("a start: %v", err)
	}
	if err := again("brr_b", "ending"); err != nil {
		t.Errorf("a browser that was found: %v", err)
	}
}
