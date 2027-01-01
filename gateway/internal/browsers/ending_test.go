package browsers

import (
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// said counts the audit entries of an event.
func (w *world) said(event string) (fields []map[string]any) {
	for _, e := range w.audit.Entries() {
		if e.Event == event {
			fields = append(fields, e.Fields)
		}
	}
	return fields
}

// The next session gets the profile when the browser before it has ended and the profile is saved, and not earlier.
func TestSessionAtAProviderToItsEnd(t *testing.T) {
	w, f, con := provided(t)
	p, other := w.agent(w.owner.ID), w.agent(w.owner.ID)
	id := w.open(p)
	next := w.open(other)
	browser := f.runs[0].ID

	address, err := w.s().Address(w.ctx, p, id)
	if err != nil || !strings.Contains(address, browser) {
		t.Fatalf("%v", err)
	}
	w.isOver(id, stateActive, "")
	if again, err := w.s().Address(w.ctx, p, id); err != nil || again != address {
		t.Errorf("fetched again: another one, %v", err)
	}
	_, err = w.s().Address(w.ctx, other, id)
	w.refused(err, problem.NotFound)
	_, err = w.s().Address(w.ctx, other, next)
	w.refused(err, problem.Conflict)

	f.saving = true
	if err := w.s().Close(w.ctx, p, id); err != nil {
		t.Fatal(err)
	}
	w.isOver(id, stateEnding, "closed")
	_, err = w.s().Address(w.ctx, p, id)
	w.refused(err, problem.Conflict)
	w.round(0)
	w.has(con, "ended held")
	w.isOver(next, stateWaiting, "")
	f.saving = false
	w.round(firstLook)
	w.isOver(id, stateEnded, "closed")
	w.isOver(next, stateReady, "")
	w.has(con, "saved", "running held")
	if !slices.Equal(f.ended, []string{browser}) {
		t.Errorf("ended %q", f.ended)
	}
	w.noCanary()
}

// A session goes on for as long as its access lasts, and no longer than that and its time.
func TestRunningBrowserIsChecked(t *testing.T) {
	for reason, end := range map[string]func(w *world, p string){
		"access_ended": func(w *world, _ string) { w.exec("UPDATE token_families SET revoked_at = now()") },
		"profile_off":  func(w *world, con string) { w.exec("UPDATE connections SET status = 'disabled' WHERE id = '%s'", con) },
		"provider_off": func(w *world, _ string) {
			w.exec("UPDATE connections SET status = 'disabled' WHERE connector = 'acme'")
		},
		"policy": func(w *world, _ string) {
			w.rules(`{version: 1, connections: {shop: {}}, permissions: {shortcut: read-only}}`)
		},
		"not_used": func(w *world, _ string) { w.clock.Advance(MaxUnused) },
		"time_up": func(w *world, con string) { // the time that the provider was asked for
			w.exec("UPDATE browser_profiles SET lease_end = '%s' WHERE connection_id = '%s'", w.clock.Now().UTC().Format(time.RFC3339), con)
		},
	} {
		t.Run(reason, func(t *testing.T) {
			w, f, con := provided(t)
			id := w.open(w.agent(w.owner.ID))
			w.round(checkTime)
			w.isOver(id, stateReady, "")
			end(w, con)
			w.round(checkTime)
			if reason != "time_up" { // that is found first, and its browser ended in the same round
				w.isOver(id, stateEnding, reason)
			}
			w.round(0)
			w.isOver(id, stateEnded, reason)
			if len(f.ended) != 1 {
				t.Errorf("ended %q", f.ended)
			}
		})
	}
}

// What ends an access while a start or an address is under way still stops it: the signer asks right before the request leaves.
func TestNothingIsSentForALostSession(t *testing.T) {
	for reason, end := range map[string]func(w *world, by core.Principal, con, id string){
		"access_ended": func(w *world, _ core.Principal, _, _ string) { w.exec("UPDATE token_families SET revoked_at = now()") },
		"profile_off": func(w *world, _ core.Principal, con, _ string) {
			w.exec("UPDATE connections SET status = 'disabled' WHERE id = '%s'", con)
		},
		"policy": func(w *world, _ core.Principal, _, _ string) {
			w.rules(`{version: 1, connections: {shop: {}}, permissions: {shortcut: read-only}}`)
		},
		"closed": func(w *world, by core.Principal, _, id string) {
			if err := w.s().Close(w.ctx, by, id); err != nil {
				w.Error(err)
			}
		},
	} {
		lose := func(w *world, f *pretend, by core.Principal, con string) func() {
			return func() {
				f.before = nil
				end(w, by, con, w.one("SELECT id FROM browser_sessions"))
			}
		}
		t.Run(reason+", a start", func(t *testing.T) {
			w, f, con := provided(t)
			by := w.agent(w.owner.ID)
			f.before = lose(w, f, by, con)
			id := w.open(by)
			w.round(2 * notSentPause)
			w.isOver(id, stateEnded, reason)
			if f.sent() != 0 {
				t.Errorf("%d starts were sent", f.sent())
			}
		})
		t.Run(reason+", an address", func(t *testing.T) {
			w, f, con := provided(t)
			by := w.agent(w.owner.ID)
			id := w.open(by)
			f.before = lose(w, f, by, con)
			if address, err := w.s().Address(w.ctx, by, id); kelso.CodeOf(err) != problem.Transient || address != "" {
				t.Errorf("an address: %v", err)
			}
			if n := len(w.said(EventAddressGiven)); n != 0 {
				t.Errorf("%d addresses given", n)
			}
		})
	}
}

// An end that nobody confirms keeps the profile, whatever kelso's clock says. The provider's own limit counts, if there is one.
func TestEndWithoutAnAnswer(t *testing.T) {
	for _, longest := range []time.Duration{6 * time.Hour, 0} {
		t.Run(longest.String(), func(t *testing.T) {
			w, f, con := provided(t)
			f.longest, f.stuck, f.unsaid = longest, errLost, errLost
			p := w.agent(w.owner.ID)
			id := w.open(p)
			if err := w.s().Close(w.ctx, p, id); err != nil {
				t.Fatal(err)
			}
			for range 10 {
				w.round(longestPause)
			}
			w.has(con, "ending held")
			if n := len(w.said(EventUncertain)); n != 1 {
				t.Errorf("told %d times", n)
			}
			w.round(20*time.Minute + limitGrace - time.Second)
			w.has(con, "ending held")
			w.round(longestPause)
			w.round(longestPause)
			if longest > 0 {
				w.has(con, "ended held") // and nobody says that the profile is saved
			} else {
				w.has(con, "ending held")
			}
			w.isOver(id, stateEnding, "closed")

			w.refused(w.s().SayEnded(w.ctx, p, "shop", w.shown("shop")), problem.PolicyDenied)
			if err := w.s().SayEnded(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
				t.Fatal(err)
			}
			w.has(con, "saved")
			w.isOver(id, stateEnded, "closed")
			if said := w.said(EventSaidEnded); len(said) != 1 || said[0]["actor"] != string(w.owner.ID) {
				t.Errorf("the log has %v", said)
			}
		})
	}
}

// The late start: it is carried out after the profile was freed and somebody else has it. The late browser is ended, theirs goes
// on, and the log says so.
func TestLateStart(t *testing.T) {
	w, f, con := provided(t)
	f.start = func(Run) (bool, error) { return false, errLost }
	w.open(w.agent(w.owner.ID))
	f.start = nil
	if err := w.s().Free(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
		t.Fatal(err)
	}
	w.s().starts.Wait()
	theirs := w.one("SELECT session_id FROM browser_runs WHERE state = 'running'")
	first := f.asked[0]
	f.runs = append(f.runs, Browser{ID: "late", Namespace: first.Namespace, Run: first.ID, Profile: "external", Started: w.clock.Now()})
	w.exec("UPDATE browser_sessions SET state = 'active', active_at = turn_at, length_s = 14400")
	w.exec("UPDATE browser_profiles SET lease_end = lease_end + interval '4 hours'")
	w.round(searchEvery)
	w.round(checkTime)
	w.has(con, "saved", "running held")
	w.isOver(theirs, stateActive, "")
	if !slices.Equal(f.ended, []string{"late"}) {
		t.Errorf("ended %q", f.ended)
	}
	if late := w.said(EventLateBrowser); len(late) != 1 || late[0]["in_use"] != true {
		t.Errorf("the log has %v", late)
	}
}

// restored makes the database one from before anything was started, as a backup is, with a new gateway on it.
func (w *world) restored() {
	w.Helper()
	w.exec("UPDATE browser_profiles SET session_id = NULL, lease_end = NULL; DELETE FROM browser_runs; DELETE FROM browser_sessions")
	w.restart()
}

// A restore has forgotten a browser that runs. It is found before anything is started, and the profile waits until it has ended
// and is saved.
func TestForgottenBrowser(t *testing.T) {
	w, f, con := provided(t)
	w.open(w.agent(w.owner.ID))
	forgotten := f.runs[0].ID
	f.runs = append(f.runs, Browser{ID: "foreign", Namespace: "kelso-other", Run: ids.New(ids.PrefixBrowserRun), Profile: "external"},
		Browser{ID: "lost", Namespace: namespaceOf(w.wsp), Run: ids.New(ids.PrefixBrowserRun), Profile: "removed"})
	w.restored()

	f.list = errLost
	id := w.open(w.agent(w.owner.ID))
	if f.sent() != 1 {
		t.Fatal("started without a complete list")
	}
	f.list, f.saving = nil, true
	w.round(0)
	if f.sent() != 1 {
		t.Fatal("started beside a forgotten browser")
	}
	w.has(con, "ending held")
	w.round(0)
	w.has(con, "ended held")
	f.saving = false
	w.round(firstLook)
	w.isOver(id, stateReady, "")
	slices.Sort(f.ended)
	if want := []string{forgotten, "lost"}; !slices.Equal(f.ended, want) {
		t.Errorf("ended %q, want %q", f.ended, want)
	}
	if n := len(w.said(EventLateBrowser)); n != 2 {
		t.Errorf("%d entries", n)
	}
}

// After a restore that was announced, a start that the backup doesn't know may still be carried out. An empty list doesn't free
// the profile, only the provider's guarantee does, or a person.
func TestRestoreWithoutTheAttempt(t *testing.T) {
	const longest = 6 * time.Hour
	for name, c := range map[string]struct {
		choice          string
		longest, within time.Duration
		frees           bool
	}{
		"by itself":                {"free", longest, time.Minute, true},
		"waits":                    {"wait", longest, time.Minute, false},
		"no limit":                 {"free", 0, time.Minute, false},
		"it may start at any time": {"free", longest, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			w, f, con := provided(t)
			f.longest, f.within = c.longest, c.within
			w.exec("UPDATE workspaces SET browser_unclear_start = '%s'", c.choice)
			f.start = func(Run) (bool, error) { return false, errLost }
			w.open(w.agent(w.owner.ID))
			attempt := f.asked[0]
			w.restored()
			if err := w.s().Restored(w.ctx); err != nil {
				t.Fatal(err)
			}
			f.start = nil
			waits := w.open(w.agent(w.owner.ID))
			w.has(con, "unclear held")

			// It is carried out now, long after an empty list.
			w.round(searchEvery)
			f.runs = []Browser{{ID: "late", Namespace: attempt.Namespace, Run: attempt.ID, Profile: "external", Started: w.clock.Now()}}
			w.round(searchEvery)
			w.round(0)
			if f.sent() != 1 || !slices.Equal(f.ended, []string{"late"}) {
				t.Fatalf("%d starts, ended %q", f.sent(), f.ended)
			}
			w.isOver(waits, stateEnded, "waited_too_long")

			w.round(f.over(longest) - 2*searchEvery - time.Second)
			next := w.open(w.agent(w.owner.ID))
			w.isOver(next, stateWaiting, "")
			w.round(longestPause)
			if !c.frees {
				w.isOver(next, stateWaiting, "")
				if err := w.s().Free(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
					t.Fatal(err)
				}
				w.s().starts.Wait()
			}
			w.isOver(next, stateReady, "")
			if f.sent() != 2 {
				t.Errorf("%d starts", f.sent())
			}
		})
	}
}

// The provider said that no browser of a lost start can run any more, and one turns up all the same and never ends. Its mark says
// that it is kelso's, so the profile waits for it.
func TestLateBrowserAgainstTheProvidersWord(t *testing.T) {
	w, f, con := provided(t)
	w.restored()
	if err := w.s().Restored(w.ctx); err != nil {
		t.Fatal(err)
	}
	f.list = errLost
	w.round(f.over(f.longest))
	w.has(con, "freed")
	f.list, f.stuck, f.unsaid = nil, errLost, errLost
	f.runs = []Browser{w.mine("late", ids.New(ids.PrefixBrowserRun), "external")}
	id := w.open(w.agent(w.owner.ID))
	w.isOver(id, stateWaiting, "")
	w.round(searchEvery)
	w.round(48 * time.Hour)
	if f.sent() != 0 || len(f.ended) == 0 || !slices.Contains(w.runs(con), "ended held") {
		t.Errorf("%d started, ended %q, the runs are %q", f.sent(), f.ended, w.runs(con))
	}
}

// What the backup knows of ends too, and doesn't free the profile with it.
func TestRestoreWithARunningBrowser(t *testing.T) {
	w, f, con := provided(t)
	id := w.open(w.agent(w.owner.ID))
	waits := w.open(w.agent(w.owner.ID))
	if err := w.s().Restored(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.isOver(id, stateEnded, "gateway_restored")
	w.isOver(waits, stateEnded, "gateway_restored")
	w.has(con, "ending held") // the one that is known keeps the profile until it is saved
	next := w.open(w.agent(w.owner.ID))
	w.round(firstLook)
	w.round(firstLook)
	if got := w.runs(con); len(got) != 2 || !slices.Contains(got, "saved") || !slices.Contains(got, "unclear held") || len(f.ended) != 1 {
		t.Errorf("the runs are %q, ended %q", got, f.ended)
	}
	w.isOver(next, stateWaiting, "")
	if f.sent() != 1 {
		t.Error("started while a lost start may still be carried out")
	}
}

// The provider lists a browser that has ended by its limit or by a person's word: it is ended again.
func TestEndedBrowserThatStillRuns(t *testing.T) {
	w, f, con := provided(t)
	w.open(w.agent(w.owner.ID))
	if err := w.s().SayEnded(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
		t.Fatal(err)
	}
	w.has(con, "saved")
	w.round(searchEvery)
	w.has(con, "ending")
	w.round(0)
	w.has(con, "saved")
	if len(f.ended) != 1 || len(f.runs) != 0 {
		t.Errorf("ended %q, and %v run", f.ended, f.runs)
	}
}

// A successful provider answer cannot return a capability after a committed withdrawal or elapsed time.
func TestProviderAddressIsDiscardedWhenAccessEndsDuringTheCall(t *testing.T) {
	for _, reason := range []string{"access_ended", "profile_off", "time_up", "longest_session"} {
		t.Run(reason, func(t *testing.T) {
			w, f, con := provided(t)
			p := w.agent(w.owner.ID)
			id := w.open(p)
			inside, resume := make(chan struct{}), make(chan struct{})
			f.answered = func() { close(inside); <-resume }
			type result struct {
				address string
				err     error
			}
			done := make(chan result, 1)
			go func() { address, err := w.s().Address(w.ctx, p, id); done <- result{address, err} }()
			<-inside
			switch reason {
			case "access_ended":
				w.revoke(p)
			case "profile_off":
				w.exec("UPDATE connections SET status = 'disabled' WHERE id = '%s'", con)
			case "time_up":
				w.exec("UPDATE browser_sessions SET state = 'active', active_at = '%s' WHERE id = '%s'", w.clock.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano), id)
			case "longest_session":
				w.exec("UPDATE browser_sessions SET turn_at = '%s' WHERE id = '%s'", w.clock.Now().Add(-MaxLength).UTC().Format(time.RFC3339Nano), id)
			}
			close(resume)
			got := <-done
			w.refused(got.err, problem.PolicyDenied)
			if got.address != "" {
				t.Error("returned an address after access ended")
			}
			w.isOver(id, stateEnding, reason)
			if n := len(w.said(EventAddressGiven)); n != 0 {
				t.Errorf("%d addresses audited", n)
			}
			w.noCanary()
		})
	}
}
