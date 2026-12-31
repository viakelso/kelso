package browsers

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// second makes the profile "other" beside "shop", and gives what opens either.
func (w *world) second() (open func(profile string) string) {
	w.Helper()
	if _, err := w.at("other", "external-2"); err != nil {
		w.Fatal(err)
	}
	w.rules(`{version: 1, connections: {shop: {}, other: {}}, permissions: {shortcut: approve-writes, services: {
	  shop: {ops: {kelso.browser.open: {permission: allow, categories: [high_risk]}}},
	  other: {ops: {kelso.browser.open: {permission: allow, categories: [high_risk]}}}}}}`)
	return func(profile string) string {
		w.Helper()
		o, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request(profile))
		if err != nil || o.Approval != nil {
			w.Fatalf("%+v, %v", o, err)
		}
		w.s().starts.Wait()
		return o.Session
	}
}

func (w *world) mine(id, run, profile string) Browser {
	return Browser{ID: id, Namespace: namespaceOf(w.wsp), Run: run, Profile: profile, Started: w.clock.Now()}
}

// Two connections open one account, and each lists the browsers of both. Neither takes the other's for a forgotten one, whether
// or not a profile was connected through it, and also when the provider lists the browser with an odd profile or id.
func TestAnotherConnectionToTheSameAccount(t *testing.T) {
	for name, c := range map[string]struct {
		profile bool // connected through the second one
		change  func(b *Browser)
	}{
		"no profile through it":  {false, func(*Browser) {}},
		"a profile through it":   {true, func(*Browser) {}},
		"the mark isn't listed":  {true, func(b *Browser) { b.Run = "" }},
		"listed without profile": {false, func(b *Browser) { b.Profile = "" }},
		"listed with an odd id":  {false, func(b *Browser) { b.ID = "a/../b" }},
	} {
		t.Run(name, func(t *testing.T) {
			w, f, con := provided(t)
			w.connect("again", "")
			if c.profile {
				if _, err := w.s().CreateProfile(w.ctx, w.owner, Profile{Label: "other", Provider: "again", External: "external-2"}); err != nil {
					t.Fatal(err)
				}
			}
			id := w.open(w.agent(w.owner.ID))
			c.change(&f.runs[0])
			w.exec("UPDATE browser_sessions SET state = 'active', active_at = turn_at, length_s = 14400")
			w.exec("UPDATE browser_profiles SET lease_end = lease_end + interval '4 hours' WHERE lease_end IS NOT NULL")
			w.round(searchEvery)
			w.round(checkTime)
			w.isOver(id, stateActive, "")
			w.has(con, "running held")
			if len(f.ended) != 0 || w.one("SELECT count(*)::text FROM browser_runs") != "1" {
				t.Errorf("ended %q", f.ended)
			}
		})
	}
}

// Another account may use the same id for something else. That browser is forgotten all the same.
func TestSameIDInAnotherAccount(t *testing.T) {
	w, f, _ := provided(t)
	w.connect("elsewhere", "")
	w.open(w.agent(w.owner.ID))
	b := f.runs[0]
	b.Run = ids.New(ids.PrefixBrowserRun)
	elsewhere := w.one("SELECT id FROM connections WHERE label = 'elsewhere'")
	if err := w.s().listed(w.ctx, elsewhere, string(w.owner.ID), b, w.s().now()); err != nil {
		t.Fatal(err)
	}
	if got := w.one("SELECT state FROM browser_runs WHERE provider_id = '" + elsewhere + "'"); got != runEnding {
		t.Errorf("it is %s", got)
	}
}

// A late browser that the provider lists with another profile is ended and never used. Both profiles wait for that, a third
// doesn't.
func TestLateBrowserInAnotherProfile(t *testing.T) {
	for _, listed := range []string{"external-2", "", "nobody's"} {
		t.Run(listed, func(t *testing.T) {
			w, f, con := provided(t)
			open := w.second()
			f.start = func(Run) (bool, error) { return false, errLost }
			id := w.open(w.agent(w.owner.ID))
			f.start, f.saving = nil, true
			f.runs = []Browser{w.mine("late", f.asked[0].ID, listed)}
			w.round(firstLook)
			w.has(con, "ending held")
			w.isOver(id, stateEnding, "browser_failed")
			if late := w.said(EventLateBrowser); len(late) != 1 || late[0]["reason"] != endOther {
				t.Errorf("the log has %v", late)
			}
			other := open("other")
			if listed == "external-2" {
				w.isOver(other, stateWaiting, "")
			} else {
				w.isOver(other, stateReady, "")
			}
			w.round(0)
			w.has(con, "ended held")
			f.saving = false
			w.round(firstLook)
			w.round(0)
			w.has(con, "saved")
			w.isOver(other, stateReady, "")
			w.isOver(id, stateEnded, "browser_failed")
			if !slices.Contains(f.ended, "late") {
				t.Errorf("ended %q", f.ended)
			}
		})
	}
}

// A running browser turns out to be in somebody else's profile too.
func TestRunningBrowserInAnotherProfile(t *testing.T) {
	w, f, con := provided(t)
	id := w.open(w.agent(w.owner.ID))
	f.runs[0].Profile = "external-2"
	w.exec("UPDATE browser_sessions SET state = 'active', active_at = turn_at, length_s = 14400")
	w.exec("UPDATE browser_profiles SET lease_end = lease_end + interval '4 hours'")
	w.round(searchEvery)
	w.isOver(id, stateEnding, "browser_failed")
	w.round(0)
	w.has(con, "saved")
}

// The late browser of a freed start keeps new ones out of its profile until it has ended.
func TestLateBrowserKeepsItsProfileWaiting(t *testing.T) {
	w, f, con := provided(t)
	f.start = func(Run) (bool, error) { return false, errLost }
	p := w.agent(w.owner.ID)
	if err := w.s().Close(w.ctx, p, w.open(p)); err != nil {
		t.Fatal(err)
	}
	if err := w.s().Free(w.ctx, w.owner, "shop"); err != nil {
		t.Fatal(err)
	}
	f.start, f.saving = nil, true
	f.runs = []Browser{w.mine("late", f.asked[0].ID, "external")}
	w.restart()
	id := w.open(w.agent(w.owner.ID))
	w.isOver(id, stateWaiting, "")
	w.has(con, "ending")
	w.round(0)
	w.isOver(id, stateWaiting, "")
	f.saving = false
	w.round(firstLook)
	w.round(notSentPause)
	w.isOver(id, stateReady, "")
}

// A forgotten browser of which nobody knows the profile may be in any. So none at that account starts until it is gone, or until
// somebody who may do so says that it is.
func TestForgottenBrowserInAnUnknownProfile(t *testing.T) {
	for name, c := range map[string]struct{ id, profile string }{
		"without a profile":              {"lost", ""},
		"in an unknown one":              {"lost", "removed"},
		"and without a usable id":        {"a/../b", ""},
		"in an unknown one, without one": {"", "removed"},
	} {
		for _, said := range []bool{true, false} {
			t.Run(name+map[bool]string{true: ", a person says so", false: ", it ends"}[said], func(t *testing.T) {
				w, f, con := provided(t)
				open := w.second()
				f.stuck, f.unsaid = errLost, errLost
				f.runs = []Browser{w.mine(c.id, "brr_forgotten", c.profile)}
				first, second := open("shop"), open("other")
				w.round(longestPause)
				w.isOver(first, stateWaiting, "")
				w.isOver(second, stateWaiting, "")
				if f.sent() != 0 || len(w.said(EventLateBrowser)) != 1 {
					t.Fatalf("%d started, the log has %v", f.sent(), w.said(EventLateBrowser))
				}
				if said {
					run := w.one("SELECT id FROM browser_runs")
					bob := w.owner
					bob.ID, bob.Roles = w.member("bob"), []string{store.RoleMember}
					bob.Chain = core.Chain{IDs: []core.PrincipalID{bob.ID}}
					w.refused(w.s().SayEnded(w.ctx, bob, run), problem.NotFound)
					w.refused(w.s().SayEnded(w.ctx, w.agent(w.owner.ID), run), problem.NotFound)
					if err := w.s().SayEnded(w.ctx, w.owner, run); err != nil {
						t.Fatal(err)
					}
					if got := w.said(EventSaidEnded); len(got) != 1 || got[0]["actor"] != string(w.owner.ID) || got[0]["run"] != run {
						t.Errorf("the log has %v", got)
					}
				} else {
					f.stuck, f.unsaid = nil, nil
					if !externalRe.MatchString(c.id) {
						f.runs = nil
					}
				}
				w.round(longestPause)
				w.round(longestPause)
				w.isOver(first, stateReady, "")
				w.isOver(second, stateReady, "")
				w.has(con, "running held")
			})
		}
	}
}

// Somebody said that it is gone, and the provider goes on listing it. It is ended again, but keeps nobody waiting any more.
func TestTheWordStandsWhenItIsListedAgain(t *testing.T) {
	for id, becomes := range map[string]string{"lost": runEnding, "": runFreed} {
		t.Run(id, func(t *testing.T) {
			w, f, _ := provided(t)
			f.stuck, f.unsaid = errLost, errLost
			f.runs = []Browser{w.mine(id, "brr_forgotten", "")}
			w.round(0)
			run := w.one("SELECT id FROM browser_runs")
			if err := w.s().SayEnded(w.ctx, w.owner, run); err != nil {
				t.Fatal(err)
			}
			w.round(searchEvery)
			w.round(0)
			if got := w.one("SELECT state FROM browser_runs"); got != becomes {
				t.Errorf("it is %s, want %s", got, becomes)
			}
			w.isOver(w.open(w.agent(w.owner.ID)), stateReady, "")
		})
	}
}

// A forgotten browser in a known profile, without a usable id: only that one waits, until the browser is gone or a person frees it.
func TestForgottenBrowserWithoutAUsableID(t *testing.T) {
	for _, freed := range []bool{true, false} {
		t.Run(map[bool]string{true: "a person frees it", false: "it goes"}[freed], func(t *testing.T) {
			w, f, con := provided(t)
			open := w.second()
			f.runs = []Browser{w.mine("a/../b", "brr_forgotten", "external")}
			id := open("shop")
			w.round(longestPause)
			w.has(con, "unclear held")
			w.isOver(id, stateWaiting, "")
			w.isOver(open("other"), stateReady, "")
			if freed {
				if err := w.s().Free(w.ctx, w.owner, "shop"); err != nil {
					t.Fatal(err)
				}
				w.s().starts.Wait()
			} else {
				f.runs = slices.DeleteFunc(f.runs, func(b Browser) bool { return b.ID == "a/../b" })
				w.round(longestPause)
			}
			w.round(notSentPause)
			w.isOver(id, stateReady, "")
			if late := w.said(EventLateBrowser); len(late) != 1 || late[0]["reason"] != endNoID {
				t.Errorf("the log has %v", late)
			}
		})
	}
}

// Its time was over and the profile was free again, and only then does its browser turn up, without a usable id.
func TestFreedStartWhoseBrowserHasNoUsableID(t *testing.T) {
	w, f, con := provided(t)
	f.start = func(Run) (bool, error) { return false, errLost }
	w.open(w.agent(w.owner.ID))
	w.round(time.Hour + MaxUnused + lateStart + time.Second)
	w.round(longestPause)
	w.has(con, "freed")
	f.start, f.runs = nil, []Browser{w.mine("", f.asked[0].ID, "external")}
	w.round(searchEvery)
	id := w.open(w.agent(w.owner.ID))
	w.isOver(id, stateWaiting, "")
	f.runs = nil
	w.round(longestPause)
	w.round(0)
	w.isOver(id, stateReady, "")
}

// Somebody said that a browser has ended, it goes on, and somebody else may have the profile by now.
func TestBrowserRunsOnAfterItWasSaidToHaveEnded(t *testing.T) {
	w, f, _ := provided(t)
	w.open(w.agent(w.owner.ID))
	run := w.one("SELECT id FROM browser_runs")
	if err := w.s().SayEnded(w.ctx, w.owner, "shop"); err != nil {
		t.Fatal(err)
	}
	w.open(w.agent(w.owner.ID))
	w.round(searchEvery)
	late := w.said(EventLateBrowser)
	if len(late) != 1 || late[0]["run"] != run || late[0]["reason"] != endRanOn || len(f.runs) == 0 {
		t.Errorf("the log has %v", late)
	}
}

// Two gateways search at the same moment, and both see that no record names the browser.
func TestTwoGatewaysFindTheSameBrowser(t *testing.T) {
	for _, id := range []string{"lost", ""} {
		t.Run(id, func(t *testing.T) {
			w, _, con := provided(t)
			b := w.mine(id, "brr_forgotten", "external")
			provider := w.one("SELECT id FROM connections WHERE label = 'acme'")
			for range 2 {
				if err := w.s().change(w.ctx, con, func(p *profile) error {
					return w.s().forgotten(p.ctx, p.q, p, provider, string(w.owner.ID), b)
				}); err != nil {
					t.Fatal(err)
				}
			}
			if n := len(w.said(EventLateBrowser)); n != 1 || len(w.runs(con)) != 1 {
				t.Errorf("%d entries, the runs are %q", n, w.runs(con))
			}
		})
	}
}

// Nobody uses the provider's connection any more, and the start that a person freed is carried out after all. It is found and
// ended, whatever the provider's own limit is. Nothing new starts there.
func TestLateBrowserAtAProviderThatIsOff(t *testing.T) {
	for _, status := range []string{"disabled", "removed"} {
		t.Run(status, func(t *testing.T) {
			w, f, con := provided(t)
			f.longest = 0
			f.start = func(Run) (bool, error) { return false, errLost }
			id := w.open(w.agent(w.owner.ID))
			w.exec("UPDATE connections SET status = '%s' WHERE label = 'acme'", status)
			if err := w.s().Free(w.ctx, w.owner, "shop"); err != nil {
				t.Fatal(err)
			}
			w.s().starts.Wait()
			w.round(24 * time.Hour)
			f.runs = []Browser{w.mine("late", f.asked[0].ID, "external")}
			w.round(searchEvery)
			w.round(0)
			w.has(con, "saved")
			if !slices.Equal(f.ended, []string{"late"}) || f.sent() != 1 {
				t.Errorf("ended %q, %d started", f.ended, f.sent())
			}
			if w.row(id).State != stateEnded {
				t.Error("the session goes on")
			}
		})
	}
}

// Without a limit nothing but somebody's word settles a start whose provider is gone.
func TestAPersonSettlesAFreedStart(t *testing.T) {
	w, f, _ := provided(t)
	f.longest = 0
	f.start = func(Run) (bool, error) { return false, errLost }
	w.open(w.agent(w.owner.ID))
	run := w.one("SELECT id FROM browser_runs")
	f.start = func(Run) (bool, error) { return false, ErrRefused }
	if err := w.s().Free(w.ctx, w.owner, "shop"); err != nil {
		t.Fatal(err)
	}
	w.s().starts.Wait()
	w.exec("UPDATE connections SET status = 'removed' WHERE label = 'acme'")
	left := "SELECT kelso_browsers_left(workspace_id, id, now())::text FROM connections WHERE label = 'acme'"
	if w.one(left) != "true" {
		t.Error("the provider's credential isn't needed, though a browser may still come")
	}
	if err := w.s().SayEnded(w.ctx, w.owner, run); err != nil {
		t.Fatal(err)
	}
	if w.one(left) != "false" {
		t.Error("the provider's credential is kept for ever")
	}
}
