package browsers

import (
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

func (w *world) mine(id, run, profile string) Browser {
	return Browser{ID: id, Namespace: namespaceOf(w.wsp), Run: run, Profile: profile, Started: w.clock.Now()}
}

func (w *world) longSession() {
	w.Helper()
	w.exec("UPDATE browser_sessions SET state = 'active', active_at = turn_at, length_s = 14400 WHERE state = 'ready'")
	w.exec("UPDATE browser_profiles SET lease_end = lease_end + interval '4 hours' WHERE lease_end IS NOT NULL")
}

// Another connection opens the same account and lists the wanted browser too, with more or less said about it. It goes on.
func TestAnotherConnectionToTheSameAccount(t *testing.T) {
	for name, c := range map[string]struct {
		profile bool // connected through the second one
		change  func(b *Browser)
	}{
		"no profile through it":            {false, func(*Browser) {}},
		"a profile through it":             {true, func(*Browser) {}},
		"no mark":                          {true, func(b *Browser) { b.Run = "" }},
		"no mark and no profile there":     {false, func(b *Browser) { b.Run = "" }},
		"no profile is listed":             {false, func(b *Browser) { b.Profile = "" }},
		"an odd id":                        {false, func(b *Browser) { b.ID = "a/../b" }},
		"nothing but the workspace's name": {false, func(b *Browser) { b.ID, b.Run, b.Profile = "", "", "" }},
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
			w.longSession()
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

// What kelso can't tell to be its own is left alone and keeps nobody waiting. The log says so once for each connection, and again
// only when there are more.
func TestBrowserThatMayBeSomebodyElses(t *testing.T) {
	w, f, _ := provided(t)
	w.connect("again", "")
	f.runs = []Browser{w.mine("", "", ""), w.mine("theirs", "", "external"), w.mine("odd", "job-7", "external")}
	w.isOver(w.open(w.agent(w.owner.ID)), stateReady, "")
	w.round(searchEvery)
	w.round(searchEvery)
	said := w.said(EventUnknownBrowser)
	if len(said) != 2 || said[0]["provider"] == said[1]["provider"] || said[0]["browsers"] != int32(3) {
		t.Errorf("the log has %v", said)
	}
	if slices.ContainsFunc(f.ended, func(id string) bool { return id != "browser-"+f.asked[0].ID }) {
		t.Errorf("ended %q", f.ended)
	}
	f.runs = append(f.runs, w.mine("more", "", ""))
	w.round(searchEvery)
	if n := len(w.said(EventUnknownBrowser)); n != 4 {
		t.Errorf("%d entries", n)
	}
	f.runs = nil
	w.round(searchEvery)
	if got := w.one("SELECT max(browsers_unknown)::text FROM connections"); got != "0" || len(w.said(EventUnknownBrowser)) != 4 {
		t.Errorf("%s are kept", got)
	}
}

// The id that this connection got at a start is enough to end a browser again. Through another connection it says nothing: that
// may open another account.
func TestIDWithoutAMark(t *testing.T) {
	w, f, _ := provided(t)
	w.connect("elsewhere", "")
	w.open(w.agent(w.owner.ID))
	if err := w.s().SayEnded(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
		t.Fatal(err)
	}
	b := f.runs[0]
	b.Run = ""
	w.clock.Advance(time.Minute)
	for label, want := range map[string]string{"elsewhere": runSaved, "acme": runEnding} {
		known, err := w.s().listed(w.ctx, w.one("SELECT id FROM connections WHERE label = '"+label+"'"), string(w.owner.ID), b, w.s().now())
		if err != nil || known != (label == "acme") {
			t.Errorf("%s: known %v, %v", label, known, err)
		}
		if label == "acme" {
			if got := w.one("SELECT state FROM browser_runs"); got != want {
				t.Errorf("it is %s", got)
			}
		}
	}
}

// A late browser that the provider lists with another profile, or with none, is ended and never used. Its own profile waits.
func TestLateBrowserInAnotherProfile(t *testing.T) {
	for _, listed := range []string{"external-2", ""} {
		t.Run(listed, func(t *testing.T) {
			w, f, con := provided(t)
			f.start = func(Run) (bool, error) { return false, errLost }
			id := w.open(w.agent(w.owner.ID))
			f.start = nil
			f.runs = []Browser{w.mine("late", f.asked[0].ID, listed)}
			w.round(firstLook)
			w.has(con, "ending held")
			w.isOver(id, stateEnding, "browser_failed")
			if late := w.said(EventLateBrowser); len(late) != 1 || late[0]["reason"] != endOther {
				t.Errorf("the log has %v", late)
			}
			w.round(0)
			w.has(con, "saved")
			w.isOver(id, stateEnded, "browser_failed")
			if !slices.Equal(f.ended, []string{"late"}) {
				t.Errorf("ended %q", f.ended)
			}
		})
	}
}

// The provider never confirms that a browser has ended, or that its profile is saved. No time of kelso's own frees the profile:
// whoever may do so sees why it waits, an agent is told, and a person frees it. The old browser is still asked to end.
func TestProviderThatNeverConfirms(t *testing.T) {
	for name, c := range map[string]struct {
		longest time.Duration
		runs    bool
		reason  string
	}{
		"it says nothing":      {6 * time.Hour, false, "profile is saved"}, // its own limit ended the browser
		"and has no limit":     {0, false, "browser has ended"},
		"it says that it runs": {6 * time.Hour, true, "browser has ended"},
	} {
		t.Run(name, func(t *testing.T) {
			w, f, con := provided(t)
			f.longest, f.stuck = c.longest, errLost
			if !c.runs {
				f.unsaid = errLost
			}
			p, next := w.agent(w.owner.ID), w.agent(w.owner.ID)
			old := w.open(p)
			waits := w.open(next)
			if err := w.s().Close(w.ctx, p, old); err != nil {
				t.Fatal(err)
			}
			if u, err := w.s().Uncertain(w.ctx, w.owner, "shop"); err != nil || len(u) != 0 {
				t.Errorf("uncertain at once: %+v, %v", u, err)
			}
			since := w.clock.Now().Add(time.Second)
			w.round(time.Second)
			for range 5 {
				w.round(longestPause)
			}
			for agent, id := range map[*core.Principal]string{&p: old, &next: waits} {
				if got, err := w.s().Get(w.ctx, *agent, id); err != nil || !strings.Contains(got.Uncertain, "uncertain since "+since.UTC().Format(time.RFC3339)) {
					t.Errorf("%+v, %v", got, err)
				}
			}
			w.round(1000 * time.Hour)
			next = w.agent(w.owner.ID) // the login of the other one is over
			for range 5 {
				w.round(longestPause)
			}
			seen, err := w.s().Uncertain(w.ctx, w.owner, "shop")
			if err != nil || len(seen) != 1 || !strings.Contains(seen[0].Reason, c.reason) || seen[0].Until != nil || seen[0].ReleasedBy != "" {
				t.Fatalf("the owner sees %+v, %v", seen, err)
			}
			u := seen[0]
			_, err = w.s().Uncertain(w.ctx, next, "shop")
			w.refused(err, problem.PolicyDenied)
			_, err = w.s().Request(w.ctx, next, request("shop"))
			w.refused(err, problem.Conflict)
			if !strings.Contains(err.Error(), u.Reason+"; an owner or admin of the workspace can release it") {
				t.Errorf("the agent is told %v", err)
			}
			if f.sent() != 1 {
				t.Fatalf("%d starts", f.sent())
			}

			w.refused(w.s().Free(w.ctx, next, "shop", u.Run), problem.PolicyDenied)
			if err := w.s().Free(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
				t.Fatal(err)
			}
			if said := w.said(EventProfileFreed); len(said) != 1 || said[0]["actor"] != string(w.owner.ID) {
				t.Errorf("the log has %v", said)
			}
			id := w.open(next)
			w.isOver(id, stateReady, "")
			seen, err = w.s().Uncertain(w.ctx, w.owner, "shop")
			if err != nil || len(seen) != 1 || seen[0].Run != u.Run || seen[0].ReleasedBy != w.owner.ID || seen[0].Reason != u.Reason || !seen[0].Since.Equal(u.Since) {
				t.Errorf("after the release the owner sees %+v, %v", seen, err)
			}
			f.stuck, f.unsaid = nil, nil
			w.round(longestPause)
			w.round(firstLook)
			w.has(con, "saved", "running held")
			w.isOver(id, stateReady, "")
		})
	}
}

// Whoever waits for an unclear start sees until when, if the provider guarantees an end and nobody chose to wait.
func TestUncertainStart(t *testing.T) {
	for name, c := range map[string]struct {
		within time.Duration
		choice string
		until  bool
	}{"guaranteed": {time.Minute, "free", true}, "not guaranteed": {0, "free", false}, "somebody waits": {time.Minute, "wait", false}} {
		t.Run(name, func(t *testing.T) {
			w, f, _ := provided(t)
			w.exec("UPDATE workspaces SET browser_unclear_start = '%s'", c.choice)
			f.within = c.within
			f.start = func(Run) (bool, error) { return false, errLost }
			sent := w.clock.Now()
			w.open(w.agent(w.owner.ID))
			for range unconfirmedAfter {
				w.round(longestPause)
			}
			seen, err := w.s().Uncertain(w.ctx, w.owner, "shop")
			if err != nil || len(seen) != 1 || !strings.Contains(seen[0].Reason, "no clear answer") {
				t.Fatalf("%+v, %v", seen, err)
			}
			u := seen[0]
			if (u.Until != nil) != c.until || c.until && !u.Until.Equal(sent.Add(f.over(askedLimit))) {
				t.Errorf("until %v", u.Until)
			}
			if n := len(w.said(EventUncertain)); n != 1 {
				t.Errorf("%d entries", n)
			}
		})
	}
}

// A browser turns up late beside the one that has the profile by now. When that one is over, the next waits for the late one too.
func TestNextWaitsForALateBrowser(t *testing.T) {
	w, f, con := provided(t)
	f.start = func(Run) (bool, error) { return false, errLost }
	w.open(w.agent(w.owner.ID))
	w.round(f.over(askedLimit))
	w.has(con, "freed")
	f.start = nil
	p := w.agent(w.owner.ID)
	id := w.open(p)
	w.isOver(id, stateReady, "")
	w.longSession()
	f.stuck = errLost
	f.runs = append(f.runs, w.mine("late", f.asked[0].ID, "external"))
	w.round(searchEvery)
	w.has(con, "ending", "running held")

	next := w.open(w.agent(w.owner.ID))
	if err := w.s().Close(w.ctx, p, id); err != nil {
		t.Fatal(err)
	}
	f.runs = f.runs[1:] // the session's own has ended
	w.round(checkTime)
	w.round(notSentPause)
	w.has(con, "ending", "saved")
	w.isOver(next, stateWaiting, "")
	if f.sent() != 2 {
		t.Fatalf("%d starts", f.sent())
	}
	f.stuck = nil
	w.round(longestPause)
	w.isOver(next, stateReady, "")
	w.has(con, "saved", "saved", "running held")
}

// Somebody said that a browser has ended, it goes on, and somebody else may have the profile by now.
func TestBrowserRunsOnAfterItWasSaidToHaveEnded(t *testing.T) {
	w, f, _ := provided(t)
	w.open(w.agent(w.owner.ID))
	run := w.one("SELECT id FROM browser_runs")
	if err := w.s().SayEnded(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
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
	w, _, con := provided(t)
	b := w.mine("lost", ids.New(ids.PrefixBrowserRun), "external")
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
}

// That a late browser is gone says nothing about the one of the session that ends at the same time.
func TestLateBrowserSettlesOnlyItself(t *testing.T) {
	w, f, con := provided(t)
	f.start = func(Run) (bool, error) { return false, errLost }
	w.open(w.agent(w.owner.ID))
	w.round(f.over(askedLimit))
	f.start = nil
	p := w.agent(w.owner.ID)
	id := w.open(p)
	w.longSession()
	f.stuck = errLost
	f.runs = append(f.runs, w.mine("late", f.asked[0].ID, "external"))
	w.round(searchEvery)
	if err := w.s().Close(w.ctx, p, id); err != nil {
		t.Fatal(err)
	}
	f.runs = f.runs[:1] // the late one has ended, and the session's own runs on
	w.round(longestPause)
	w.has(con, "saved", "ending held")
	w.isOver(id, stateEnding, "closed")
}

// Nobody uses the provider's connection any more, and the start that a person freed is carried out after all. It is found and
// ended. Nothing new starts there.
func TestLateBrowserAtAProviderThatIsOff(t *testing.T) {
	for _, status := range []string{"disabled", "removed"} {
		t.Run(status, func(t *testing.T) {
			w, f, con := provided(t)
			id := w.freedWhileOff(f, status)
			w.stillNeeded("true")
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
			w.stillNeeded("false")
		})
	}
}

// Where the provider guarantees no end, the credential of a removed connection would be kept for good.
func TestFreedStartAtARemovedProviderWithoutALimit(t *testing.T) {
	w, f, _ := provided(t)
	f.longest = 0
	w.freedWhileOff(f, "removed")
	w.stillNeeded("false")
}

// A known browser is ended through its connection also when that was removed and a person has freed the profile: until the
// provider confirms it, or a person says so, whatever the provider's limit says. A new session in the profile isn't meant by that word.
func TestFreedProfileOfAKnownBrowserAtARemovedProvider(t *testing.T) {
	for name, c := range map[string]struct {
		longest time.Duration
		unsaid  error
		saving  bool
		says    bool
	}{
		"no limit, and no answer":              {0, errLost, false, false},
		"it runs on past its limit":            {6 * time.Hour, nil, false, false},
		"it isn't saved":                       {6 * time.Hour, nil, true, false},
		"nobody answers, and a person says it": {0, errLost, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			w, f, con := provided(t)
			f.longest, f.unsaid, f.saving = c.longest, c.unsaid, c.saving
			if !c.saving {
				f.stuck = errLost
			}
			p := w.agent(w.owner.ID)
			if err := w.s().Close(w.ctx, p, w.open(p)); err != nil {
				t.Fatal(err)
			}
			w.round(0)
			w.exec("UPDATE connections SET status = 'removed' WHERE label = 'acme'")
			if err := w.s().Free(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
				t.Fatal(err)
			}
			w.round(1000 * time.Hour)
			w.stillNeeded("true")
			if c.says {
				if err := w.s().SayEnded(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
					t.Fatal(err)
				}
			} else {
				f.stuck, f.unsaid, f.saving = nil, nil, false
				w.round(longestPause)
				w.round(firstLook)
			}
			w.has(con, "saved")
			w.stillNeeded("false")
			if err := w.s().SayEnded(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
				t.Errorf("said of one that is settled: %v", err)
			}
		})
	}
}

// A person looked at the old browser and says that it has ended, or that the profile is to be freed from it. The word can come
// twice, or when the next session has the profile or ends already. It never counts for the browser of that session.
func TestWordNamesItsBrowser(t *testing.T) {
	for name, ending := range map[string]bool{"the next one runs": false, "the next one ends": true} {
		t.Run(name, func(t *testing.T) {
			w, f, con := provided(t)
			if _, err := w.at("other", "external-2"); err != nil {
				t.Fatal(err)
			}
			f.stuck, f.unsaid = errLost, errLost
			p := w.agent(w.owner.ID)
			if err := w.s().Close(w.ctx, p, w.open(p)); err != nil {
				t.Fatal(err)
			}
			old := w.shown("shop")
			w.refused(w.s().SayEnded(w.ctx, w.owner, "other", old), problem.NotFound)
			w.refused(w.s().Free(w.ctx, w.owner, "other", old), problem.NotFound)
			free := func() {
				t.Helper()
				if err := w.s().Free(w.ctx, w.owner, "shop", old); err != nil {
					t.Fatal(err)
				}
			}
			free()
			id := w.open(p)
			held, state := "running held", stateReady
			if ending {
				if err := w.s().Close(w.ctx, p, id); err != nil {
					t.Fatal(err)
				}
				held, state = "ending held", stateEnding
			}
			free()
			w.has(con, "ending", held)
			for range 2 {
				if err := w.s().SayEnded(w.ctx, w.owner, "shop", old); err != nil {
					t.Fatal(err)
				}
				w.has(con, "saved", held)
				if got := w.row(id).State; got != state {
					t.Errorf("the next session is %s", got)
				}
			}
			if said, freed := len(w.said(EventSaidEnded)), len(w.said(EventProfileFreed)); said != 1 || freed != 1 {
				t.Errorf("the log has %d and %d entries", said, freed)
			}
		})
	}
}

// A lost start that a person freed the profile from may still come, also when others had the profile after it. It is shown until
// the provider guarantees that it is over, and nobody can say that it has ended: nobody ever saw its browser.
func TestReleasedStartIsShown(t *testing.T) {
	for name, within := range map[string]time.Duration{"guaranteed": 10 * time.Minute, "not guaranteed": 0} {
		t.Run(name, func(t *testing.T) {
			w, f, _ := provided(t)
			f.within, f.stuck, f.unsaid = within, errLost, errLost
			f.start = func(Run) (bool, error) { return false, errLost }
			sent, p := w.clock.Now(), w.agent(w.owner.ID)
			id := w.open(p)
			f.start = nil
			var released []string
			for range 3 { // the lost start, and two browsers that never end
				released = append(released, w.shown("shop"))
				if len(released) > 1 {
					if err := w.s().Close(w.ctx, p, id); err != nil {
						t.Fatal(err)
					}
				}
				if err := w.s().Free(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
					t.Fatal(err)
				}
				w.s().starts.Wait()
				if len(released) > 1 {
					id = w.open(p)
				}
			}
			w.isOver(id, stateReady, "")
			lost := released[0]
			shown := func(want []string) (start *Uncertain) {
				t.Helper()
				seen, err := w.s().Uncertain(w.ctx, w.owner, "shop")
				if err != nil || len(seen) != len(want) {
					t.Fatalf("%+v, %v", seen, err)
				}
				for i, u := range seen {
					if !slices.Contains(want, u.Run) || u.ReleasedBy != w.owner.ID || !u.Since.Equal(sent) {
						t.Errorf("%+v", u)
					}
					if u.Run == lost {
						start = &seen[i]
					}
				}
				return start
			}
			u := shown(released)
			if u == nil || !strings.Contains(u.Reason, "no clear answer") || (u.Until != nil) != (within > 0) ||
				u.Until != nil && !u.Until.Equal(sent.Add(f.over(askedLimit))) {
				t.Fatalf("the start is shown as %+v", u)
			}
			w.refused(w.s().SayEnded(w.ctx, w.owner, "shop", lost), problem.Conflict)
			w.clock.Advance(f.over(askedLimit))
			if within > 0 {
				released = released[1:]
			}
			shown(released)
		})
	}
}

// Whoever may manage the profile looked at the provider's page: nothing came of the start that they freed it from. That settles
// this one alone. A deletion doesn't wait for it any more either, and if its browser turns up after all, it is ended.
func TestSaidThatNothingCame(t *testing.T) {
	w, f, con := provided(t)
	f.within = 0
	f.start = func(Run) (bool, error) { return false, errLost }
	p := w.agent(w.owner.ID)
	id := w.open(p)
	lost := w.shown("shop")
	say := func(by core.Principal, run string) error { return w.s().SayNeverCame(w.ctx, by, "shop", run) }
	w.refused(say(w.owner, lost), problem.Conflict) // it keeps the profile
	f.start = nil
	if err := w.s().Free(w.ctx, w.owner, "shop", lost); err != nil {
		t.Fatal(err)
	}
	w.s().starts.Wait()
	w.refused(say(p, lost), problem.PolicyDenied)
	w.refused(say(w.owner, "brr_other"), problem.NotFound)
	w.refused(say(w.owner, w.shown("shop")), problem.Conflict) // that one runs
	open := func() string {
		return w.one("SELECT kelso_browser_open(state, freed_by, gone_by, over_at, now())::text FROM browser_runs WHERE id = '" + lost + "'")
	}
	if open() != "true" {
		t.Error("nothing would wait for it")
	}
	for range 2 {
		if err := say(w.owner, lost); err != nil {
			t.Fatal(err)
		}
	}
	if said := w.said(EventSaidEnded); len(said) != 1 || said[0]["run"] != lost || said[0]["actor"] != string(w.owner.ID) {
		t.Errorf("the log has %v", said)
	}
	if seen, err := w.s().Uncertain(w.ctx, w.owner, "shop"); err != nil || len(seen) != 0 || open() != "false" {
		t.Errorf("still shown: %+v, %v", seen, err)
	}
	w.has(con, "freed", "running held")
	w.isOver(id, stateReady, "")

	w.longSession()
	f.runs = append(f.runs, w.mine("late", lost, "external"))
	w.round(searchEvery)
	w.round(checkTime)
	w.has(con, "saved", "running held")
	if !slices.Equal(f.ended, []string{"late"}) {
		t.Errorf("ended %q", f.ended)
	}
}

// Where the provider guarantees an end, the start is over by itself, and until then its browser may still have to be ended.
func TestNobodySaysThatNothingCameTooEarly(t *testing.T) {
	w, f, _ := provided(t)
	w.freedWhileOff(f, "removed")
	w.refused(w.s().SayNeverCame(w.ctx, w.owner, "shop", w.shown("shop")), problem.Conflict)
	w.stillNeeded("true")
}

func (w *world) freedWhileOff(f *pretend, status string) string {
	w.Helper()
	f.start = func(Run) (bool, error) { return false, errLost }
	id := w.open(w.agent(w.owner.ID))
	w.exec("UPDATE connections SET status = '%s' WHERE label = 'acme'", status)
	w.stillNeeded("true")
	if err := w.s().Free(w.ctx, w.owner, "shop", w.shown("shop")); err != nil {
		w.Fatal(err)
	}
	w.s().starts.Wait()
	return id
}

// stillNeeded fails unless the provider's credential is kept, or isn't.
func (w *world) stillNeeded(want string) {
	w.Helper()
	at := w.clock.Now().UTC().Format(time.RFC3339Nano)
	if got := w.one("SELECT kelso_browsers_left(workspace_id, id, '" + at + "')::text FROM connections WHERE label = 'acme'"); got != want {
		w.Errorf("the provider's credential is needed: %s, want %s", got, want)
	}
}

// A provider that keeps no marks is allowed. Nothing is searched for there, and a lost start keeps its profile until
// it is certainly over.
func TestProviderThatKeepsNoMarks(t *testing.T) {
	w, f, con := provided(t)
	f.unmarked, f.list = true, errLost
	f.start = func(Run) (bool, error) { return false, errLost }
	w.open(w.agent(w.owner.ID))
	w.has(con, "unclear held")
	f.start = nil
	w.round(f.over(askedLimit))
	w.has(con, "freed")
	w.isOver(w.open(w.agent(w.owner.ID)), stateReady, "")
}
