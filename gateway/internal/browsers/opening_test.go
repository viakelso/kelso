package browsers

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// A profile that is made while a give-up holds its host's lock waits for it, and then finds the host gone: it isn't
// attached behind the back of whoever gave the host up.
func TestAProfileWaitsForAGiveUp(t *testing.T) {
	w := testWorld(t)
	locked, release, gaveUp := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		gaveUp <- w.cfg.Tx(w.ctx, w.wsp, func(q *store.Queries) error {
			if _, err := q.BrowserHostLock(w.ctx, string(w.wsp), w.host); err != nil {
				return err
			}
			if _, err := q.BrowserHostGiveUp(w.ctx, string(w.owner.ID), time.Now(), string(w.wsp), w.host); err != nil {
				return err
			}
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked
	made := make(chan error, 1)
	go func() {
		_, err := w.s().CreateProfile(w.ctx, w.owner, Profile{Label: "late", Host: w.host, Hosts: []string{"shop.example"}})
		made <- err
	}()
	select {
	case err := <-made:
		t.Fatalf("made while the host was locked: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-gaveUp; err != nil {
		t.Fatal(err)
	}
	if err := <-made; kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("a profile on a host given up: %v", err)
	}
}

// Whoever waits hears that the profile is in use, and not that something may be wrong with its worker. Only the login that
// opened a session hears which one it is: it can close one that a killed command left behind.
func TestWaitingNamesWhatHasTheProfile(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	w.rules(allowed, "shop")
	first, other := w.agent(w.owner.ID), w.agent(w.owner.ID)
	waits := func(p core.Principal, id, want string) {
		t.Helper()
		if got, err := w.s().Get(w.ctx, p, id); err != nil || got.WaitsFor != want {
			t.Errorf("waits for %q, %v; want %q", got.WaitsFor, err, want)
		}
	}
	has := w.ran(first, con)
	again := request(con)
	again.Purpose = "return paper"
	o, err := w.s().Request(w.ctx, first, again)
	if err != nil {
		t.Fatal(err)
	}
	theirs := w.approved(other, con)
	waits(first, has, "")
	waits(first, o.Session, "your own session "+has+" has the browser profile; close it if nothing uses it any more")
	waits(other, theirs, "another session has the browser profile")
	later := first // the same login in another work session, which couldn't close it
	later.Session = core.SessionID(ids.New(ids.PrefixSession))
	w.exec(`INSERT INTO work_sessions (workspace_id, id, root_principal_id, creator_family_id, created_at, last_active_at, expires_at)
	  SELECT workspace_id, '%s', root_principal_id, creator_family_id, created_at, last_active_at, expires_at FROM work_sessions WHERE id = '%s'`, later.Session, first.Session)
	waits(later, w.approved(later, con), "another session has the browser profile")

	now := w.clock.Now().UTC().Truncate(time.Second)
	w.exec("UPDATE browser_sessions SET state = 'active', active_at = '%s', turn_at = '%[1]s' WHERE id = '%s'", now.Format(time.RFC3339), has)
	until := now.Add(time.Hour).Format(time.RFC3339)
	waits(other, theirs, "another session has the browser profile until "+until+" at the latest")

	w.exec("UPDATE browser_sessions SET state = 'person', person_since = '%s' WHERE id = '%s'", now.Format(time.RFC3339), has)
	waits(other, theirs, "a person uses the browser profile now")
	w.exec("UPDATE browser_sessions SET state = 'active', person_since = NULL WHERE id = '%s'", has)
	if err := w.s().Close(w.ctx, first, has); err != nil {
		t.Fatal(err)
	}
	waits(other, theirs, "the browser of the session before this one is closing")
}
