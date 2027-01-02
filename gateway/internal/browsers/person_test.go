package browsers

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

func personWorld(t *testing.T) (*world, *fakes.WebSessions, string) {
	t.Helper()
	w := testWorld(t)
	sessions := &fakes.WebSessions{}
	sessions.Set(w.wsp, w.owner.WebSession, core.WebSessionState{User: core.UserID(w.owner.ID), IdleExpiresAt: w.clock.Now().Add(time.Hour), ExpiresAt: w.clock.Now().Add(time.Hour)})
	w.cfg.Sessions = sessions
	w.cfg.PersonTokens = w.tokens
	w.restart()
	id, err := w.s().MakeProfile(w.ctx, w.owner, Profile{Label: "personal", Personal: true})
	if err != nil {
		t.Fatal(err)
	}
	return w, sessions, string(id)
}

func beginPerson(w *world, con string) PersonSession {
	w.Helper()
	p, err := w.s().BeginSignIn(core.WithStepUp(w.ctx), w.owner, con, 15*time.Minute, new(true))
	if err != nil {
		w.Fatal(err)
	}
	return p
}

func viewerSecret(w *world, con string) (ViewerGrant, string) {
	w.Helper()
	g, err := w.s().OpenSignInViewer(w.ctx, w.owner, con)
	if err != nil {
		w.Fatal(err)
	}
	_, secret, ok := strings.Cut(g.Address, "#")
	if !ok || secret == "" {
		w.Fatal("no admission fragment")
	}
	return g, secret
}

// A person's sign-in has no agent lineage, cannot be opened by an agent, and concurrent starts join the same session.
func TestPersonSignInIsExclusiveAndRepeatedStartsJoin(t *testing.T) {
	w, _, con := personWorld(t)
	_, err := w.s().BeginSignIn(w.ctx, w.owner, con, time.Minute, new(true))
	w.refused(err, problem.StepUpRequired)
	agent := w.agent(w.owner.ID)
	_, err = w.s().BeginSignIn(core.WithStepUp(w.ctx), agent, con, time.Minute, new(true))
	w.refused(err, problem.PolicyDenied)
	var wg sync.WaitGroup
	ids := make(chan string, 4)
	for range 4 {
		wg.Go(func() {
			p, err := w.s().BeginSignIn(core.WithStepUp(w.ctx), w.owner, con, 15*time.Minute, new(true))
			if err != nil {
				w.Error(err)
				return
			}
			ids <- p.Session
		})
	}
	wg.Wait()
	close(ids)
	var first string
	for id := range ids {
		if first == "" {
			first = id
		}
		if id == "" || id != first {
			t.Fatalf("another session: %s, %s", first, id)
		}
	}
	w.tx(func(q *store.Queries) error {
		rows, err := q.BrowserSessionGet(w.ctx, string(w.wsp), first)
		if err != nil {
			return err
		}
		if len(rows) != 1 || rows[0].FamilyID != nil || rows[0].WorkSessionID != nil || deref(rows[0].PersonID) != string(w.owner.ID) {
			t.Fatalf("person represented as an agent: %+v", rows)
		}
		return nil
	})
	_, err = w.s().Token(w.ctx, agent, first)
	w.refused(err, problem.NotFound)
}

// A viewer secret works once; replacing it ends that viewer, not the person's browser or its clean-start instruction.
func TestPersonViewerIsSingleUseAndCanBeReplaced(t *testing.T) {
	w, _, con := personWorld(t)
	started := beginPerson(w, con)
	g, secret := viewerSecret(w, con)
	_, err := w.s().byViewer(w.ctx, g.Viewer, secret, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.s().byViewer(w.ctx, g.Viewer, secret, true, nil)
	w.refused(err, problem.Unauthenticated)
	w.tx(func(q *store.Queries) error {
		rows, err := q.BrowserViewerGet(w.ctx, string(w.wsp), g.Viewer)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(secret))
		if len(rows) != 1 || !bytes.Equal(rows[0].SecretHash, sum[:]) {
			t.Fatal("the grant hash was not stored")
		}
		return nil
	})
	next, _ := viewerSecret(w, con)
	if next.Viewer == g.Viewer {
		t.Fatal("revived the old viewer")
	}
	_, err = w.s().byViewer(w.ctx, g.Viewer, "", false, nil)
	w.refused(err, problem.Unauthenticated)
	p, err := w.s().SignInSession(w.ctx, w.owner, con)
	if err != nil || p.Session != started.Session || p.State == stateEnding || p.State == stateEnded {
		t.Fatalf("viewer rotation ended the session: %+v, %v", p, err)
	}
	if err := w.s().change(w.ctx, con, func(p *profile) error {
		run, err := p.running()
		if err != nil {
			return err
		}
		if !run.EmptyProfile || run.GetViewerId() != next.Viewer {
			t.Fatal("rotation changed the clean start or controller")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.logs.String(), secret) {
		t.Fatal("viewer secret was logged")
	}
}

// Expiring an unused grant does not end the sign-in; the profile page can issue a new one.
func TestPersonViewerGrantExpiryLeavesSessionAlive(t *testing.T) {
	w, _, con := personWorld(t)
	beginPerson(w, con)
	g, secret := viewerSecret(w, con)
	w.clock.Advance(2 * time.Minute)
	_, err := w.s().byViewer(w.ctx, g.Viewer, secret, true, nil)
	w.refused(err, problem.Unauthenticated)
	_, fresh := viewerSecret(w, con)
	if fresh == secret {
		t.Fatal("reused a secret")
	}
}

// A signed-out person loses both viewing and the worker's running lease; a refusal commits the session's ending.
func TestPersonSignOutEndsSessionAndRefusesViewer(t *testing.T) {
	w, sessions, con := personWorld(t)
	started := beginPerson(w, con)
	g, secret := viewerSecret(w, con)
	if _, err := w.s().byViewer(w.ctx, g.Viewer, secret, true, nil); err != nil {
		t.Fatal(err)
	}
	sessions.End(w.wsp, w.owner.WebSession)
	_, err := w.s().byViewer(w.ctx, g.Viewer, "", false, nil)
	w.refused(err, problem.Unauthenticated)
	w.tx(func(q *store.Queries) error {
		rows, err := q.BrowserSessionGet(w.ctx, string(w.wsp), started.Session)
		if err == nil && (len(rows) != 1 || rows[0].State != stateEnding) {
			t.Fatalf("refusal lost the ending: %+v", rows)
		}
		return err
	})
}

// Human session time keeps running while the human has control, even with an unexpired worker lease.
func TestPersonSessionLengthEndsUnderWorkerLease(t *testing.T) {
	w, _, con := personWorld(t)
	p, err := w.s().BeginSignIn(core.WithStepUp(w.ctx), w.owner, con, time.Minute, new(true))
	if err != nil {
		t.Fatal(err)
	}
	f, err := w.s().connected(w.ctx, w.host)
	if err != nil {
		t.Fatal(err)
	}
	number := uint64(w.wanted(con).Number)
	if err := w.s().reached(w.ctx, f, &v1.Reached{ProfileId: con, Number: number}); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(time.Minute)
	if ok, err := w.s().renew(w.ctx, f, &v1.Renew{Subject: &v1.Renew_Profile{Profile: &v1.Held{ProfileId: con, Number: number}}}); err != nil || ok {
		t.Fatalf("elapsed human renewed: %v, %v", ok, err)
	}
	state, err := w.s().SignInSession(w.ctx, w.owner, con)
	if err != nil || state.Session != p.Session || state.State != stateEnding {
		t.Fatalf("%+v, %v", state, err)
	}
}

// Only the current stopped state and its matching save proof may tell the person that the sign-in was saved.
func TestPersonSignInSavedOnlyAfterCurrentWorkerConfirmation(t *testing.T) {
	for _, confirmed := range []bool{false, true} {
		t.Run(fmt.Sprint(confirmed), func(t *testing.T) {
			w, _, con := personWorld(t)
			p := beginPerson(w, con)
			f, err := w.s().connected(w.ctx, w.host)
			if err != nil {
				t.Fatal(err)
			}
			number := uint64(w.wanted(con).Number)
			if err := w.s().reached(w.ctx, f, &v1.Reached{ProfileId: con, Number: number, SavedSessionId: p.Session}); err != nil {
				t.Fatal(err)
			}
			status, err := w.s().SignInSession(w.ctx, w.owner, con)
			if err != nil || status.Saved {
				t.Fatalf("running save: %+v, %v", status, err)
			}
			if _, err := w.s().EndSignIn(w.ctx, w.owner, con); err != nil {
				t.Fatal(err)
			}
			if err := w.s().reached(w.ctx, f, &v1.Reached{ProfileId: con, Number: number, SavedSessionId: p.Session}); err != nil {
				t.Fatal(err)
			}
			status, err = w.s().SignInSession(w.ctx, w.owner, con)
			if err != nil || status.Saved || status.State != stateEnding {
				t.Fatalf("stale save: %+v, %v", status, err)
			}
			number = uint64(w.wanted(con).Number)
			saved := ""
			if confirmed {
				saved = p.Session
			}
			if err := w.s().reached(w.ctx, f, &v1.Reached{ProfileId: con, Number: number, SavedSessionId: saved}); err != nil {
				t.Fatal(err)
			}
			status, err = w.s().SignInSession(w.ctx, w.owner, con)
			if err != nil || status.Saved != confirmed || status.State != stateEnded {
				t.Fatalf("stopped save: %+v, %v", status, err)
			}
		})
	}
}

// Narrowing a person's CLI login to personal connections withdraws an existing shared sign-in as well as future viewers.
func TestPersonSharedSignInDoesNotSurvivePersonalOnlyLoginScope(t *testing.T) {
	w, _, _ := personWorld(t)
	con := w.profile("shared")
	family := ids.New(ids.PrefixFamily)
	w.exec(`INSERT INTO token_families (workspace_id, id, principal_id, level, scopes, depth, root_principal_id)
 VALUES ('%s','%s','%s','standard','{ops:read,ops:write,admin:connections,admin:personal_connections}',0,'%s')`, w.wsp, family, w.owner.ID, w.owner.ID)
	by, err := w.tokens.Standing(w.ctx, w.wsp, core.FamilyID(family))
	if err != nil {
		t.Fatal(err)
	}
	started, err := w.s().BeginSignIn(core.WithStepUp(w.ctx), by, con, time.Minute, new(true))
	if err != nil {
		t.Fatal(err)
	}
	grant, err := w.s().OpenSignInViewer(w.ctx, by, con)
	if err != nil {
		t.Fatal(err)
	}
	_, secret, _ := strings.Cut(grant.Address, "#")
	if _, err := w.s().byViewer(w.ctx, grant.Viewer, secret, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := w.tokens.NarrowFamily(w.ctx, w.wsp, by.Family, tokens.ConstraintRequest{}, []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeAdminPersonalConnections}); err != nil {
		t.Fatal(err)
	}
	_, err = w.s().byViewer(w.ctx, grant.Viewer, "", false, nil)
	w.refused(err, problem.Unauthenticated)
	if got := w.row(started.Session); got.State != stateEnding {
		t.Fatalf("narrowed shared session still runs: %s", got.State)
	}
}

// A stale request principal cannot borrow a different, still-live login's human browser after its own scope was narrowed.
func TestPersonViewerGrantRechecksTheCallingLogin(t *testing.T) {
	w, _, _ := personWorld(t)
	con := w.profile("shared")
	beginPerson(w, con)
	family := ids.New(ids.PrefixFamily)
	w.exec(`INSERT INTO token_families (workspace_id, id, principal_id, level, scopes, depth, root_principal_id)
 VALUES ('%s','%s','%s','standard','{ops:read,ops:write,admin:connections,admin:personal_connections}',0,'%s')`, w.wsp, family, w.owner.ID, w.owner.ID)
	by, err := w.tokens.Standing(w.ctx, w.wsp, core.FamilyID(family))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.tokens.NarrowFamily(w.ctx, w.wsp, by.Family, tokens.ConstraintRequest{}, []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeAdminPersonalConnections}); err != nil {
		t.Fatal(err)
	}
	_, err = w.s().OpenSignInViewer(w.ctx, by, con)
	w.refused(err, problem.InsufficientScope)
	if w.count("browser_viewers") != 0 {
		t.Fatal("a narrowed calling login received a viewer grant")
	}
}

// A profile counts as used once a browser ran on it, whoever's and however it ended; a start that no worker took doesn't.
func TestPersonSignInTellsAUsedProfile(t *testing.T) {
	w, _, con := personWorld(t)
	used := func(want bool, when string) {
		t.Helper()
		if v, err := w.s().SignInSession(w.ctx, w.owner, con); err != nil || v.Used != want {
			t.Fatalf("%s: used %v, %v", when, v.Used, err)
		}
	}
	used(false, "new")
	p := beginPerson(w, con)
	used(false, "waiting for its worker")
	f, err := w.s().connected(w.ctx, w.host)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.s().reached(w.ctx, f, &v1.Reached{ProfileId: con, Number: uint64(w.wanted(con).Number), SavedSessionId: p.Session}); err != nil {
		t.Fatal(err)
	}
	used(true, "running")
	if _, err := w.s().EndSignIn(w.ctx, w.owner, con); err != nil {
		t.Fatal(err)
	}
	if err := w.s().reached(w.ctx, f, &v1.Reached{ProfileId: con, Number: uint64(w.wanted(con).Number)}); err != nil {
		t.Fatal(err)
	}
	used(true, "ended without a confirmed save")
}

// A start that leaves the choice out never destroys anything: it joins the person's running session whatever that said, and
// is refused once a browser ran on the profile, also when that was only an agent's and this person never signed in.
func TestPersonSignInWithoutAChoice(t *testing.T) {
	begin := func(w *world, con string, clean *bool) (PersonSession, error) {
		return w.s().BeginSignIn(core.WithStepUp(w.ctx), w.owner, con, 0, clean)
	}
	starts := func(w *world, con string) (empty bool) {
		return strings.Contains(string(w.wanted(con).Want), "emptyProfile")
	}
	t.Run("joins a session that kept its sign-ins", func(t *testing.T) {
		w, _, con := personWorld(t)
		first, err := w.s().BeginSignIn(core.WithStepUp(w.ctx), w.owner, con, 20*time.Minute, new(false))
		if err != nil {
			t.Fatal(err)
		}
		w.reach(con, 0)
		if same, err := begin(w, con, nil); err != nil || same.Session != first.Session || !same.EndsAt.Equal(first.EndsAt) {
			t.Fatalf("%+v, %v", same, err)
		}
		if starts(w, con) {
			t.Error("the running session would start empty")
		}
	})
	t.Run("only an agent used it", func(t *testing.T) {
		w, _, con := personWorld(t)
		agent := w.agent(w.owner.ID)
		if err := w.s().Close(w.ctx, agent, w.ran(agent, con)); err != nil {
			t.Fatal(err)
		}
		w.reach(con, 0)
		if v, err := w.s().SignInSession(w.ctx, w.owner, con); err != nil || v.State != "" || v.Busy || !v.Used {
			t.Fatalf("%+v, %v", v, err)
		}
		_, err := begin(w, con, nil)
		w.refused(err, problem.InvalidInput)
		if _, err := begin(w, con, new(false)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("unused", func(t *testing.T) {
		w, _, con := personWorld(t)
		v, err := begin(w, con, nil)
		if err != nil || !starts(w, con) || !v.EndsAt.Equal(w.clock.Now().Add(15*time.Minute)) {
			t.Fatalf("%+v, %v", v, err)
		}
	})
}
