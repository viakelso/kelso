package browsers

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
	browsertest "viakelso.com/kelso/browser/testkit"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// A viewer belongs to the login that opened it, even when another login keeps the person's browser alive.
func TestPersonViewerEndsWithItsIssuingWebLogin(t *testing.T) {
	for _, admitted := range []bool{false, true} {
		t.Run(map[bool]string{false: "unused", true: "admitted"}[admitted], func(t *testing.T) {
			w, sessions, con := personWorld(t)
			start := beginPerson(w, con)
			by := w.owner
			by.WebSession = "second-login"
			sessions.Set(w.wsp, by.WebSession, core.WebSessionState{User: core.UserID(by.ID), IdleExpiresAt: w.clock.Now().Add(time.Hour), ExpiresAt: w.clock.Now().Add(time.Hour)})
			grant, err := w.s().OpenSignInViewer(w.ctx, by, con)
			if err != nil {
				t.Fatal(err)
			}
			_, secret, _ := strings.Cut(grant.Address, "#")
			if admitted {
				if _, err := w.s().byViewer(w.ctx, grant.Viewer, secret, true, nil); err != nil {
					t.Fatal(err)
				}
			}
			sessions.Set(w.wsp, by.WebSession, core.WebSessionState{})
			_, err = w.s().byViewer(w.ctx, grant.Viewer, secret, !admitted, nil)
			w.refused(err, problem.Unauthenticated)
			if row := w.row(start.Session); row.State == stateEnding || row.State == stateEnded {
				t.Fatal("ending the viewer's login ended another login's browser")
			}
			w.tx(func(q *store.Queries) error {
				rows, err := q.BrowserViewerGet(w.ctx, string(w.wsp), grant.Viewer)
				if err == nil && (len(rows) != 1 || rows[0].EndedAt == nil) {
					t.Fatal("viewer end not committed")
				}
				return err
			})
			if _, err := w.s().OpenSignInViewer(w.ctx, w.owner, con); err != nil {
				t.Fatal("original login cannot reopen:", err)
			}
		})
	}
}

// A separately issued viewer keeps the connection and scope limits of its own token family.
func TestPersonViewerEndsWhenItsIssuingFamilyNarrows(t *testing.T) {
	for _, connection := range []bool{false, true} {
		t.Run(map[bool]string{false: "scope", true: "connection"}[connection], func(t *testing.T) {
			w, _, _ := personWorld(t)
			con := w.profile("shared")
			start := beginPerson(w, con)
			family := ids.New(ids.PrefixFamily)
			w.exec(`INSERT INTO token_families (workspace_id,id,principal_id,level,scopes,depth,root_principal_id)
 VALUES ('%s','%s','%s','standard','{ops:read,ops:write,admin:connections,admin:personal_connections}',0,'%s')`, w.wsp, family, w.owner.ID, w.owner.ID)
			by, err := w.tokens.Standing(w.ctx, w.wsp, core.FamilyID(family))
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
			constraints := tokens.ConstraintRequest{}
			scopes := []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeAdminPersonalConnections}
			if connection {
				constraints.Connections = []string{w.profile("other")}
				scopes = by.Scopes
			}
			if err := w.tokens.NarrowFamily(w.ctx, w.wsp, by.Family, constraints, scopes); err != nil {
				t.Fatal(err)
			}
			_, err = w.s().byViewer(w.ctx, grant.Viewer, "", false, nil)
			w.refused(err, problem.Unauthenticated)
			if row := w.row(start.Session); row.State == stateEnding || row.State == stateEnded {
				t.Fatal("narrowing another login ended the browser")
			}
		})
	}
}

// Repeating a confirmed start can join only the same immutable clean/keep choice and length.
func TestPersonSignInRefusesChangedRepeat(t *testing.T) {
	w, _, con := personWorld(t)
	first, err := w.s().BeginSignIn(core.WithStepUp(w.ctx), w.owner, con, time.Minute, new(false))
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []struct {
		clean  bool
		length time.Duration
	}{{true, time.Minute}, {false, 15 * time.Minute}} {
		_, err = w.s().BeginSignIn(core.WithStepUp(w.ctx), w.owner, con, request.length, new(request.clean))
		w.refused(err, problem.Conflict)
		if err == nil || !strings.Contains(err.Error(), "finish the running sign-in first") {
			t.Fatalf("no next step: %v", err)
		}
	}
	same, err := w.s().BeginSignIn(core.WithStepUp(w.ctx), w.owner, con, time.Minute, new(false))
	if err != nil || same.Session != first.Session {
		t.Fatalf("equal repeat: %+v %v", same, err)
	}
}

// Racing incompatible confirmations never both succeed by joining the winner's different browser.
func TestPersonSignInConflictingStartsAtABarrier(t *testing.T) {
	w, _, con := personWorld(t)
	barrier := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, clean := range []bool{false, true} {
		wg.Go(func() {
			<-barrier
			_, err := w.s().BeginSignIn(core.WithStepUp(w.ctx), w.owner, con, time.Minute, new(clean))
			results <- err
		})
	}
	close(barrier)
	wg.Wait()
	close(results)
	yes, no := 0, 0
	for err := range results {
		if err == nil {
			yes++
		} else {
			w.refused(err, problem.Conflict)
			no++
		}
	}
	if yes != 1 || no != 1 || w.count("browser_sessions") != 1 {
		t.Fatalf("success %d, refusal %d", yes, no)
	}
}

// A viewer never outlives the issuing access token even when its family and the original login remain live.
func TestPersonViewerKeepsItsIssuingTokenExpiryAndIPLimits(t *testing.T) {
	w, _, con := personWorld(t)
	start := beginPerson(w, con)
	family := ids.New(ids.PrefixFamily)
	w.exec(`INSERT INTO token_families (workspace_id,id,principal_id,level,scopes,depth,root_principal_id)
 VALUES ('%s','%s','%s','standard','{ops:read,ops:write,admin:connections,admin:personal_connections}',0,'%s')`, w.wsp, family, w.owner.ID, w.owner.ID)
	by, err := w.tokens.Standing(w.ctx, w.wsp, core.FamilyID(family))
	if err != nil {
		t.Fatal(err)
	}
	by.TokenExpiresAt = w.clock.Now().Add(2 * time.Minute)
	by.Constraints.IPAllow = []string{"192.0.2.0/24"}
	grant, err := w.s().OpenSignInViewer(w.ctx, by, con)
	if err != nil {
		t.Fatal(err)
	}
	_, secret, _ := strings.Cut(grant.Address, "#")
	_, err = w.s().byViewer(w.ctx, grant.Viewer, secret, true, nil, netip.MustParseAddr("198.51.100.1"))
	w.refused(err, problem.Unauthenticated)
	grant, err = w.s().OpenSignInViewer(w.ctx, by, con)
	if err != nil {
		t.Fatal(err)
	}
	_, secret, _ = strings.Cut(grant.Address, "#")
	access, err := w.s().byViewer(w.ctx, grant.Viewer, secret, true, nil, netip.MustParseAddr("192.0.2.1"))
	if err != nil || !access.endsAt.Equal(by.TokenExpiresAt) {
		t.Fatalf("expiry: %v, %v", access.endsAt, err)
	}
	w.clock.Advance(3 * time.Minute)
	_, err = w.s().byViewer(w.ctx, grant.Viewer, "", false, nil)
	w.refused(err, problem.Unauthenticated)
	if row := w.row(start.Session); row.State == stateEnding || row.State == stateEnded {
		t.Fatal("viewer token expiry ended the original login's browser")
	}
}

// Revoking only the viewer's login ends an already open socket without waiting for input or a worker renewal.
func TestPersonViewerStreamRechecksItsOwnLogin(t *testing.T) {
	w, sessions, con := personWorld(t)
	beginPerson(w, con)
	url, client := w.serve()
	browsertest.FakeBrowser(t, w.clock, url, client)
	eventuallyPerson(w, "the worker's human browser", func() bool { return w.row(deref(w.wanted(con).SessionID)).State == statePerson })
	by := w.owner
	by.WebSession = "second-login"
	sessions.Set(w.wsp, by.WebSession, core.WebSessionState{User: core.UserID(by.ID), IdleExpiresAt: w.clock.Now().Add(time.Hour), ExpiresAt: w.clock.Now().Add(time.Hour)})
	grant, err := w.s().OpenSignInViewer(w.ctx, by, con)
	if err != nil {
		t.Fatal(err)
	}
	view := openPersonViewer(w, personWeb(w), grant)
	sessions.Set(w.wsp, by.WebSession, core.WebSessionState{})
	ctx, cancel := context.WithTimeout(w.ctx, 5*time.Second)
	defer cancel()
	for {
		if _, _, err = view.Read(ctx); err != nil {
			break
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("the signed-out viewer stayed open")
	}
	state, err := w.s().SignInSession(w.ctx, w.owner, con)
	if err != nil || state.State != statePerson {
		t.Fatalf("person session ended: %+v %v", state, err)
	}
}

// Narrowing a viewer login's allowed network is checked against its admitted client, without ending the browser.
func TestPersonViewerRefusesItsNarrowedClientNetwork(t *testing.T) {
	w, _, con := personWorld(t)
	beginPerson(w, con)
	family := ids.New(ids.PrefixFamily)
	w.exec(`INSERT INTO token_families (workspace_id,id,principal_id,level,scopes,depth,root_principal_id)
 VALUES ('%s','%s','%s','standard','{ops:read,ops:write,admin:connections,admin:personal_connections}',0,'%s')`, w.wsp, family, w.owner.ID, w.owner.ID)
	by, err := w.tokens.Standing(w.ctx, w.wsp, core.FamilyID(family))
	if err != nil {
		t.Fatal(err)
	}
	grant, err := w.s().OpenSignInViewer(w.ctx, by, con)
	if err != nil {
		t.Fatal(err)
	}
	_, secret, _ := strings.Cut(grant.Address, "#")
	if _, err := w.s().byViewer(w.ctx, grant.Viewer, secret, true, nil, netip.MustParseAddr("192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	if err := w.tokens.NarrowFamily(w.ctx, w.wsp, by.Family, tokens.ConstraintRequest{IPAllow: []string{"198.51.100.0/24"}}, by.Scopes); err != nil {
		t.Fatal(err)
	}
	_, err = w.s().byViewer(w.ctx, grant.Viewer, "", false, nil)
	w.refused(err, problem.Unauthenticated)
	state, err := w.s().SignInSession(w.ctx, w.owner, con)
	if err != nil || state.State == stateEnding || state.State == stateEnded {
		t.Fatalf("person session: %+v %v", state, err)
	}
}
