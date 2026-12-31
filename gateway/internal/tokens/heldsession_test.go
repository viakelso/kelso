package tokens_test

import (
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// runs asks whether an approved call of p, held in the session held, may run now, and in which session.
func (e *env) runs(p core.Principal, held core.SessionID) (core.SessionID, error) {
	now, err := e.svc.CheckLineage(e.ctx, e.wsp, p.Family, core.Descriptor{Workspace: e.wsp, Session: core.SessionRef{ID: held}})
	return now.Session, err
}

func (e *env) mustRun(p core.Principal, held core.SessionID) core.SessionID {
	e.t.Helper()
	now, err := e.runs(p, held)
	if err != nil {
		e.t.Fatalf("what was held in %s: %v", held, err)
	}
	return now
}

func (e *env) refusedRun(p core.Principal, held core.SessionID) {
	e.t.Helper()
	before := countCreated(e.audit)
	if now, err := e.runs(p, held); code(err) != problem.Unauthenticated {
		e.t.Fatalf("what was held in %s runs in %q: %v", held, now, err)
	}
	if n := countCreated(e.audit); n != before {
		e.t.Fatalf("a refused run started %d sessions", n-before)
	}
}

// An agent that slept over a weekend has renewed nothing: running what was approved starts its next session, with the marks of
// the one before, and the renewal later goes on in that one. After it, what was held in any session of the line still runs.
func TestWhatWasHeldRunsInTheNextSession(t *testing.T) {
	e := setup(t)
	l, k := e.ownAgent(30 * sessionIdle)
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	p := e.mustVerify(tok.AccessToken, k)
	first := p.Session
	e.taint(first, core.TaintHigh)
	storetest.SetSessionConf(t, e.db, string(first), "private")
	if now := e.mustRun(p, first); now != first {
		t.Fatalf("while its session lives it runs in %s", now)
	}
	e.clock.Advance(3 * sessionIdle)
	second := e.mustRun(p, first)
	ws := e.workSession(second)
	if second == first || ws.Taint != string(core.TaintHigh) || ws.ConfMax != "private" || !ws.ExpiresAt.Equal(e.clock.Now().Add(sessionMax)) {
		t.Fatalf("it runs in %+v", ws)
	}
	if again := e.mustRun(p, first); again != second {
		t.Fatalf("the next one runs in %s, not in %s", again, second)
	}
	if tok = e.mustRefreshAt(k, tok.RefreshToken); tok.Session != second {
		t.Fatalf("the agent goes on in %s, its approved call ran in %s", tok.Session, second)
	}
	e.clock.Advance(3 * sessionIdle)
	third := e.mustRefreshAt(k, tok.RefreshToken).Session
	for _, held := range []core.SessionID{first, second, third} {
		if now := e.mustRun(p, held); now != third {
			t.Fatalf("what was held in %s runs in %s, not in %s", held, now, third)
		}
	}
}

// Approvals that run at once, beside a renewal, start one next session between them.
func TestWhatRunsAtOnceSharesTheNextSession(t *testing.T) {
	e := setup(t)
	l, k := e.ownAgent(30 * sessionIdle)
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	p := e.mustVerify(tok.AccessToken, k)
	e.clock.Advance(3 * sessionIdle)
	var wg sync.WaitGroup
	got, errs := make([]core.SessionID, 6), make([]error, 6)
	for i := range got {
		wg.Go(func() {
			if i == 0 {
				var r core.TokenResult
				r, errs[i] = e.refreshAt(k, tok.RefreshToken)
				got[i] = r.Session
				return
			}
			got[i], errs[i] = e.runs(p, p.Session)
		})
	}
	wg.Wait()
	for i := range got {
		if errs[i] != nil || got[i] != got[0] || got[i] == p.Session {
			t.Fatalf("sessions %v, errors %v", got, errs)
		}
	}
}

// Nothing runs for a session that somebody closed, for a lent agent whose session ran out, for a session of another access, or
// once the access is revoked; and none of these starts a session.
func TestWhatWasHeldEndsWithItsSession(t *testing.T) {
	own := func(e *env) (core.Principal, *tokenstest.Key, core.TokenResult) {
		l, k := e.ownAgent(30 * sessionIdle)
		tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
		return e.mustVerify(tok.AccessToken, k), k, tok
	}
	closeIt := func(e *env, id core.SessionID) {
		if err := e.svc.CloseSession(e.ctx, e.web(e.owner), id); err != nil {
			e.t.Fatal(err)
		}
	}
	for name, start := range map[string]func(*env) (core.Principal, core.SessionID){
		"closed": func(e *env) (core.Principal, core.SessionID) {
			p, _, _ := own(e)
			closeIt(e, p.Session)
			return p, p.Session
		},
		"closed after it ran out": func(e *env) (core.Principal, core.SessionID) {
			p, _, _ := own(e)
			e.clock.Advance(2 * sessionIdle)
			closeIt(e, p.Session)
			return p, p.Session
		},
		"the next one closed": func(e *env) (core.Principal, core.SessionID) {
			p, k, tok := own(e)
			e.clock.Advance(2 * sessionIdle)
			closeIt(e, e.mustRefreshAt(k, tok.RefreshToken).Session)
			return p, p.Session
		},
		"lent": func(e *env) (core.Principal, core.SessionID) {
			dev, _, d := e.device(allScope)
			a, k := e.agent(d, "lent")
			p := e.mustVerify(e.mustExchange(dev.AccessToken, a, k, exch{scope: "ops:read", session: "new"}).AccessToken, k)
			e.clock.Advance(2 * sessionIdle)
			return p, p.Session
		},
		"of another access": func(e *env) (core.Principal, core.SessionID) {
			p, _, _ := own(e)
			_, _, d := e.device(allScope)
			ws, err := e.svc.CreateSession(e.ctx, d, core.SessionRequest{TTL: time.Hour})
			if err != nil {
				e.t.Fatal(err)
			}
			return p, ws.ID
		},
		"of nobody": func(e *env) (core.Principal, core.SessionID) {
			p, _, _ := own(e)
			return p, core.SessionID(ids.New(ids.PrefixSession))
		},
		"revoked": func(e *env) (core.Principal, core.SessionID) {
			p, _, _ := own(e)
			e.clock.Advance(2 * sessionIdle)
			if err := e.svc.RevokeFamily(e.ctx, e.wsp, p.Family, "test"); err != nil {
				e.t.Fatal(err)
			}
			return p, p.Session
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			p, held := start(e)
			e.refusedRun(p, held)
		})
	}
}

// In a managed workspace what waited ends with its session, though the access has a next one.
func TestWhatWasHeldInAManagedWorkspaceEndsWithItsSession(t *testing.T) {
	var p core.Principal
	var first, next core.SessionID
	m := setupManagedAfter(t, func(m *managedEnv) {
		l, k := m.ownAgent(30 * sessionIdle)
		tok := m.mustRefreshAt(k, l.RefreshTokens["/v1"])
		p = m.mustVerify(tok.AccessToken, k)
		first = p.Session
		storetest.EndSessionAt(t, m.db, string(first), m.clock.Now().Add(time.Minute))
		next = m.mustRefreshAt(k, tok.RefreshToken).Session
	})
	if now := m.mustRun(p, next); now != next || next == first {
		t.Fatalf("in its own session %s it runs in %s", next, now)
	}
	m.refusedRun(p, first)
	storetest.EndSessionAt(t, m.db, string(next), m.clock.Now().Add(-time.Minute))
	m.refusedRun(p, next)
}
