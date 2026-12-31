package tokens_test

import (
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

const (
	sessionIdle = 24 * time.Hour
	sessionMax  = 7 * 24 * time.Hour
)

// ownAgent authorizes an agent on the page and returns its login and its key.
func (e *env) ownAgent(ttl time.Duration) (core.AgentLogin, *tokenstest.Key) {
	e.t.Helper()
	a, k := e.agent(e.web(e.owner), "worker")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{TTL: ttl})
	if err != nil {
		e.t.Fatal(err)
	}
	return l, k
}

func (e *env) mustRefreshAt(k *tokenstest.Key, rt string) core.TokenResult {
	e.t.Helper()
	r, err := e.refreshAt(k, rt)
	if err != nil {
		e.t.Fatalf("refresh: %v", err)
	}
	return r
}

func (e *env) workSession(id core.SessionID) store.WorkSession {
	e.t.Helper()
	var ws store.WorkSession
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) (err error) {
		ws, err = q.GetWorkSession(e.ctx, string(e.wsp), string(id))
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return ws
}

func (e *env) taint(id core.SessionID, to core.Taint) {
	e.t.Helper()
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		_, err := q.RaiseWorkSessionTaint(e.ctx, string(to), string(e.wsp), string(id))
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

// An agent that a person authorized works on past the end of its session, whether it slept or was in use, and what the
// session had read goes on with it: neither waiting nor renewing washes off taint.
func TestAnAgentsOwnAccessOutlivesItsSession(t *testing.T) {
	for name, steps := range map[string]int{"after a day without use": 1, "after seven days in use": 14} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			l, k := e.ownAgent(30 * sessionIdle)
			tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
			last := e.mustVerify(tok.AccessToken, k).Session
			e.taint(last, core.TaintHigh)
			storetest.SetSessionConf(t, e.db, string(last), "private")
			wait := sessionIdle + time.Minute
			if steps > 1 {
				wait = sessionMax / time.Duration(steps)
			}
			for range 2 {
				for i := range steps {
					if e.clock.Advance(wait); i < steps-1 {
						tok = e.mustRefreshAt(k, tok.RefreshToken)
						e.mustVerify(tok.AccessToken, k)
					}
				}
				tok = e.mustRefreshAt(k, tok.RefreshToken)
				p := e.mustVerify(tok.AccessToken, k)
				old, ws := e.workSession(last), e.workSession(p.Session)
				if p.Session == last || p.Session != tok.Session || old.ContinuedBy == nil || *old.ContinuedBy != ws.ID {
					t.Fatalf("the agent works in %s after %+v; its token names %s", p.Session, old, tok.Session)
				}
				if ws.Taint != string(core.TaintHigh) || ws.ConfMax != "private" || ws.ParentSessionID != nil {
					t.Fatalf("the next session starts as %+v", ws)
				}
				if !ws.ExpiresAt.Equal(e.clock.Now().Add(sessionMax)) {
					t.Fatalf("the next session ends at %s, not as long as the one before", ws.ExpiresAt)
				}
				last = p.Session
			}
			// Its token for /mcp was never used: it follows into the same session instead of opening one of its own.
			mcp := e.mustRefreshAt(k, l.RefreshTokens["/mcp"])
			if p, err := e.verify(mcp.AccessToken, k, "/mcp"); err != nil || p.Session != last {
				t.Fatalf("/mcp works in %s, /v1 in %s: %v", p.Session, last, err)
			}
		})
	}
}

// A renewal shortly before the end moves the agent on, and the token it replaces acts in the next session until it expires.
func TestAnAgentsTokenGoesOnWithItsSession(t *testing.T) {
	e := setup(t)
	l, k := e.ownAgent(30 * sessionIdle)
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	first := e.mustVerify(tok.AccessToken, k).Session
	storetest.EndSessionAt(t, e.db, string(first), e.clock.Now().Add(time.Minute))
	next := e.mustRefreshAt(k, tok.RefreshToken)
	if next.Session == first {
		t.Fatal("the new token outlives its session")
	}
	if p := e.mustVerify(tok.AccessToken, k); p.Session != next.Session {
		t.Fatalf("the token before acts in %s, not in %s", p.Session, next.Session)
	}
}

// Whoever closes the session of an agent stops it for good, and an agent that is only lent keeps the limits of its session.
// Neither gets another session by renewing.
func TestNoNextSessionForAnAgent(t *testing.T) {
	for name, start := range map[string]func(*env) (core.TokenResult, *tokenstest.Key){
		"closed": func(e *env) (core.TokenResult, *tokenstest.Key) {
			l, k := e.ownAgent(30 * sessionIdle)
			tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
			if err := e.svc.CloseSession(e.ctx, e.web(e.owner), l.Session); err != nil {
				e.t.Fatal(err)
			}
			return tok, k
		},
		"lent by a device": func(e *env) (core.TokenResult, *tokenstest.Key) {
			dev, _, p := e.device(allScope)
			a, k := e.agent(p, "lent")
			return e.mustExchange(dev.AccessToken, a, k, exch{scope: "ops:read", session: "new"}), k
		},
		"lent by an agent": func(e *env) (core.TokenResult, *tokenstest.Key) {
			l, k := e.ownAgent(30 * sessionIdle)
			tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
			h, hk := e.agent(e.mustVerify(tok.AccessToken, k), "helper")
			return e.mustExchange(tok.AccessToken, h, hk, exch{scope: "ops:read"}), hk
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			tok, k := start(e)
			if tok.RefreshToken == "" {
				t.Fatal("nothing to renew")
			}
			e.clock.Advance(sessionIdle + time.Minute)
			created := countCreated(e.audit)
			for range 2 {
				var oe *core.OAuthError
				if _, err := e.refreshAt(k, tok.RefreshToken); !errors.As(err, &oe) || oe.Code != "invalid_grant" || oe.Problem != problem.SessionEnded {
					t.Fatalf("renewed after the end of its session: %v", err)
				}
			}
			if n := countCreated(e.audit); n != created {
				t.Fatalf("%d sessions were started", n-created)
			}
		})
	}
}

func countCreated(log *fakes.AuditLog) (n int) {
	for _, a := range log.Entries() {
		if a.Event == "session.created" {
			n++
		}
	}
	return n
}

// Closing the session of an agent's login stops the agent for good, so the list doesn't show it as one that works until its
// chosen end; removing it takes it off the list. A login whose session only ran out by time, or went on, isn't stopped.
func TestALoginWhoseSessionWasClosedIsListedAsStopped(t *testing.T) {
	e := setup(t)
	login, k := e.ownAgent(20 * 24 * time.Hour)
	listed := func() *core.SignedInDevice {
		t.Helper()
		list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
		if err != nil || len(list) > 1 {
			t.Fatalf("%+v: %v", list, err)
		}
		if len(list) == 0 {
			return nil
		}
		return &list[0]
	}
	first := login.Session
	e.pass(8 * 24 * time.Hour)
	if d := listed(); d == nil || d.Stopped {
		t.Fatalf("ran out by time: %+v", d)
	}
	r := e.mustRefreshAt(k, login.RefreshTokens["/v1"])
	if d := listed(); d == nil || d.Stopped || r.Session == first {
		t.Fatalf("went on: %+v", d)
	}
	if err := e.svc.CloseSession(e.ctx, e.web(e.owner), r.Session); err != nil {
		t.Fatal(err)
	}
	if d := listed(); d == nil || !d.Stopped || d.ExpiresAt == nil || d.Access != nil {
		t.Fatalf("closed: %+v", d)
	}
	if _, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(login.Agent.ID), core.KeepUntilEnded); code(err) != problem.NotFound {
		t.Fatalf("kept an access that stopped for good: %v", err)
	}
	if err := e.svc.RevokeSignedIn(e.ctx, e.web(e.owner), core.PrincipalID(login.Agent.ID)); err != nil {
		t.Fatal(err)
	}
	if d := listed(); d != nil {
		t.Fatalf("removed, but listed: %+v", d)
	}
}

// An agent whose line drops the answer of a renewal asks again with the same token and gets that answer, also when the renewal
// had started its next session. Its login was made on the page and names no client, while the CLI names itself: that alone is
// no theft. The same token with another key still is.
func TestAnAgentsLoginSurvivesALostAnswer(t *testing.T) {
	for name, asleep := range map[string]time.Duration{"in its first session": 0, "as its next session starts": sessionIdle + time.Minute} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			l, k := e.ownAgent(30 * sessionIdle)
			e.pass(asleep)
			for resource, rt := range l.RefreshTokens {
				lost := e.mustRefreshAt(k, rt)
				again, err := e.refreshAt(k, rt)
				if err != nil || again.RefreshToken != lost.RefreshToken || again.Session != lost.Session {
					t.Fatalf("%s: asked again: %+v %v", resource, again, err)
				}
				if _, err := e.verify(again.AccessToken, k, resource); err != nil {
					t.Fatalf("%s: the repeated answer doesn't work: %v", resource, err)
				}
				e.mustRefreshAt(k, again.RefreshToken)
			}
			rt := e.mustRefreshAt(k, e.mustLogin(l.Agent.ID)).RefreshToken
			first := e.mustRefreshAt(k, rt)
			if _, err := e.refreshAt(tokenstest.NewES256(), rt); oauthCode(err) != "invalid_grant" {
				t.Fatalf("a retry with another key: %v", err)
			}
			if _, err := e.refreshAt(k, first.RefreshToken); oauthCode(err) != "invalid_grant" {
				t.Fatalf("the login lives on after its token was used with another key: %v", err)
			}
		})
	}
}

// mustLogin gives an agent another login and returns its refresh token for /v1.
func (e *env) mustLogin(a core.AgentID) string {
	e.t.Helper()
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a, core.AgentLoginRequest{TTL: sessionIdle})
	if err != nil {
		e.t.Fatal(err)
	}
	return l.RefreshTokens["/v1"]
}
