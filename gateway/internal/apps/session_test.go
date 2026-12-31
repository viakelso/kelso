package apps_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/taint"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

const (
	idle     = 24 * time.Hour
	longest  = 7 * 24 * time.Hour
	tokenTTL = 10 * time.Minute
)

func (e *env) session(id core.SessionID) store.WorkSession {
	e.t.Helper()
	var ws store.WorkSession
	e.q(func(q *store.Queries) (err error) {
		ws, err = q.GetWorkSession(e.ctx, string(e.wsp), string(id))
		return err
	})
	return ws
}

// started returns the session.created entries of sessions that exist: a renewal runs twice, the first time to be rolled
// back, and the fake log keeps what the real one would roll back too.
func (e *env) started() []core.AuditEntry {
	e.t.Helper()
	var out []core.AuditEntry
	for _, a := range e.events("session.created") {
		e.q(func(q *store.Queries) error {
			_, err := q.GetWorkSession(e.ctx, string(e.wsp), a.Fields["session"].(string))
			if err == nil {
				out = append(out, a)
			}
			if store.IsNotFound(err) {
				return nil
			}
			return err
		})
	}
	return out
}

func (e *env) tracker() *taint.Tracker {
	e.t.Helper()
	tr, err := taint.New(taint.Config{Tx: e.st.WithWorkspace, Audit: e.audit, Clock: e.clock, Apps: e.reg})
	if err != nil {
		e.t.Fatal(err)
	}
	return tr
}

func (e *env) raise(id core.SessionID, to core.Taint) {
	e.t.Helper()
	if err := e.tracker().RaiseTo(e.ctx, e.wsp, id, to); err != nil {
		e.t.Fatal(err)
	}
}

func (c *client) mustRefresh(rt string) core.TokenResult {
	c.e.t.Helper()
	r, err := c.refresh(rt)
	if err != nil {
		c.e.t.Fatalf("refresh: %v", err)
	}
	return r
}

// other exchanges the app's token for a family of its own for /mcp, in the same session.
func (c *client) other(at, session string) (core.TokenResult, error) {
	r := c.tokenReq(core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: at,
		SubjectTokenType: tokens.TokenTypeAccess, Resource: issuer + "/mcp", KelsoSession: session, KelsoSessionTaint: c.exchangeTaint}, false)
	r.DPoP = c.dpop.Proof(r.Method, r.URL, tokenstest.ProofOpts{AccessToken: at, IAT: c.e.clock.Now()})
	res, err := c.e.svc.Token(c.e.ctx, c.e.wsp, r)
	if err == nil {
		c.e.keyOf[res.AccessToken] = c.dpop
	}
	return res, err
}

// ended fails the test unless a renewal was refused because the work session is over: as invalid_grant, the answer
// that tells a client to connect again, with the cause for a client that proved who it is.
func ended(t *testing.T, err error) {
	t.Helper()
	var oe *core.OAuthError
	if !errors.As(err, &oe) || oe.Code != "invalid_grant" || oe.Status != 400 || oe.Problem != problem.SessionEnded ||
		oe.CanPass == nil || *oe.CanPass {
		t.Fatalf("got %+v, want invalid_grant with session_ended that can't pass", err)
	}
}

// A person who is away for a day, or uses an app for more than a week, doesn't connect it again. What the session had
// read goes on with it: waiting and renewing must not wash off taint, however often.
func TestAppGoesOnWhenItsSessionEndsByTime(t *testing.T) {
	for name, wait := range map[string]func(*env, *client, core.TokenResult) core.TokenResult{
		"idle": func(e *env, _ *client, tok core.TokenResult) core.TokenResult {
			e.clock.Advance(idle + time.Minute)
			return tok
		},
		"seven days in use": func(e *env, c *client, tok core.TokenResult) core.TokenResult {
			for range 13 { // to half a day before the end, never idle
				e.clock.Advance(longest / 14)
				tok = c.mustRefresh(tok.RefreshToken)
				e.mustVerify(tok.AccessToken)
			}
			if n := len(e.started()); n > 1 {
				e.t.Fatalf("%d sessions before the first one ended", n)
			}
			e.clock.Advance(longest / 14)
			return tok
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			c := e.register(nil)
			tok := c.connect(e.owner, "ops:read", nil)
			first := e.mustVerify(tok.AccessToken).Session
			e.raise(first, core.TaintHigh)
			storetest.SetSessionConf(t, e.db, string(first), "private")
			last := first
			for range 3 {
				created := len(e.started())
				tok = wait(e, c, tok)
				tok = c.mustRefresh(tok.RefreshToken)
				p := e.mustVerify(tok.AccessToken)
				if p.Session == last || p.Session != tok.Session {
					t.Fatalf("session %s after %s; the token names %s", p.Session, last, tok.Session)
				}
				old, ws := e.session(last), e.session(p.Session)
				if ws.Taint != string(core.TaintHigh) || ws.ConfMax != "private" {
					t.Fatalf("the new session starts at %s/%s, the old one had %s/%s", ws.Taint, ws.ConfMax, old.Taint, old.ConfMax)
				}
				if ws.ParentSessionID != nil {
					t.Fatal("the new session is a child of the old one: it could use its withheld items")
				}
				if old.ContinuedBy == nil || *old.ContinuedBy != ws.ID || !ws.ExpiresAt.Equal(e.clock.Now().Add(longest)) {
					t.Fatalf("old %+v, new %+v", old, ws)
				}
				ev := e.started()
				if len(ev) != created+1 {
					t.Fatalf("%d entries for one new session", len(ev)-created)
				}
				if f := ev[len(ev)-1].Fields; f["session"] != ws.ID || f["continues"] != old.ID || f["taint"] != "high" || f["family"] != string(p.Family) {
					t.Fatalf("audit entry %+v", f)
				}
				last = p.Session
				if name != "idle" {
					break
				}
			}
		})
	}
}

// Near the end of the seven days a renewal moves an app in use on, so that no access token outlives its session; the
// token it replaces is still in flight and goes on too, in the new session.
func TestAppInUseIsNotCutOffAtSevenDays(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	first := e.mustVerify(tok.AccessToken).Session
	for range 13 {
		e.clock.Advance(longest / 14)
		tok = c.mustRefresh(tok.RefreshToken)
		e.mustVerify(tok.AccessToken)
	}
	// Enough left for one more access token: the session stays.
	e.clock.Advance(longest/14 - tokenTTL)
	tok = c.mustRefresh(tok.RefreshToken)
	if p := e.mustVerify(tok.AccessToken); p.Session != first {
		t.Fatalf("moved on with %s left", tokenTTL)
	}
	e.clock.Advance(time.Minute)
	next := c.mustRefresh(tok.RefreshToken)
	p := e.mustVerify(next.AccessToken)
	if p.Session == first {
		t.Fatal("the access token outlives its session")
	}
	if old := e.mustVerify(tok.AccessToken); old.Session != p.Session {
		t.Fatalf("the earlier token acts in %s, not in %s", old.Session, p.Session)
	}
	e.clock.Advance(tokenTTL - 2*time.Minute) // still within the earlier token's life, past nothing of the new one
	e.mustVerify(next.AccessToken)
}

// A session that somebody closed ends the app's access: no renewal opens another, whether it had also ended by time, and
// also for who names one of its earlier sessions.
func TestClosedSessionStaysClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		before, after time.Duration // from the start to the close, and from there to the renewal
		renew         bool          // the session went on in another one before the close, which names the first
	}{
		"open":                    {time.Hour, time.Hour, false},
		"closed, then timed out":  {time.Hour, longest, false},
		"timed out, then closed":  {idle + time.Hour, time.Hour, false},
		"an earlier one is named": {idle + time.Hour, time.Hour, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			c := e.register(nil)
			tok := c.connect(e.owner, "ops:read", nil)
			first := e.mustVerify(tok.AccessToken).Session
			e.clock.Advance(tc.before)
			if tc.renew {
				tok = c.mustRefresh(tok.RefreshToken)
			}
			if err := e.svc.CloseSession(e.ctx, e.web(e.owner), first); err != nil {
				t.Fatal(err)
			}
			if tc.renew {
				if _, err := e.verify(tok.AccessToken); code(err) != problem.Unauthenticated {
					t.Fatalf("request after the close: %v", err)
				}
			}
			e.clock.Advance(tc.after)
			created := len(e.started())
			for range 2 { // the refused token stays unused: a second try is no reuse
				_, err := c.refresh(tok.RefreshToken)
				ended(t, err)
			}
			if n := len(e.started()); n != created {
				t.Fatal("a renewal opened a session after a close")
			}
		})
	}
}

// A retry of the last renewal gets its answer again, but not after a close: its tokens are of no use, and the retry is no
// theft either.
func TestRenewalRetryAfterAClose(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	next := c.mustRefresh(tok.RefreshToken)
	if again := c.mustRefresh(tok.RefreshToken); again.RefreshToken != next.RefreshToken {
		t.Fatal("the retry got another answer")
	}
	if err := e.svc.CloseSession(e.ctx, e.web(e.owner), next.Session); err != nil {
		t.Fatal(err)
	}
	_, err := c.refresh(tok.RefreshToken)
	ended(t, err)
	if n := len(e.events("token.refresh_reused")); n != 0 {
		t.Fatal("the retry was taken for reuse")
	}
}

// An agent keeps its limits: it could wash off its taint by waiting for a new session. The token endpoint says so instead
// of renewing tokens that every request refuses.
func TestAgentGetsNoNewSession(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read agents:mint", nil)
	agent, ak, err := c.mintAgent(e.mustVerify(tok.AccessToken), tok.AccessToken, "", "")
	if err != nil {
		t.Fatal(err)
	}
	renew := func() (core.TokenResult, error) {
		r := core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: agent.RefreshToken, Method: "POST",
			URL: issuer + "/oauth2/token", ClientID: c.app.ClientID}
		r.DPoP = ak.Proof(r.Method, r.URL, tokenstest.ProofOpts{IAT: e.clock.Now()})
		return e.svc.Token(e.ctx, e.wsp, r)
	}
	if agent, err = renew(); err != nil {
		t.Fatalf("while its session lives: %v", err)
	}
	e.clock.Advance(idle + time.Minute)
	tok = c.mustRefresh(tok.RefreshToken) // the app itself goes on
	created := len(e.started())
	for range 2 {
		_, err = renew()
		ended(t, err)
	}
	if n := len(e.started()); n != created {
		t.Fatal("a session was opened for an agent")
	}
	// The app starts another agent, in a child of its session.
	if _, _, err := c.mintAgent(e.mustVerify(tok.AccessToken), tok.AccessToken, "", ""); err != nil {
		t.Fatal(err)
	}
}

// Whatever refuses a renewal, it leaves the refresh token and the session as they were.
func TestRefusedRenewalChangesNothing(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	u := e.addUser("ann")
	tok := c.connect(u, "ops:read", nil)
	first := e.mustVerify(tok.AccessToken).Session
	e.clock.Advance(idle + time.Minute)

	r := c.tokenReq(core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: tok.RefreshToken,
		Resource: issuer + "/mcp"}, true)
	if _, err := e.svc.Token(e.ctx, e.wsp, r); oauthCode(err) != "invalid_target" {
		t.Fatalf("another resource: %v", err)
	}
	thief := *c
	thief.dpop = tokenstest.NewES256()
	if _, err := thief.refresh(tok.RefreshToken); oauthCode(err) != "invalid_dpop_proof" {
		t.Fatalf("another key: %v", err)
	}
	e.userStatus(u, "disabled")
	_, err := c.refresh(tok.RefreshToken)
	waits(t, err)
	e.userStatus(u, "active")
	if ws := e.session(first); ws.ContinuedBy != nil {
		t.Fatal("a refused renewal started a session")
	}
	tok = c.mustRefresh(tok.RefreshToken)
	if e.mustVerify(tok.AccessToken).Session == first {
		t.Fatal("no new session")
	}
}

// Two renewals of one grant at once make one session: the same token sent twice, and those of the app's two families.
func TestRenewalsAtOnceMakeOneSession(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	mcp, err := c.other(tok.AccessToken, "")
	if err != nil {
		t.Fatal(err)
	}
	if mcp.Session != tok.Session {
		t.Fatalf("the two families are in %s and %s", tok.Session, mcp.Session)
	}
	for range 5 {
		e.clock.Advance(idle + time.Minute)
		created := len(e.started())
		rts := []string{tok.RefreshToken, tok.RefreshToken, mcp.RefreshToken, mcp.RefreshToken}
		reqs := make([]core.TokenRequest, len(rts))
		for i, rt := range rts {
			reqs[i] = c.tokenReq(core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: rt}, true)
		}
		res, errs := make([]core.TokenResult, len(rts)), make([]error, len(rts))
		var wg sync.WaitGroup
		for i := range reqs {
			wg.Go(func() { res[i], errs[i] = e.svc.Token(e.ctx, e.wsp, reqs[i]) })
		}
		wg.Wait()
		for i := range res {
			if errs[i] != nil {
				t.Fatalf("renewal %d: %v", i, errs[i])
			}
			if res[i].Session != res[0].Session {
				t.Fatalf("renewal %d is in %s, the first in %s", i, res[i].Session, res[0].Session)
			}
		}
		if n := len(e.started()) - created; n != 1 {
			t.Fatalf("%d new sessions", n)
		}
		tok, mcp = res[0], res[2]
	}
}

// The app's second family needn't renew to follow the first: the two share their taint at every moment, or the app could
// read with one and write with the other.
func TestSecondFamilyFollows(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	first := tok.Session
	for range 7 {
		e.clock.Advance(23 * time.Hour)
		tok = c.mustRefresh(tok.RefreshToken)
		e.mustVerify(tok.AccessToken)
	}
	e.clock.Advance(7*time.Hour - 11*time.Minute)
	tok = c.mustRefresh(tok.RefreshToken)
	e.clock.Advance(3 * time.Minute) // eight minutes before the end
	mcp, err := c.other(tok.AccessToken, "")
	if err != nil {
		t.Fatal(err)
	}
	tok = c.mustRefresh(tok.RefreshToken)
	if mcp.Session != first || tok.Session == first {
		t.Fatalf("started in %s; the second family in %s, the first now in %s", first, mcp.Session, tok.Session)
	}
	if p, err := e.verifyAt(mcp.AccessToken, "/mcp", "/mcp"); err != nil || p.Session != tok.Session {
		t.Fatalf("the second family acts in %s, not in %s: %v", p.Session, tok.Session, err)
	}
	e.raise(tok.Session, core.TaintHigh)
	e.clock.Advance(idle + time.Minute)
	mcp = c.mustRefresh(mcp.RefreshToken) // this time the second one renews first
	tok = c.mustRefresh(tok.RefreshToken)
	if mcp.Session != tok.Session || e.session(tok.Session).Taint != "high" {
		t.Fatalf("the families are in %s and %s", mcp.Session, tok.Session)
	}
}

// A call that began in the old session raises its taint after the renewal: what it read counts in the new one, where the
// app writes from now on.
func TestLateTaintFollows(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	first := e.mustVerify(tok.AccessToken).Session
	e.clock.Advance(idle + time.Minute)
	tok = c.mustRefresh(tok.RefreshToken)
	e.raise(first, core.TaintHigh)
	for _, id := range []core.SessionID{first, tok.Session} {
		if got := e.session(id).Taint; got != "high" {
			t.Fatalf("session %s is %s", id, got)
		}
	}
	if n := len(e.events(core.EventSessionTainted)); n != 2 {
		t.Fatalf("%d entries for two sessions", n)
	}
	// And the other way: a decision still made under the old session sees what the new one read.
	e.clock.Advance(idle + time.Minute)
	c2 := e.register(nil)
	tok2 := c2.connect(e.owner, "ops:read", nil)
	e.clock.Advance(idle + time.Minute)
	next := c2.mustRefresh(tok2.RefreshToken)
	e.raise(next.Session, core.TaintBase)
	if got, err := e.tracker().Current(e.ctx, e.wsp, tok2.Session); err != nil || got != core.TaintBase {
		t.Fatalf("the old session reads %s, %v", got, err)
	}
}

// A raise that is under way when the renewal runs is not lost between reading the old session and naming the new one.
func TestTaintRaisedDuringTheRenewal(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	first := e.mustVerify(tok.AccessToken).Session
	e.clock.Advance(idle + time.Minute)
	req := c.tokenReq(core.TokenRequest{GrantType: tokens.GrantRefreshToken, RefreshToken: tok.RefreshToken}, true)
	done := make(chan error, 1)
	var res core.TokenResult
	e.q(func(q *store.Queries) error {
		if err := e.tracker().RaiseIn(e.ctx, q, e.wsp, first, core.TaintHigh); err != nil {
			return err
		}
		go func() {
			var err error
			res, err = e.svc.Token(e.ctx, e.wsp, req)
			done <- err
		}()
		select {
		case err := <-done:
			return errors.Join(errors.New("the renewal didn't wait for the raise"), err)
		case <-time.After(300 * time.Millisecond):
			return nil
		}
	})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := e.session(res.Session).Taint; got != "high" {
		t.Fatalf("the new session starts at %s", got)
	}
}

// What a person approved in the old session is carried out in the one it went on in, and in no other.
func TestApprovalOfTheOldSessionRunsInTheNext(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	p := e.mustVerify(tok.AccessToken)
	ask := core.Descriptor{Workspace: e.wsp, Connection: core.ConnectionRef{ID: e.conA}, Tier: core.TierOp,
		Op: &core.OpRef{ID: "github.issue.get", Kind: "read"}, Session: core.SessionRef{ID: p.Session}}
	if _, err := e.svc.CheckLineage(e.ctx, e.wsp, p.Family, ask); err != nil {
		t.Fatalf("in its own session: %v", err)
	}
	e.clock.Advance(idle + time.Minute)
	tok = c.mustRefresh(tok.RefreshToken)
	for _, held := range []core.SessionID{p.Session, tok.Session} {
		ask.Session.ID = held
		if now, err := e.svc.CheckLineage(e.ctx, e.wsp, p.Family, ask); err != nil || now.Session != tok.Session {
			t.Fatalf("held in %s, it runs in %s, not in %s: %v", held, now.Session, tok.Session, err)
		}
	}
	other, err := e.svc.CreateSession(e.ctx, e.web(e.owner), core.SessionRequest{TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ask.Session.ID = other.ID
	_, err = e.svc.CheckLineage(e.ctx, e.wsp, p.Family, ask)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.Unauthenticated || ke.Detail != "session ended" {
		t.Fatalf("held in a session of nobody's line: %v", err)
	}
}

// A session the person started, which the app only joined, ends as they set it.
func TestJoinedSessionDoesNotGoOn(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	ws, err := e.svc.CreateSession(e.ctx, e.web(e.owner), core.SessionRequest{TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	mcp, err := c.other(tok.AccessToken, "")
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.verifyAt(mcp.AccessToken, "/mcp", "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	storetest.SetFamilySession(t, e.db, string(p.Family), string(ws.ID))
	e.clock.Advance(55 * time.Minute)
	if mcp = c.mustRefresh(mcp.RefreshToken); mcp.Session != ws.ID {
		t.Fatalf("moved to %s", mcp.Session)
	}
	e.clock.Advance(10 * time.Minute)
	_, err = c.refresh(mcp.RefreshToken)
	ended(t, err)
	c.mustRefresh(tok.RefreshToken) // the app itself is still connected
}

// A token of an ended session buys nothing, whatever session is asked for: not for the app, nor for an agent. After a
// close that is final; when only the time ran out, a renewal still helps, so the answer doesn't call the session ended.
func TestNoExchangeAfterTheSessionEnded(t *testing.T) {
	for name, tc := range map[string]struct {
		end   func(*env, core.SessionID)
		final bool
	}{
		"closed": {func(e *env, id core.SessionID) {
			if err := e.svc.CloseSession(e.ctx, e.web(e.owner), id); err != nil {
				e.t.Fatal(err)
			}
		}, true},
		"ended by time": {func(e *env, id core.SessionID) {
			storetest.EndSessionAt(e.t, e.db, string(id), e.clock.Now())
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
			c := e.register(&reg)
			tok := c.connect(e.owner, "ops:read agents:mint", nil)
			p := e.mustVerify(tok.AccessToken)
			open, err := e.svc.CreateSession(e.ctx, e.web(e.owner), core.SessionRequest{})
			if err != nil {
				t.Fatal(err)
			}
			e.clock.Advance(time.Minute)
			tc.end(e, p.Session)
			created := len(e.started())
			refused := func(who, session string, err error) {
				t.Helper()
				if tc.final {
					ended(t, err)
					return
				}
				var oe *core.OAuthError
				if !errors.As(err, &oe) || oe.Code != "invalid_grant" || oe.Problem != "" || oe.CanPass != nil {
					t.Errorf("%s, kelso_session %q: got %+v, want a bare invalid_grant", who, session, err)
				}
			}
			for _, session := range []string{"", "new", "child", string(p.Session), string(open.ID)} {
				_, err := c.other(tok.AccessToken, session)
				refused("the app", session, err)
				_, _, err = c.mintAgent(p, tok.AccessToken, session, "")
				refused("an agent", session, err)
			}
			if n := len(e.started()); n != created {
				t.Fatalf("%d sessions started", n-created)
			}
			if tc.final {
				return
			}
			tok2 := c.mustRefresh(tok.RefreshToken)
			for _, at := range []string{tok2.AccessToken, tok.AccessToken} { // the earlier token acts in the new session
				if r, err := c.other(at, ""); err != nil || r.Session != tok2.Session {
					t.Fatalf("after the renewal: in %s, not in %s: %v", r.Session, tok2.Session, err)
				}
				if _, _, err := c.mintAgent(p, at, "child", ""); err != nil {
					t.Fatalf("an agent after the renewal: %v", err)
				}
			}
			if err := e.svc.CloseSession(e.ctx, e.web(e.owner), tok2.Session); err != nil {
				t.Fatal(err)
			}
			_, err = c.other(tok.AccessToken, "")
			ended(t, err)
		})
	}
}

// A session that goes on gets the length the last one was given: a short one must not grow by a renewal.
func TestNextSessionIsNoLonger(t *testing.T) {
	for given, want := range map[time.Duration]time.Duration{time.Hour: time.Hour, 2 * longest: longest, time.Minute: tokenTTL} {
		e := setup(t)
		c := e.register(nil)
		tok := c.connect(e.owner, "ops:read", nil)
		storetest.EndSessionAt(t, e.db, string(tok.Session), e.clock.Now().Add(given))
		for range 2 {
			e.clock.Advance(idle + time.Minute)
			tok = c.mustRefresh(tok.RefreshToken)
			ws := e.session(tok.Session)
			if got := ws.ExpiresAt.Sub(e.clock.Now()); got != want {
				t.Errorf("after one of %s: %s, want %s", given, got, want)
			}
			e.mustVerify(tok.AccessToken)
		}
	}
}

// during runs grant while a transaction that ran hold, between the grant's two rounds, is still open: the second round
// has read the state from before it, and meets its locks.
func (e *env) during(hold func(q *store.Queries) error, grant func()) {
	e.t.Helper()
	e.overlapping(hold, func(*store.Queries) error { return nil }, grant)
}

// overlapping is during with a transaction that goes on with then, once the grant has met its locks.
func (e *env) overlapping(hold, then func(q *store.Queries) error, grant func()) {
	e.t.Helper()
	held := make(chan error, 1)
	e.between = func() {
		ready := make(chan struct{})
		go func() {
			held <- e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
				err := hold(q)
				close(ready)
				if err != nil {
					return err
				}
				time.Sleep(300 * time.Millisecond)
				return then(q)
			})
		}()
		<-ready
	}
	grant()
	if err := <-held; err != nil {
		e.t.Fatal(err)
	}
}

// A starting taint asked for in an exchange reaches the session that a renewal at the same moment started.
func TestTaintOfAnExchangeFollows(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	first := e.mustVerify(tok.AccessToken).Session
	next := ids.New(ids.PrefixSession)
	c.exchangeTaint = string(core.TaintHigh)
	e.during(func(q *store.Queries) error {
		old, err := q.LockWorkSession(e.ctx, string(e.wsp), string(first))
		if err != nil {
			return err
		}
		if _, err := q.InsertWorkSession(e.ctx, store.InsertWorkSessionParams{WorkspaceID: string(e.wsp), ID: next,
			RootPrincipalID: old.RootPrincipalID, CreatorFamilyID: old.CreatorFamilyID, Taint: old.Taint, ConfMax: old.ConfMax,
			CreatedAt: e.clock.Now(), ExpiresAt: e.clock.Now().Add(longest)}); err != nil {
			return err
		}
		_, err = q.ContinueWorkSession(e.ctx, next, string(e.wsp), old.ID)
		return err
	}, func() {
		if r, err := c.other(tok.AccessToken, ""); err != nil || r.Session != first {
			t.Fatalf("the exchange read %s, not the session from before the renewal: %v", r.Session, err)
		}
	})
	if got := e.session(core.SessionID(next)).Taint; got != "high" {
		t.Fatalf("the next session is %s", got)
	}
}

// A family revoked while it renews gets no session.
func TestRevokedWhileItRenews(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	tok := c.connect(e.owner, "ops:read", nil)
	mcp, err := c.other(tok.AccessToken, "")
	if err != nil {
		t.Fatal(err)
	}
	fam, err := e.verifyAt(mcp.AccessToken, "/mcp", "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(idle + time.Minute)
	created := len(e.started())
	e.during(func(q *store.Queries) error {
		now, why := e.clock.Now(), "test"
		_, err := q.RevokeTokenFamilyTree(e.ctx, &now, &why, string(e.wsp), string(fam.Family))
		return err
	}, func() {
		if _, err := c.refresh(mcp.RefreshToken); oauthCode(err) != "invalid_grant" {
			t.Fatalf("got %v", err)
		}
	})
	if n := len(e.started()); n != created {
		t.Fatal("a session was started for a revoked family")
	}
}

// Who keeps an app until they end it keeps it when they connect it again too, and nobody else's of the same app.
func TestAnAppConnectedAgainIsKept(t *testing.T) {
	e := setup(t)
	c := e.register(nil)
	c.connect(e.owner, "ops:read", nil)
	other := e.addUser("other")
	if _, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(c.app.App), core.KeepUntilEnded); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[ids.UserID]bool{e.owner: true, other: false} {
		p := e.mustVerify(c.connect(user, "ops:read", nil).AccessToken)
		if got := e.family(p.Family).IdleLifted; got != want {
			t.Errorf("connected again: kept %v, want %v", got, want)
		}
	}
}

// An app acts as its person, and yet it doesn't learn which other apps, agents and devices they have, not even itself.
func TestAnAppHearsNothingOfOtherAccesses(t *testing.T) {
	e := setup(t)
	asks, other := e.register(nil), e.register(nil)
	tok := asks.connect(e.owner, "ops:read", nil)
	other.connect(e.owner, "ops:read", nil)
	e.pass(25 * 24 * time.Hour)
	told, err := e.svc.EndingSoon(e.ctx, e.web(e.owner))
	if err != nil || len(told) != 2 {
		t.Fatalf("the person hears of %d accesses, %v", len(told), err)
	}
	p := e.mustVerify(asks.mustRefresh(tok.RefreshToken).AccessToken)
	if got, err := e.svc.EndingSoon(e.ctx, p); err != nil || len(got) != 0 {
		t.Errorf("the app hears %+v, %v", got, err)
	}
}
