package tokens_test

import (
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// The work session contract of a child CLI profile (24 Work sessions): the CLI creates the child's session with POST
// /v1/sessions under the parent's device family, then mints and renews the child by token exchange with
// kelso_session=<wsid>. The exchange admits that join (the session's creator family is in the subject's chain);
// omitting kelso_session would inherit the parent's session instead. A session of the lineage that has ended is
// session_ended (409); after the parent signs in again, the old session is outside the new family's lineage and stays
// invalid_input, which is how the CLI tells a re-login from an ended session.
func TestChildProfileSessionContract(t *testing.T) {
	e := setup(t, func(c *tokens.Config) { c.SessionIdle = 5 * time.Minute })
	parent, pk, pp := e.device("ops:read ops:write")

	// The parent's own session, which a child must never share.
	own, err := e.svc.CreateSession(e.ctx, pp, core.SessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	child, ck := e.agent(pp, "acme-ro")
	inherit := e.mustExchange(parent.AccessToken, child, ck, exch{session: string(own.ID)})
	if got := e.mustVerify(inherit.AccessToken, ck).Session; got != own.ID {
		t.Fatalf("setup: the parent's family isn't in %s (%s)", own.ID, got)
	}

	// 1. The child's session, created under the parent's family (POST /v1/sessions).
	ws, err := e.svc.CreateSession(e.ctx, pp, core.SessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if ws.ID == own.ID {
		t.Fatal("a new session reused the parent's")
	}
	// 2. Minting and every renewal join it with kelso_session=<wsid>.
	for i := range 3 {
		r := e.mustExchange(parent.AccessToken, child, ck, exch{session: string(ws.ID), constraints: `{"ops":["*.get"]}`})
		cp := e.mustVerify(r.AccessToken, ck)
		if cp.Session != ws.ID {
			t.Fatalf("renewal %d: session %s, want the child's %s", i, cp.Session, ws.ID)
		}
		e.clock.Advance(time.Minute)
	}

	// 4. A session of the lineage that ended is session_ended, with status 409 and the problem's code.
	if err := e.svc.CloseSession(e.ctx, pp, ws.ID); err != nil {
		t.Fatal(err)
	}
	_, err = e.exchange(parent.AccessToken, child, ck, exch{session: string(ws.ID)})
	if oauthCode(err) != string(problem.SessionEnded) || code(err) != problem.SessionEnded {
		t.Fatalf("closed session: %v", err)
	}
	if st := oauthStatus(err); st != 409 {
		t.Fatalf("closed session: status %d", st)
	}
	// So is one that expired by idling, even though it was never closed.
	idle, err := e.svc.CreateSession(e.ctx, pp, core.SessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	e.mustExchange(parent.AccessToken, child, ck, exch{session: string(idle.ID)})
	e.clock.Advance(6 * time.Minute) // past the idle limit, within the parent's access token
	if _, err := e.exchange(parent.AccessToken, child, ck, exch{session: string(idle.ID)}); oauthCode(err) != string(problem.SessionEnded) {
		t.Fatalf("idle session: %v", err)
	}
	// An unknown session is outside the lineage, never session_ended.
	unknown := ids.New(ids.PrefixSession)
	if _, err := e.exchange(parent.AccessToken, child, ck, exch{session: unknown}); oauthCode(err) != "invalid_request" ||
		oauthDesc(err) != "kelso_session: outside the lineage" {
		t.Fatalf("unknown session: %v", err)
	}

	// 5. After the parent signs in again (a new device family), a live session the old family created is outside
	// the lineage: invalid_input.
	live, err := e.svc.CreateSession(e.ctx, pp, core.SessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	relogin := e.login(e.owner, pk, "ops:read ops:write")
	rp := e.mustVerify(relogin.AccessToken, pk)
	if rp.Family == pp.Family {
		t.Fatal("setup: the re-login kept the family")
	}
	child2, ck2 := e.agent(rp, "acme-ro")
	_, err = e.exchange(relogin.AccessToken, child2, ck2, exch{session: string(live.ID)})
	if oauthCode(err) != "invalid_request" || oauthDesc(err) != "kelso_session: outside the lineage" {
		t.Fatalf("old session after re-login: %v", err)
	}
	// ... and so is an ended one: the lineage is checked first, so session_ended reveals nothing about another
	// lineage's sessions.
	if _, err := e.exchange(relogin.AccessToken, child2, ck2, exch{session: string(ws.ID)}); oauthCode(err) != "invalid_request" {
		t.Fatalf("ended session of another lineage: %v", err)
	}
	// The new family creates the child's new session and joins it.
	ws2, err := e.svc.CreateSession(e.ctx, rp, core.SessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	r := e.mustExchange(relogin.AccessToken, child2, ck2, exch{session: string(ws2.ID)})
	if got := e.mustVerify(r.AccessToken, ck2).Session; got != ws2.ID {
		t.Fatalf("new session after re-login: %s", got)
	}

	// Another user's lineage gets invalid_input for this user's sessions, ended or live.
	bob := e.addUser("bob")
	bobDev := e.login(bob, ck, "ops:read")
	bp := e.mustVerify(bobDev.AccessToken, ck)
	ba, bk := e.agent(bp, "x")
	for _, id := range []core.SessionID{ws.ID, ws2.ID} {
		if _, err := e.exchange(bobDev.AccessToken, ba, bk, exch{session: string(id)}); oauthCode(err) != "invalid_request" {
			t.Fatalf("another user joins %s: %v", id, err)
		}
	}
}

// The other half of the contract: a mint that omits kelso_session gets the parent family's session (none for a
// device login, so the child would run without one), never a session of its own. That is why the CLI never omits
// it for a child profile.
func TestChildProfileOmittedSessionInherits(t *testing.T) {
	e := setup(t)
	parent, _, pp := e.device("ops:read")
	ws, err := e.svc.CreateSession(e.ctx, pp, core.SessionRequest{})
	if err != nil {
		t.Fatal(err)
	}
	a, ak := e.agent(pp, "acme-ro")
	r := e.mustExchange(parent.AccessToken, a, ak, exch{})
	if got := e.mustVerify(r.AccessToken, ak).Session; got != pp.Session || got == ws.ID {
		t.Fatalf("omitted kelso_session: %q, want the parent's %q", got, pp.Session)
	}
}

func oauthStatus(err error) int {
	var oe *core.OAuthError
	if errors.As(err, &oe) {
		return oe.Status
	}
	return 0
}
