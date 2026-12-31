package tokens_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// The approver narrows the scopes a device asked for; the device gets exactly what was granted.
func TestDeviceDecisionNarrowsScopes(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewEd25519()
	g := e.startDevice(k, "ops:read ops:write catalog:read")
	decide := func(scopes []string) error {
		_, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), g.UserCode, core.DeviceDecision{
			Verdict: "approve", DeviceName: "laptop", Scopes: scopes, StepUp: &core.StepUpAssertion{ChallengeID: "cch_test"},
		})
		return err
	}
	for name, bad := range map[string][]string{
		"wider":     {"ops:read", "admin:policy"},
		"duplicate": {"ops:read", "ops:read"},
		"empty":     {},
	} {
		if err := decide(bad); code(err) != problem.InvalidInput && code(err) != problem.InsufficientScope {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var got [32]byte
	e.stepUp.StepUp = func(_ core.Principal, h [32]byte, _ core.StepUpAssertion) error {
		got = h
		return nil
	}
	if err := decide([]string{"ops:read"}); err != nil {
		t.Fatal(err)
	}
	want, _ := tokens.DeviceDecisionHash(string(e.wsp), g.UserCode, "approve", "laptop", "ops:read")
	plain, _ := tokens.DeviceDecisionHash(string(e.wsp), g.UserCode, "approve", "laptop")
	if got != want || want == plain {
		t.Fatal("the step-up hash doesn't bind the granted scopes")
	}
	r, err := e.poll(k, g.DeviceCode)
	if err != nil || r.Scope != "ops:read" {
		t.Fatalf("%+v %v", r, err)
	}
	// Narrowing is only for an approval.
	g2 := e.startDevice(tokenstest.NewEd25519(), "ops:read")
	if _, err := e.svc.DecideDeviceAuthorization(e.ctx, e.web(e.owner), g2.UserCode, core.DeviceDecision{
		Verdict: "deny", Scopes: []string{"ops:read"}, StepUp: &core.StepUpAssertion{ChallengeID: "cch_test"},
	}); code(err) != problem.InvalidInput {
		t.Fatalf("deny with scopes: %v", err)
	}
}

// Without a limit an access never ends. It is listed like any other, and without a date.
func TestAnAccessWithoutAnEndIsListed(t *testing.T) {
	e := setup(t)
	_, _, p := e.device("ops:read")
	storetest.NoIdleLimit(t, e.db)
	fams, _, err := e.svc.ListFamilies(e.ctx, e.web(e.owner), core.TokenPage{})
	if err != nil || len(fams) != 1 || !fams[0].ExpiresAt.IsZero() {
		t.Errorf("the token families: %+v %v", fams, err)
	}
	if own, _, err := e.svc.ListFamilies(e.ctx, p, core.TokenPage{}); err != nil || len(own) != 1 {
		t.Errorf("its own: %+v %v", own, err)
	}
	if list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner)); err != nil || len(list) != 1 || list[0].ExpiresAt != nil {
		t.Errorf("the devices: %+v %v", list, err)
	}
}

func TestSignedInDevices(t *testing.T) {
	e := setup(t)
	dev, _, dp := e.device("ops:read ops:write")
	_ = dev
	a, ak := e.agent(dp, "review-bot")
	e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"})
	list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("%+v", list)
	}
	byKind := map[string]core.SignedInDevice{}
	for _, d := range list {
		byKind[d.Kind] = d
	}
	d, ag := byKind["device"], byKind["agent"]
	if d.ID != dp.ID || d.Name != "laptop" || d.ClientName != "kelso CLI" || d.LastAddress != "192.0.2.10" ||
		d.LastUsedAt == nil || !slices.Equal(d.Scopes, []string{"ops:read", "ops:write"}) || d.Families == 0 {
		t.Fatalf("device %+v", d)
	}
	if ag.ID != core.PrincipalID(a.ID) || ag.Name != "review-bot" || ag.Parent != dp.ID || ag.LastUsedAt == nil {
		t.Fatalf("agent %+v", ag)
	}
	// Another user sees none of them and can't sign them out.
	bob := e.addUser("bob")
	if l, err := e.svc.ListSignedIn(e.ctx, e.web(bob)); err != nil || len(l) != 0 {
		t.Fatalf("bob: %+v %v", l, err)
	}
	if err := e.svc.RevokeSignedIn(e.ctx, e.web(bob), dp.ID); code(err) != problem.NotFound {
		t.Fatalf("bob revokes: %v", err)
	}
	// An ordinary device token can't use the list; the device's top level (kelso login --admin) can.
	if _, err := e.svc.ListSignedIn(e.ctx, dp); code(err) != problem.InsufficientScope {
		t.Fatalf("device listed devices: %v", err)
	}
	tk := tokenstest.NewEd25519()
	e.signedIn(e.owner, tk)
	top := e.mustVerify(e.topToken(tk).AccessToken, tk)
	if l, err := e.svc.ListSignedIn(e.ctx, top); err != nil || len(l) != 3 {
		t.Fatalf("top level: %+v %v", l, err)
	}
	// Signing out the device takes its agent with it.
	if err := e.svc.RevokeSignedIn(e.ctx, e.web(e.owner), dp.ID); err != nil {
		t.Fatal(err)
	}
	if l, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner)); err != nil || len(l) != 1 || l[0].ID == dp.ID {
		t.Fatalf("after sign-out: %+v %v", l, err)
	}
	if _, err := e.verify(dev.AccessToken, e.keyOf[dev.AccessToken], "/v1"); err == nil {
		t.Fatal("the device's token still works")
	}
	if !slices.ContainsFunc(e.audit.Entries(), func(x core.AuditEntry) bool { return x.Event == "device.signed_out" }) {
		t.Fatal("no audit entry")
	}
}

func TestWebAgentLogin(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewES256()
	a, err := e.svc.CreateAgent(e.ctx, e.web(e.owner), "ci-bot", k.JKT())
	if err != nil {
		t.Fatal(err)
	}
	e.connection("gh")
	req := core.AgentLoginRequest{TTL: 8 * time.Hour, Connections: []string{"gh"}}
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, req)
	if err != nil {
		t.Fatal(err)
	}
	if l.RefreshTokens["/v1"] == "" || l.RefreshTokens["/mcp"] == "" || l.Session == "" ||
		!slices.Equal(l.Scopes, []string{"approvals:wait", "catalog:read", "ops:read", "ops:write"}) {
		t.Fatalf("%+v", l)
	}
	r, err := e.svc.Token(e.ctx, e.wsp, e.tokenReq(k, core.TokenRequest{GrantType: tokens.GrantRefreshToken,
		ClientID: "kelso-cli", RefreshToken: l.RefreshTokens["/v1"]}))
	if err != nil {
		t.Fatalf("refresh with the agent key: %v", err)
	}
	p := e.mustVerify(r.AccessToken, k)
	if p.ID != core.PrincipalID(a.ID) || len(p.Chain.IDs) != 2 || p.Chain.IDs[0] != core.PrincipalID(e.owner) {
		t.Fatalf("%+v", p)
	}
	for name, bad := range map[string]core.AgentLoginRequest{
		"ttl":   {TTL: 31 * 24 * time.Hour},
		"admin": {TTL: time.Hour, Scopes: []string{"admin:policy"}},
		"names": {TTL: time.Hour, Connections: []string{"Not A Label"}},
	} {
		if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, bad); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// Only the user's own agent.
	if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.addUser("bob")), a.ID, req); code(err) != problem.NotFound {
		t.Fatalf("bob: %v", err)
	}
}

// The holder's revocation of a device's own sign-in (kelso logout, kelso profile remove) signs the device out as the
// admin's sign-out does, its agents with it, so it no longer lists as active; revoking a top-level session of another
// device, a child profile's family or an agent's family leaves the device signed in.
func TestHolderRevokeSignsOutDevice(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	a, ak := e.agent(dp, "review-bot")
	at := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"})
	second := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"})
	tk := tokenstest.NewEd25519()
	e.signedIn(e.owner, tk)
	top := e.topToken(tk)
	listed := func() map[core.PrincipalID]bool {
		t.Helper()
		l, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
		if err != nil {
			t.Fatal(err)
		}
		out := map[core.PrincipalID]bool{}
		for _, d := range l {
			out[d.ID] = true
		}
		return out
	}
	before := listed()
	var other core.PrincipalID // the device signed in with tk
	for id := range before {
		if id != dp.ID && id != core.PrincipalID(a.ID) {
			other = id
		}
	}
	if len(before) != 3 || !before[dp.ID] || !before[core.PrincipalID(a.ID)] || other == "" {
		t.Fatalf("before: %v", before)
	}
	// A top-level session's revocation ends that session only.
	if err := e.svc.Revoke(e.ctx, e.wsp, top.AccessToken, ""); err != nil {
		t.Fatal(err)
	}
	if l := listed(); !l[other] {
		t.Fatalf("a top-level session's revocation signed its device out: %v", l)
	}
	// A child profile's family (a family of the device's own, under its sign-in) and an agent's family end alone.
	child := e.withSession(dev, dk)
	if err := e.svc.Revoke(e.ctx, e.wsp, child.RefreshToken, "refresh_token"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Revoke(e.ctx, e.wsp, at.AccessToken, ""); err != nil {
		t.Fatal(err)
	}
	if l := listed(); !l[dp.ID] || !l[core.PrincipalID(a.ID)] {
		t.Fatalf("a child profile's or an agent's revocation signed the device out: %v", l)
	}
	if _, err := e.verify(child.AccessToken, dk, "/v1"); err == nil {
		t.Fatal("the revoked child profile's token still works")
	}
	e.mustVerify(dev.AccessToken, dk)
	e.mustVerify(second.AccessToken, ak)
	if err := e.svc.Revoke(e.ctx, e.wsp, dev.RefreshToken, "refresh_token"); err != nil {
		t.Fatal(err)
	}
	if l := listed(); l[dp.ID] || l[core.PrincipalID(a.ID)] || !l[other] {
		t.Fatalf("after the holder's revocation: %v", l)
	}
	// The device and its agent are signed out, not only without live families: Devices › Sign out finds nothing left.
	for _, id := range []core.PrincipalID{dp.ID, core.PrincipalID(a.ID)} {
		if err := e.svc.RevokeSignedIn(e.ctx, e.web(e.owner), id); code(err) != problem.NotFound {
			t.Fatalf("sign-out of %s after the holder's revocation: %v", id, err)
		}
	}
	// The agent's tokens are dead with the device.
	if _, err := e.verify(second.AccessToken, ak, "/v1"); err == nil {
		t.Fatal("the agent's token outlived the device's sign-out")
	}
	if !slices.ContainsFunc(e.audit.Entries(), func(x core.AuditEntry) bool { return x.Event == "device.signed_out" }) {
		t.Fatal("no audit entry")
	}
	// A second revocation of the same token changes nothing and still succeeds (RFC 7009).
	if err := e.svc.Revoke(e.ctx, e.wsp, dev.RefreshToken, "refresh_token"); err != nil {
		t.Fatal(err)
	}
}

// A device that holds no live family of its own reads as signed out: the sweep marks it so, its agents with it, and
// audits device.signed_out by "system". That is a device whose sign-in was revoked before a holder's revocation signed
// devices out, and a device whose sign-in lapsed. A device with a live family stays signed in, and a second sweep
// changes nothing.
func TestSweepSignsOutDevicesWithoutLiveFamily(t *testing.T) {
	e := setup(t)
	status := func(id string) string {
		t.Helper()
		var s string
		if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
			d, err := q.GetDevice(e.ctx, string(e.wsp), id)
			s = d.Status
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	agentStatus := func(id string) string {
		t.Helper()
		var s string
		if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
			a, err := q.GetAgent(e.ctx, string(e.wsp), id)
			s = a.Status
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	signedOut := func() []core.AuditEntry {
		var out []core.AuditEntry
		for _, x := range e.audit.Entries() {
			if x.Event == "device.signed_out" {
				out = append(out, x)
			}
		}
		return out
	}
	sweep := func(want int) {
		t.Helper()
		n, err := e.svc.SweepSignedOut(e.ctx, e.wsp)
		if err != nil || n != want {
			t.Fatalf("sweep: %d, %v; want %d", n, err, want)
		}
	}

	// Revoked without removing the agent: the families go, the device row stays active.
	dev, _, dp := e.device("ops:read")
	a, ak := e.agent(dp, "review-bot")
	e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"})
	_, _, lp := e.device("ops:read")
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		now, reason := e.clock.Now(), "revoked"
		_, err := q.RevokePrincipalFamilyTrees(e.ctx, &now, &reason, string(e.wsp), string(dp.ID))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if s := status(string(dp.ID)); s != "active" || agentStatus(string(a.ID)) != "active" {
		t.Fatalf("before the sweep: device %s, agent %s", s, agentStatus(string(a.ID)))
	}
	sweep(1)
	if s := status(string(dp.ID)); s != "revoked" || agentStatus(string(a.ID)) != "revoked" {
		t.Fatalf("after the sweep: device %s, agent %s", s, agentStatus(string(a.ID)))
	}
	if s := status(string(lp.ID)); s != "active" {
		t.Fatalf("a device with a live family: %s", s)
	}
	got := signedOut()
	if len(got) != 1 || got[0].Fields["principal"] != string(dp.ID) || got[0].Fields["by"] != "system" ||
		got[0].Fields["user"] != string(e.owner) {
		t.Fatalf("audit: %+v", got)
	}
	sweep(0)

	// A sign-in that lapsed: nothing can refresh it, and it no longer lists.
	e.pass(400 * 24 * time.Hour)
	l, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil || len(l) != 0 {
		t.Fatalf("listed after the families ended: %+v, %v", l, err)
	}
	_, _, fp := e.device("ops:read")
	sweep(1)
	if s := status(string(lp.ID)); s != "revoked" {
		t.Fatalf("a lapsed device: %s", s)
	}
	if s := status(string(fp.ID)); s != "active" {
		t.Fatalf("a device signed in since: %s", s)
	}
	if got := signedOut(); len(got) != 2 || got[1].Fields["principal"] != string(lp.ID) {
		t.Fatalf("audit: %+v", got)
	}
	sweep(0)
}

// A refresh in flight when the sweep runs keeps the device signed in. The refresh renewed its family in a
// transaction the sweep can't see yet, at the instant the old end passed: the sweep must wait for it and read the
// renewed family, not sign the device out from what it read before (and revoke the family the refresh just renewed).
// The refresh then records the device as seen, which takes the device row after the family row: the sweep must take
// them in the same order, or the two deadlock.
func TestSweepWaitsForRefreshInFlight(t *testing.T) {
	e := setup(t)
	_, _, dp := e.device("ops:read")
	var fam store.TokenFamily
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		var err error
		fam, err = q.GetTokenFamily(e.ctx, string(e.wsp), string(dp.Family))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// The sign-in, which no key binds, ends by lack of a renewal as the refresh renews it.
	storetest.Unbind(t, e.db, fam.ID)
	e.pass(25 * time.Hour)
	slid, touch, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
			now := e.clock.Now()
			if _, err := q.FamilyRenewed(e.ctx, string(e.wsp), fam.ID); err != nil {
				return err
			}
			close(slid)
			<-touch
			return q.TouchDevice(e.ctx, store.TouchDeviceParams{Now: &now, Address: "192.0.2.10", WorkspaceID: string(e.wsp),
				ID: string(dp.ID), Before: &now})
		})
	}()
	<-slid
	swept := make(chan error, 1)
	go func() {
		_, err := e.svc.SweepSignedOut(e.ctx, e.wsp)
		swept <- err
	}()
	time.Sleep(300 * time.Millisecond) // the sweep reaches the rows the refresh holds
	close(touch)
	if err := <-done; err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if err := <-swept; err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		d, err := q.GetDevice(e.ctx, string(e.wsp), string(dp.ID))
		if err == nil && d.Status != "active" {
			t.Errorf("a device refreshed as the sweep ran: %s", d.Status)
		}
		f, err2 := q.GetTokenFamily(e.ctx, string(e.wsp), fam.ID)
		if err2 == nil && f.RevokedAt != nil {
			t.Errorf("its renewed family was revoked: %v", *f.RevokedAt)
		}
		return errors.Join(err, err2)
	}); err != nil {
		t.Fatal(err)
	}
}

// Gateways sweep at once: each lapsed device is signed out once, by one of them, and audited once.
func TestConcurrentSweepsSignOutOnce(t *testing.T) {
	e := setup(t)
	const devices = 6
	for range devices {
		e.device("ops:read")
	}
	e.pass(400 * 24 * time.Hour)
	counts, errs := make(chan int, 3), make(chan error, 3)
	for range 3 {
		go func() {
			n, err := e.svc.SweepSignedOut(e.ctx, e.wsp)
			counts <- n
			errs <- err
		}()
	}
	total := 0
	for range 3 {
		total += <-counts
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	signedOut := 0
	for _, x := range e.audit.Entries() {
		if x.Event == "device.signed_out" {
			signedOut++
		}
	}
	// A device another sweep held is left to it, so together they sign out each device once.
	if total != devices || signedOut != devices {
		t.Fatalf("signed out %d, audited %d; want %d", total, signedOut, devices)
	}
	if n, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err != nil || n != 0 {
		t.Fatalf("a later sweep: %d, %v", n, err)
	}
}

// An agent's own sign-out (kelso logout in its config directory revokes its refresh tokens) removes the agent once it
// holds no live family, as a device's does: `kelso agent list` and Devices no longer show it, its name is free again,
// and agent.deleted is audited by the agent. While another of its families is live, it stays. Only what the holder
// signs out goes: revoking an access token, which proves only possession of one, ends that family but keeps the agent
// registered, and the agents it registered keep their registrations.
func TestHolderRevokeRemovesAgent(t *testing.T) {
	e := setup(t)
	dev, dk, dp := e.device("ops:read")
	a, ak := e.agent(dp, "review-bot")
	first := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"})
	second := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"})
	child, _ := e.agent(e.mustVerify(first.AccessToken, ak), "helper")
	listedAs := func(p core.Principal, id core.AgentID) bool {
		t.Helper()
		l, _, err := e.svc.ListAgents(e.ctx, p, core.TokenPage{})
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(l, func(x core.AgentRecord) bool { return x.ID == id })
	}
	listed := func() bool { return listedAs(dp, a.ID) }
	// An access token's revocation ends its family only: the agent stays registered.
	b, bk := e.agent(dp, "one-shot")
	only := e.mustExchange(dev.AccessToken, b, bk, exch{scope: "ops:read"})
	if err := e.svc.Revoke(e.ctx, e.wsp, only.AccessToken, ""); err != nil {
		t.Fatal(err)
	}
	if !listedAs(dp, b.ID) {
		t.Fatal("revoking an access token removed the agent")
	}
	if err := e.svc.Revoke(e.ctx, e.wsp, first.RefreshToken, "refresh_token"); err != nil {
		t.Fatal(err)
	}
	if !listed() {
		t.Fatal("the agent was removed while another of its families is live")
	}
	if err := e.svc.Revoke(e.ctx, e.wsp, second.RefreshToken, "refresh_token"); err != nil {
		t.Fatal(err)
	}
	if listed() {
		t.Fatal("the agent is still listed after its own sign-out")
	}
	if err := e.svc.DeleteAgent(e.ctx, dp, a.ID); code(err) != problem.NotFound {
		t.Fatalf("remove after the sign-out: %v", err)
	}
	if _, err := e.svc.CreateAgent(e.ctx, dp, "review-bot", tokenstest.NewES256().JKT()); err != nil {
		t.Fatalf("the name is still held: %v", err)
	}
	if !slices.ContainsFunc(e.audit.Entries(), func(x core.AuditEntry) bool {
		return x.Event == "agent.deleted" && x.Fields["agent"] == string(a.ID) && x.Fields["by"] == string(a.ID)
	}) {
		t.Fatalf("no agent.deleted by the agent: %+v", e.audit.Entries())
	}
	if !listedAs(e.web(e.owner), child.ID) {
		t.Fatal("the agent's sign-out removed an agent it registered")
	}
	e.mustVerify(dev.AccessToken, dk) // the device stays signed in
}
