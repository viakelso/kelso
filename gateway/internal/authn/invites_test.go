package authn_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	teamkit "viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	teams "viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

// Joining by invite (29 Invitations): an existing account confirms with its passkey, a new
// account registers its first passkey or links the workspace's provider. Each starts a web session in the workspace.

// withTeams wires the team service into the world's authn service (Config.Invites) and returns it.
func (w *world) withTeams(edit ...func(*authn.Config)) *teams.Service {
	w.t.Helper()
	ts, err := teams.New(teams.Config{Store: w.store, Identity: w.idn, Audit: w.audit, Clock: w.clock, Origin: origin})
	if err != nil {
		w.t.Fatal(err)
	}
	cfg := w.config(true)
	cfg.Invites = ts
	for _, e := range edit {
		e(&cfg)
	}
	if w.svc, err = authn.New(cfg); err != nil {
		w.t.Fatal(err)
	}
	return ts
}

func (w *world) invite(ts *teams.Service, role string) core.Invite {
	w.t.Helper()
	inv, err := ts.Invite(w.ctx, core.Principal{Workspace: w.wsp, ID: core.PrincipalID(w.owner), Kind: ids.KindUser,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(w.owner)}}}, role, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	return inv
}

func (w *world) upstreamMode() {
	w.t.Helper()
	w.admin(`UPDATE workspaces SET settings = jsonb_set(coalesce(settings, '{}'), '{confirmations}', '{"method": "upstream"}')
	         WHERE workspace_id = $1`, w.wsp)
}

func (w *world) count(sql string, args ...any) int64 {
	w.t.Helper()
	return teamkit.New(w.t, w.db).Scalar(sql, args...).(int64)
}

// register runs the registration by invite with key.
func (w *world) register(token, name string, key *webauthntest.Key) (core.SignedIn, error) {
	w.t.Helper()
	opts, err := w.svc.InviteRegisterOptions(w.ctx, token, name, w.client)
	if err != nil {
		return core.SignedIn{}, err
	}
	resp, err := key.Register(opts.PublicKey)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.svc.InviteRegister(w.ctx, token, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "laptop", Credential: resp}, w.client)
}

// acceptWith accepts token with the passkey key (an existing account's confirmation).
func (w *world) acceptWith(token string, key *webauthntest.Key) (core.SignedIn, error) {
	w.t.Helper()
	opts, err := w.svc.SignInOptions(w.ctx, w.client)
	if err != nil {
		w.t.Fatal(err)
	}
	resp, err := key.Assert(opts.PublicKey)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.svc.InviteAccept(w.ctx, token, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client)
}

// Accepting without an account creates exactly one account and one membership, both sides, with the passkey
// registered for it, and signs the new member in; the invite works once.
func TestInviteRegisterCreatesOneAccount(t *testing.T) {
	w := newWorld(t)
	ts := w.withTeams()
	inv := w.invite(ts, "member")
	accounts := w.count(`SELECT count(*) FROM ` + w.ident("accounts"))
	key := webauthntest.New(origin, rpID, webauthntest.ES256)
	si, err := w.register(inv.Token, "Carol", key)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.count(`SELECT count(*) FROM ` + w.ident("accounts")); got != accounts+1 {
		t.Fatalf("accounts %d -> %d", accounts, got)
	}
	user := core.UserID(si.Principal.Root())
	var acc string
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		u, err := q.GetUser(w.ctx, string(w.wsp), string(user))
		if err == nil && u.AccountID != nil {
			acc = *u.AccountID
		}
		return err
	}); err != nil || acc == "" {
		t.Fatalf("users row: %v", err)
	}
	if got, err := store.CheckMembership(w.ctx, w.store, w.idn, acc, w.wsp); err != nil || got != user {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
	if n := w.count(`SELECT count(*) FROM `+w.ident("account_passkeys")+` WHERE account_id = $1 AND provenance = 'account'`, acc); n != 1 {
		t.Fatalf("passkeys = %d", n)
	}
	// The session works, and the new passkey signs in.
	if p, err := w.auth(si.Cookie); err != nil || p.Root() != core.PrincipalID(user) {
		t.Fatalf("session: %v %v", p.Root(), err)
	}
	if got, err := w.signIn(key); err != nil || got.Principal.Root() != core.PrincipalID(user) {
		t.Fatalf("sign-in: %v", err)
	}
	if len(w.events("user.joined")) != 1 {
		t.Fatal("no user.joined")
	}
	// Once.
	if _, err := w.register(inv.Token, "Mallory", webauthntest.New(origin, rpID, webauthntest.ES256)); kelsoCode(err) != problem.InviteInvalid {
		t.Fatalf("second registration: %v", err)
	}
	if got := w.count(`SELECT count(*) FROM ` + w.ident("accounts")); got != accounts+1 {
		t.Fatalf("accounts after the second: %d", got)
	}
}

// The ceremony is the invite's: completed with another invite's token, or spent twice, it joins nobody.
func TestInviteRegisterCeremonyIsTheInvites(t *testing.T) {
	w := newWorld(t)
	ts := w.withTeams()
	a, b := w.invite(ts, "member"), w.invite(ts, "member")
	opts, err := w.svc.InviteRegisterOptions(w.ctx, a.Token, "Ann", w.client)
	if err != nil {
		t.Fatal(err)
	}
	key := webauthntest.New(origin, rpID, webauthntest.ES256)
	resp, err := key.Register(opts.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.InviteRegister(w.ctx, b.Token, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client); kelsoCode(err) != problem.Unauthenticated {
		t.Fatalf("another invite's token: %v", err)
	}
	if _, err := w.svc.InviteRegister(w.ctx, a.Token, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client); kelsoCode(err) != problem.Unauthenticated {
		t.Fatalf("a spent ceremony: %v", err)
	}
	for _, inv := range []core.Invite{a, b} {
		if _, err := ts.Lookup(w.ctx, w.wsp, inv.Token); err != nil {
			t.Fatalf("invite spent: %v", err)
		}
	}
	if _, err := w.svc.InviteRegisterOptions(w.ctx, a.Token, "", w.client); kelsoCode(err) != problem.InvalidInput {
		t.Fatalf("no display name: %v", err)
	}
	if _, err := w.svc.InviteRegisterOptions(w.ctx, "kelso_inv_nope", "Ann", w.client); kelsoCode(err) != problem.InviteInvalid {
		t.Fatalf("a bad token: %v", err)
	}
}

// A workspace that confirms at its provider is joined through it: both passkey ways answer
// confirmation_method_mismatch and the invite stays open.
func TestInvitePasskeyWaysInUpstreamMode(t *testing.T) {
	w := newWorld(t)
	ts := w.withTeams()
	w.mustEnrol()
	inv := w.invite(ts, "member")
	w.upstreamMode()
	if _, err := w.register(inv.Token, "Carol", webauthntest.New(origin, rpID, webauthntest.ES256)); kelsoCode(err) != problem.ConfirmationMethodMismatch {
		t.Fatalf("registration: %v", err)
	}
	if _, err := ts.Lookup(w.ctx, w.wsp, inv.Token); err != nil {
		t.Fatalf("invite spent: %v", err)
	}
}

// An existing account joins with its passkey: a new membership on the same account, no account created, and its
// passkeys reach the workspace's log (passkey.registered via join) so approvals it signs verify offline. Here the
// account is one that left: rejoining is a new usr_.
func TestInviteAcceptWithExistingAccount(t *testing.T) {
	w := newWorld(t)
	ts := w.withTeams()
	bob, bobAcc := w.member("bob", "member")
	c, _, err := w.svc.NewEnrolCode(w.ctx, bob)
	if err != nil {
		t.Fatal(err)
	}
	key := webauthntest.New(origin, rpID, webauthntest.ES256)
	opts, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: c}, w.client)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := key.Register(opts.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	bobSession, err := w.svc.EnrolComplete(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client)
	if err != nil {
		t.Fatal(err)
	}
	// While Bob is a member, another invite is a conflict and stays open.
	inv := w.invite(ts, "auditor")
	if _, err := w.acceptWith(inv.Token, key); kelsoCode(err) != problem.Conflict {
		t.Fatalf("a member accepts: %v", err)
	}
	if err := ts.Remove(core.WithStepUp(w.ctx), core.Principal{Workspace: w.wsp, ID: core.PrincipalID(w.owner), Kind: ids.KindUser,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(w.owner)}}}, bob); err != nil {
		t.Fatal(err)
	}
	if _, err := w.signIn(key); err == nil {
		t.Fatal("a left member signed in")
	}
	if _, err := w.auth(bobSession.Cookie); err == nil {
		t.Fatal("a removed member's web session still works")
	}
	accounts := w.count(`SELECT count(*) FROM ` + w.ident("accounts"))
	registered := len(w.events(authn.EventPasskeyRegistered))
	si, err := w.acceptWith(inv.Token, key)
	if err != nil {
		t.Fatal(err)
	}
	user := core.UserID(si.Principal.Root())
	if user == bob || w.count(`SELECT count(*) FROM `+w.ident("accounts")) != accounts {
		t.Fatalf("rejoined as %s (was %s)", user, bob)
	}
	if got, err := store.CheckMembership(w.ctx, w.store, w.idn, string(bobAcc), w.wsp); err != nil || got != user {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
	if p, err := w.auth(si.Cookie); err != nil || p.Root() != core.PrincipalID(user) {
		t.Fatalf("session: %v", err)
	}
	if got := w.events(authn.EventPasskeyRegistered); len(got) != registered+1 || got[len(got)-1].Fields["via"] != "join" ||
		got[len(got)-1].Fields["user"] != string(user) {
		t.Fatalf("passkey.registered: %d -> %d %+v", registered, len(got), got)
	}
	if _, err := w.signIn(key); err != nil {
		t.Fatalf("sign-in after rejoining: %v", err)
	}
	// Once.
	if _, err := w.acceptWith(inv.Token, key); kelsoCode(err) != problem.InviteInvalid {
		t.Fatalf("again: %v", err)
	}
	// A passkey nobody registered is the one refusal.
	inv2 := w.invite(ts, "member")
	if _, err := w.acceptWith(inv2.Token, webauthntest.New(origin, rpID, webauthntest.ES256)); kelsoCode(err) != problem.Unauthenticated {
		t.Fatalf("unknown passkey: %v", err)
	}
	if _, err := ts.Lookup(w.ctx, w.wsp, inv2.Token); err != nil {
		t.Fatalf("invite spent: %v", err)
	}
}

// Without the team side wired, the invite ways answer internal.
func TestInviteWaysNeedTheTeamSide(t *testing.T) {
	w := newWorld(t)
	if _, err := w.svc.InviteRegisterOptions(w.ctx, "kelso_inv_x", "A", w.client); kelsoCode(err) != problem.Internal {
		t.Fatalf("options: %v", err)
	}
}

// An invite's provider link: begun with the token, the callback creates one account and one membership with the
// link, in one workspace transaction, and signs the member in; an identity linked already joins nobody.
func TestInviteUpstreamLink(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	ts := u.withTeams(func(c *authn.Config) { c.Upstream, c.Confirmer = u.up, u.conf })
	u.upstreamMode()
	inv := u.invite(ts, "member")
	begin := func(token, sub string) map[string]string {
		ch, err := ts.BeginInviteLink(u.ctx, u.wsp, token, "Pat", upstream.RequestTTL)
		if err != nil {
			t.Fatal(err)
		}
		return u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamLink, Challenge: ch}},
			fakes.OIDCLogin{Subject: sub, Email: sub + "@corp.example"})
	}
	// The callback, as httpapi dispatches a link of no user and no enrol code.
	complete := func(q map[string]string) (*core.SignedIn, error) {
		res, err := u.up.CompleteRequest(u.ctx, q, u.binder)
		if err != nil {
			return nil, err
		}
		return u.svc.UpstreamInvite(u.ctx, res, u.client)
	}
	// The owner's subject is linked already: joining with it is a conflict, and the invite stays open.
	u.mustLink(u.owner, "owner-sub")
	accounts := u.count(`SELECT count(*) FROM ` + u.ident("accounts"))
	if _, err := complete(begin(inv.Token, "owner-sub")); kelsoCode(err) != problem.Conflict {
		t.Fatalf("a linked subject: %v", err)
	}
	if _, err := ts.Lookup(u.ctx, u.wsp, inv.Token); err != nil {
		t.Fatalf("invite spent: %v", err)
	}
	si, err := complete(begin(inv.Token, "pat-sub"))
	if err != nil {
		t.Fatal(err)
	}
	if si == nil || u.count(`SELECT count(*) FROM `+u.ident("accounts")) != accounts+1 {
		t.Fatalf("signed in %v", si)
	}
	user := core.UserID(si.Principal.Root())
	if n := u.count(`SELECT count(*) FROM oidc_links WHERE user_id = $1 AND subject = 'pat-sub'`, string(user)); n != 1 {
		t.Fatalf("links = %d", n)
	}
	if p, err := u.auth(si.Cookie); err != nil || p.Root() != core.PrincipalID(user) {
		t.Fatalf("session: %v", err)
	}
	// The new member signs in through the provider afterwards.
	if got, err := u.signIn("pat-sub"); err != nil || got.Principal.Root() != core.PrincipalID(user) {
		t.Fatalf("sign-in: %v", err)
	}
	if _, err := ts.BeginInviteLink(u.ctx, u.wsp, inv.Token, "Pat", time.Minute); kelsoCode(err) != problem.InviteInvalid {
		t.Fatalf("a used invite begins: %v", err)
	}
}

func kelsoCode(err error) problem.Code { return kelso.CodeOf(err) }

// The session an invite's link starts is bound to the DPoP key of the page that began the round trip.
func TestInviteUpstreamLinkKeepsTheDPoPKey(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	ts := u.withTeams(func(c *authn.Config) { c.Upstream, c.Confirmer = u.up, u.conf })
	inv := u.invite(ts, "member")
	ch, err := ts.BeginInviteLink(u.ctx, u.wsp, inv.Token, "Quinn", upstream.RequestTTL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamLink, Challenge: ch}, DPoPJKT: "jkt-1"},
		fakes.OIDCLogin{Subject: "quinn-sub"})
	res, err := u.up.CompleteRequest(u.ctx, q, u.binder)
	if err != nil {
		t.Fatal(err)
	}
	if res.DPoPJKT != "jkt-1" {
		t.Fatalf("the round trip's key: %q", res.DPoPJKT)
	}
}

// A registration whose passkey can't be stored after the invite was accepted (the same credential registered
// meanwhile elsewhere) leaves no member without a credential: the membership is undone (user.left, reason
// join_failed), so it never counts as an admin or member.
func TestInviteRegisterUndoesTheJoinWhenThePasskeyFails(t *testing.T) {
	w := newWorld(t)
	ts := w.withTeams()
	inv := w.invite(ts, "admin")
	opts, err := w.svc.InviteRegisterOptions(w.ctx, inv.Token, "Rae", w.client)
	if err != nil {
		t.Fatal(err)
	}
	key := webauthntest.New(origin, rpID, webauthntest.ES256)
	resp, err := key.Register(opts.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// The race: another registration stores the same credential once the pre-check passed.
	var credID []byte
	reset := authn.SetInviteRegisterHook(func() {
		other := teamkit.New(w.t, w.db).Account("Racer")
		credID = key.CredentialID
		w.admin(`INSERT INTO `+w.ident("account_passkeys")+` (id, account_id, credential_id, public_key, alg, sign_count,
			transports, aaguid, backup_eligible, backup_state, name, provenance)
			VALUES ($1, $2, $3, '\x00', -7, 0, '{}', '\x00', false, false, 'other', 'account')`, ids.New(ids.PrefixPasskey), other, credID)
	})
	defer reset()
	active := w.count(`SELECT count(*) FROM users WHERE status = 'active'`)
	if _, err := w.svc.InviteRegister(w.ctx, inv.Token, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client); kelsoCode(err) != problem.Conflict {
		t.Fatalf("register: %v", err)
	}
	if got := w.count(`SELECT count(*) FROM users WHERE status = 'active'`); got != active {
		t.Fatalf("active users %d -> %d", active, got)
	}
	if n := w.count(`SELECT count(*) FROM ` + w.ident("memberships") + ` m JOIN ` + w.ident("accounts") + ` a ON a.id = m.account_id
		WHERE m.status = 'active' AND a.display_name = 'Rae'`); n != 0 {
		t.Fatalf("active index rows = %d", n)
	}
	left := w.events("user.left")
	if len(left) != 1 || left[0].Fields["reason"] != "join_failed" {
		t.Fatalf("user.left = %+v", left)
	}
}

// An invalid invite at the accept or at the provider's callback still answers invite_invalid, and is a refusal:
// an assertion.failed entry (reason invite) and a failure on the client's limiter.
func TestInviteInvalidIsARefusal(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	ts := u.withTeams(func(c *authn.Config) { c.Upstream, c.Confirmer = u.up, u.conf })
	refusals := func() int {
		n := 0
		for _, e := range u.events(authn.EventAssertionFailed) {
			if e.Fields["reason"] == "invite" {
				n++
			}
		}
		return n
	}
	u.mustEnrol() // the owner's passkey: a member, so the accept reaches the invite check
	inv := u.invite(ts, "member")
	if err := ts.RevokeInvite(u.ctx, core.Principal{Workspace: u.wsp, ID: core.PrincipalID(u.owner), Kind: ids.KindUser,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(u.owner)}}}, inv.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := u.acceptWith(inv.Token, u.key); kelsoCode(err) != problem.InviteInvalid {
		t.Fatalf("accept: %v", err)
	}
	if refusals() != 1 {
		t.Fatalf("refusals after the accept: %d", refusals())
	}
	inv2 := u.invite(ts, "member")
	ch, err := ts.BeginInviteLink(u.ctx, u.wsp, inv2.Token, "Pat", upstream.RequestTTL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.begin(upstream.BeginRequest{UpstreamBegin: core.UpstreamBegin{Purpose: core.UpstreamLink, Challenge: ch}},
		fakes.OIDCLogin{Subject: "pat-sub"})
	if err := ts.RevokeInvite(u.ctx, core.Principal{Workspace: u.wsp, ID: core.PrincipalID(u.owner), Kind: ids.KindUser,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(u.owner)}}}, inv2.ID); err != nil {
		t.Fatal(err)
	}
	res, err := u.up.CompleteRequest(u.ctx, q, u.binder)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.svc.UpstreamInvite(u.ctx, res, u.client); kelsoCode(err) != problem.InviteInvalid {
		t.Fatalf("callback: %v", err)
	}
	if refusals() != 2 {
		t.Fatalf("refusals after the callback: %d", refusals())
	}
	// Registration options for a revoked invite are a refusal.
	if _, err := u.svc.InviteRegisterOptions(u.ctx, inv.Token, "Pat", u.client); kelsoCode(err) != problem.InviteInvalid {
		t.Fatalf("options: %v", err)
	}
	if refusals() != 3 {
		t.Fatalf("refusals after the options: %d", refusals())
	}
	// So is the registration of an invite revoked between its options and its register.
	inv3 := u.invite(ts, "member")
	opts, err := u.svc.InviteRegisterOptions(u.ctx, inv3.Token, "Pat", u.client)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := webauthntest.New(origin, rpID, webauthntest.ES256).Register(opts.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.RevokeInvite(u.ctx, core.Principal{Workspace: u.wsp, ID: core.PrincipalID(u.owner), Kind: ids.KindUser,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(u.owner)}}}, inv3.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := u.svc.InviteRegister(u.ctx, inv3.Token, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "laptop",
		Credential: resp}, u.client); kelsoCode(err) != problem.InviteInvalid {
		t.Fatalf("register: %v", err)
	}
	if refusals() != 4 {
		t.Fatalf("refusals after the register: %d", refusals())
	}
	if n := u.count(`SELECT count(*) FROM users WHERE display_name = 'Pat'`); n != 0 {
		t.Fatalf("members named Pat: %d", n)
	}
	// The failures count on the limiter: by the default 5 a minute, one more refusal blocks the address.
	_, _ = u.acceptWith(inv.Token, u.key)
	if _, err := u.svc.SignInOptions(u.ctx, u.client); kelsoCode(err) != problem.RateLimited {
		t.Fatalf("after five refusals: %v", err)
	}
}
