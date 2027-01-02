package authn_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

// Enrolment: one-time code, then a passkey; sign-in; idle timeout; sign-out. The session is the __Host- cookie of 05.
func TestEnrolmentSignInIdleTimeoutSignOut(t *testing.T) {
	w := newWorld(t)
	if _, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: "WRONG-CODE"}, w.client); err == nil {
		t.Fatal("a wrong code was accepted")
	}
	if _, err := w.auth(""); err == nil {
		t.Fatal("no cookie authenticated")
	}
	made := w.mustEnrol()
	if made.Principal.ID != core.PrincipalID(w.owner) || made.Handle != "owner" || made.Cookie == "" ||
		!slices.Equal(made.Principal.Roles, []string{"owner"}) || !made.Principal.HasScope(core.ScopeAdminPolicy) {
		t.Fatalf("signed in as %s", dump(made))
	}
	p, err := w.auth(made.Cookie)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != core.PrincipalID(w.owner) || p.Kind != ids.KindUser || p.Level != core.LevelStandard || p.WebSession == "" ||
		len(p.Chain.IDs) != 1 || p.Family != "" {
		t.Fatalf("principal %s", dump(p))
	}

	// Sign in again with the same passkey; a foreign origin is refused.
	_, err = w.signIn(w.key, webauthntest.Options{Origin: "https://evil.example"})
	code(t, err, problem.Unauthenticated)
	second, err := w.signIn(w.key)
	if err != nil {
		t.Fatal(err)
	}
	if second.Cookie == made.Cookie {
		t.Fatal("two sign-ins share a cookie")
	}
	// 2 hours idle ends a session; a used session lives on.
	w.clock.Advance(80 * time.Minute)
	if _, err := w.auth(second.Cookie); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(80 * time.Minute)
	if _, err := w.auth(made.Cookie); err == nil {
		t.Fatal("a session idle for 160 minutes still works")
	}
	sp, err := w.auth(second.Cookie)
	if err != nil {
		t.Fatalf("a session used 80 minutes ago: %v", err)
	}
	if err := w.svc.SignOut(w.ctx, sp, false); err != nil {
		t.Fatal(err)
	}
	if _, err := w.auth(second.Cookie); err == nil {
		t.Fatal("signed-out session still works")
	}
	reg := w.events(authn.EventPasskeyRegistered)
	if len(reg) != 1 || reg[0].Fields["name"] != "mac" || len(publicKey(reg[0])) == 0 || reg[0].Kind != core.AuditAuth {
		t.Fatalf("passkey.registered: %s", dump(reg))
	}
	if len(w.events(authn.EventSignIn)) != 1 || len(w.events(authn.EventSignOut)) != 1 || len(w.events(authn.EventAssertionFailed)) < 2 {
		t.Fatalf("audit: %s", dump(w.audit.Entries()))
	}
}

func TestEnrolCode(t *testing.T) {
	w := newWorld(t)
	c, exp, err := w.svc.NewEnrolCode(w.ctx, w.owner)
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 9 || c[4] != '-' || !exp.Equal(w.clock.Now().Add(10*time.Minute)) {
		t.Fatalf("code %q expires %v", c, exp)
	}
	// Any case, spaces and dashes; single use.
	in := " " + strings.ToLower(strings.ReplaceAll(c, "-", " ")) + " "
	if _, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: in}, w.client); err != nil {
		t.Fatal(err)
	}
	_, err = w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: c}, w.client)
	code(t, err, problem.Unauthenticated)
	// A new code retires the earlier one; codes expire after 10 minutes.
	old, _, _ := w.svc.NewEnrolCode(w.ctx, w.owner)
	newer, _, _ := w.svc.NewEnrolCode(w.ctx, w.owner)
	_, err = w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: old}, w.client)
	code(t, err, problem.Unauthenticated)
	w.clock.Advance(10 * time.Minute)
	_, err = w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: newer}, core.ClientInfo{RemoteAddr: "192.0.2.99"})
	code(t, err, problem.Unauthenticated)
	// Codes only for existing users.
	_, _, err = w.svc.NewEnrolCode(w.ctx, core.UserID(ids.New(ids.PrefixUser)))
	code(t, err, problem.NotFound)
	if n := len(w.events(authn.EventEnrolCodeCreated)); n != 3 {
		t.Fatalf("%d enrol_code.created entries", n)
	}
	for _, e := range w.audit.Entries() {
		if strings.Contains(dump(e), strings.ReplaceAll(c, "-", "")) {
			t.Fatal("the enrol code is in the audit log")
		}
	}
}

// Register, sign-in and step-up with a virtual authenticator, and the refusals for a wrong origin, a wrong RP ID and
// missing user verification, at each ceremony.
func TestCeremonyRefusals(t *testing.T) {
	cases := []struct {
		name string
		opt  webauthntest.Options
	}{
		{"wrong origin", webauthntest.Options{Origin: "https://evil.example"}},
		{"wrong origin port", webauthntest.Options{Origin: "https://kelso.example.org:8443"}},
		{"http origin", webauthntest.Options{Origin: "http://kelso.example.org"}},
		{"wrong rp id", webauthntest.Options{RPID: "evil.example"}},
		{"parent domain rp id", webauthntest.Options{RPID: "example.org"}},
		{"missing user verification", webauthntest.Options{NoUV: true}},
		{"missing user presence", webauthntest.Options{NoUP: true}},
		{"cross origin", webauthntest.Options{CrossOrigin: true}},
		{"other challenge", webauthntest.Options{Challenge: bytes.Repeat([]byte{7}, 32)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			_, err := w.enrol(webauthntest.New(origin, rpID, webauthntest.ES256), tc.opt)
			code(t, err, problem.Unauthenticated)
			if n := len(w.events(authn.EventPasskeyRegistered)); n != 0 {
				t.Fatal("a refused registration was stored")
			}
			made := w.mustEnrol()
			_, err = w.signIn(w.key, tc.opt)
			code(t, err, problem.Unauthenticated)
			p, err := w.auth(made.Cookie)
			if err != nil {
				t.Fatal(err)
			}
			h := hashOf("github-org")
			err = w.svc.VerifyStepUp(w.ctx, p, h, w.stepUp(p, h, w.key, tc.opt))
			code(t, err, problem.StepUpRequired)
			// The honest ceremonies still work afterwards.
			if _, err := w.signIn(w.key); err != nil {
				t.Fatal(err)
			}
			if err := w.svc.VerifyStepUp(w.ctx, p, h, w.stepUp(p, h, w.key)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestEd25519Passkey(t *testing.T) {
	w := newWorld(t)
	w.key = webauthntest.New(origin, rpID, webauthntest.Ed25519)
	made := w.mustEnrol()
	if _, err := w.signIn(w.key); err != nil {
		t.Fatal(err)
	}
	k, err := w.svc.PublicKey(w.ctx, w.wsp, w.key.CredentialID)
	if err != nil || k.Alg != -8 || !bytes.Equal(k.COSEKey, w.key.COSEKey()) || k.Origin != origin || k.RPID != rpID ||
		k.User != w.owner || made.Principal.ID != core.PrincipalID(w.owner) {
		t.Fatalf("key %s %v", dump(k), err)
	}
}

func TestSignInRefusesUnknownAndForeignCredentials(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	_, err := w.signIn(webauthntest.New(origin, rpID, webauthntest.ES256))
	code(t, err, problem.Unauthenticated)
	// A user handle that isn't the credential's account (the WebAuthn user handle is the account id).
	w.key.UserHandle = []byte("acc_someoneelse")
	_, err = w.signIn(w.key)
	code(t, err, problem.Unauthenticated)
	// No user handle at all: sign-in is discoverable, so the authenticator must name the account.
	w.key.UserHandle = nil
	_, err = w.signIn(w.key)
	code(t, err, problem.Unauthenticated)
	// A challenge is single-use and of one kind.
	opts, _ := w.svc.SignInOptions(w.ctx, w.client)
	w.key.UserHandle = []byte(w.acct)
	resp, _ := w.key.Assert(opts.PublicKey)
	if _, err := w.svc.SignIn(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client); err != nil {
		t.Fatal(err)
	}
	_, err = w.svc.SignIn(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client)
	code(t, err, problem.Unauthenticated)
	// Expired ceremonies are refused.
	opts, _ = w.svc.SignInOptions(w.ctx, core.ClientInfo{RemoteAddr: "192.0.2.50"})
	resp, _ = w.key.Assert(opts.PublicKey)
	w.clock.Advance(authn.CeremonyTTL)
	_, err = w.svc.SignIn(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, core.ClientInfo{RemoteAddr: "192.0.2.50"})
	code(t, err, problem.Unauthenticated)
}

func TestSessionAbsoluteExpiryAndSignOutEverywhere(t *testing.T) {
	w := newWorld(t)
	made := w.mustEnrol()
	other, err := w.signIn(w.key)
	if err != nil {
		t.Fatal(err)
	}
	// Kept busy, the session lives up to the absolute expiry and not a moment longer.
	for w.clock.Now().Add(14 * time.Minute).Before(made.ExpiresAt) {
		w.clock.Advance(14 * time.Minute)
		if _, err := w.auth(made.Cookie); err != nil {
			t.Fatalf("expired early at %v: %v", w.clock.Now(), err)
		}
	}
	w.clock.Set(made.ExpiresAt)
	if _, err := w.auth(made.Cookie); err == nil {
		t.Fatal("a session older than 12 h works")
	}
	w2 := newWorld(t)
	a := w2.mustEnrol()
	b, _ := w2.signIn(w2.key)
	pa, _ := w2.auth(a.Cookie)
	if err := w2.svc.SignOut(w2.ctx, pa, true); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{a.Cookie, b.Cookie} {
		if _, err := w2.auth(c); err == nil {
			t.Fatal("sign out everywhere left a session")
		}
	}
	_ = other
	code(t, w2.svc.SignOut(w2.ctx, core.Principal{Workspace: w2.wsp, ID: core.PrincipalID(w2.owner)}, false), problem.InvalidInput)
}

// Step-up: needed for what widens, bound to the exact request, used once. Which routes widen is the HTTP layer's table;
// this covers the binding: a proof for another body is refused and spent, the right one passes once, and an expired one
// is refused.
func TestStepUpBoundToTheExactRequestUsedOnce(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	widen := hashOf("github-org")
	other := hashOf("github-org-2")

	code(t, w.svc.VerifyStepUp(w.ctx, p, widen, core.StepUpAssertion{}), problem.StepUpRequired)
	forOther := w.stepUp(p, other, w.key)
	code(t, w.svc.VerifyStepUp(w.ctx, p, widen, forOther), problem.StepUpRequired)
	code(t, w.svc.VerifyStepUp(w.ctx, p, other, forOther), problem.StepUpRequired) // spent by the mismatch

	ok := w.stepUp(p, widen, w.key)
	if err := w.svc.VerifyStepUp(w.ctx, p, widen, ok); err != nil {
		t.Fatal(err)
	}
	code(t, w.svc.VerifyStepUp(w.ctx, p, widen, ok), problem.StepUpRequired)

	late := w.stepUp(p, widen, w.key)
	w.clock.Advance(core.StepUpTTL)
	code(t, w.svc.VerifyStepUp(w.ctx, p, widen, late), problem.StepUpRequired)

	// Another session of the same user can't use this session's proof.
	q, _ := w.auth(w.mustSignIn().Cookie)
	stolen := w.stepUp(p, widen, w.key)
	code(t, w.svc.VerifyStepUp(w.ctx, q, widen, stolen), problem.StepUpRequired)

	ups := w.events(authn.EventStepUp)
	if len(ups) != 1 || ups[0].Kind != core.AuditAdmin || ups[0].Fields["summary"] != adoptSummary || ups[0].Fields["connection"] != adopt("").Params["connection"] {
		t.Fatalf("step_up entries: %s", dump(ups))
	}
}

// The link for an agent's login is passed on to a person who isn't watching: it lives longer, and only this one, asked for by a CLI.
func TestStepUpForAnAgentLoginFromTheCLILivesLonger(t *testing.T) {
	w := newWorld(t)
	web, _ := w.auth(w.mustEnrol().Cookie)
	cli := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(ids.New(ids.PrefixDevice)), Kind: ids.KindDevice,
		Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	cli.Chain.IDs = []core.PrincipalID{core.PrincipalID(w.owner), cli.ID}
	login := core.StepUpRequest{Workspace: testWorkspace, Method: "POST", Route: "/v1/agents/{agent}/login",
		Params: map[string]string{"agent": ids.New(ids.PrefixAgent)}, Body: json.RawMessage(`{}`)}
	for name, c := range map[string]struct {
		p    core.Principal
		req  core.StepUpRequest
		want time.Duration
	}{
		"an agent's login, from the CLI":  {cli, login, 10 * time.Minute},
		"an agent's login, from the page": {web, login, 2 * time.Minute},
		"another change, from the CLI":    {cli, adopt("x"), 2 * time.Minute},
	} {
		o, err := w.svc.StepUpOptions(w.ctx, c.p, c.req, hashReq(c.req))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		st, err := w.svc.StepUpStatus(w.ctx, c.p, o.ChallengeID)
		if err != nil || !st.ExpiresAt.Equal(w.clock.Now().Add(c.want)) {
			t.Errorf("%s: ends at %s, now is %s: %v", name, st.ExpiresAt, w.clock.Now(), err)
		}
	}
}

func (w *world) mustSignIn() core.SignedIn {
	w.t.Helper()
	s, err := w.signIn(w.key)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func TestStepUpChallengeCommitsToTheRequest(t *testing.T) {
	nonce := bytes.Repeat([]byte{1}, 32)
	exp := time.Unix(1_800_000_000, 0)
	a := authn.StepUpMessage("wss_a", hashOf("x"), nonce, exp)
	for _, b := range [][]byte{
		authn.StepUpMessage("wss_b", hashOf("x"), nonce, exp),
		authn.StepUpMessage("wss_a", hashOf("y"), nonce, exp),
		authn.StepUpMessage("wss_a", hashOf("x"), bytes.Repeat([]byte{2}, 32), exp),
		authn.StepUpMessage("wss_a", hashOf("x"), nonce, exp.Add(time.Second)),
		authn.StepUpMessage("wss_ax", hashOf("x"), nonce, exp),
	} {
		if bytes.Equal(a, b) {
			t.Fatal("challenge doesn't depend on every input")
		}
	}
}

// The challenge is nonce || MAC key version || HMAC(workspace MAC key, StepUpMessage): whoever holds the MAC key can
// check from the step_up audit entry (binder, request hash, expiry, client data) what the passkey signed.
func TestStepUpChallengeIsMACedWithTheWorkspaceKey(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	h := hashOf("github-org")
	a := w.stepUp(p, h, w.key)
	if err := w.svc.VerifyStepUp(w.ctx, p, h, a); err != nil {
		t.Fatal(err)
	}
	var cd struct{ Challenge string }
	_ = json.Unmarshal(a.ClientDataJSON, &cd)
	ch, _ := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if len(ch) != 32+4+32 {
		t.Fatalf("challenge of %d bytes", len(ch))
	}
	ups := w.events(authn.EventStepUp)
	if len(ups) != 1 {
		t.Fatal("no step_up entry")
	}
	f := ups[0].Fields
	if f["binder"] != p.WebSession || f["request_hash"] != b64(h[:]) || f["client_data_json"] != b64(a.ClientDataJSON) ||
		f["signature"] != b64(a.Signature) || f["authenticator_data"] != b64(a.AuthenticatorData) {
		t.Fatalf("step_up entry %s", dump(f))
	}
	exp := f["expires_at"].(time.Time)
	mac, k, err := w.keys.MAC(w.ctx, w.wsp, "kelso-step-up-v1", authn.StepUpMessage(p.WebSession, h, ch[:32], exp))
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(ch[32:36]) != k.Version || !bytes.Equal(ch[36:], mac) {
		t.Fatal("the challenge is not the workspace MAC of the step-up message")
	}
}

// The name typed with the first enrol code is the person's name from then on; a recovery changes none.
func TestEnrolKeepsTheTypedName(t *testing.T) {
	w := newWorld(t)
	stored := func() string {
		var n string
		if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			u, err := q.GetUser(w.ctx, string(w.wsp), string(w.owner))
			n = u.DisplayName
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	begin := func(name string) {
		if _, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: w.code(), DisplayName: name}, w.client); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error { // init leaves the owner without one
		_, err := q.TeamSetDisplayName(w.ctx, "", w.clock.Now(), string(w.wsp), string(w.owner))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	begin("  ")
	if n := stored(); n != "" {
		t.Fatalf("stored %q for a blank name", n)
	}
	_, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: w.code(), DisplayName: strings.Repeat("é", 65)}, w.client)
	code(t, err, problem.InvalidInput)
	begin(" Ada Lovelace ")
	if n := stored(); n != "Ada Lovelace" {
		t.Fatalf("stored %q", n)
	}
	begin("Someone Else")
	if n := stored(); n != "Ada Lovelace" {
		t.Fatalf("a later enrol code renamed the person to %q", n)
	}
	ev := w.events(audit.EventUserRoleChanged)
	if len(ev) != 1 || ev[0].Fields["user"] != string(w.owner) || ev[0].Fields["display_name"] != "Ada Lovelace" || ev[0].Fields["previous_display_name"] != "" {
		t.Fatalf("user.role_changed = %+v", ev)
	}
	if _, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: "ABCD-EFGH", DisplayName: "Mallory"}, w.client); err == nil || stored() != "Ada Lovelace" {
		t.Fatalf("a wrong code: %v, name %q", err, stored())
	}
}

func TestStepUpOnlyWithTheUsersOwnPasskey(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	// A second user with a passkey of their own.
	bob, _ := w.member("bob")
	bobKey := webauthntest.New(origin, rpID, webauthntest.ES256)
	c, _, _ := w.svc.NewEnrolCode(w.ctx, bob)
	opts, _ := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: c}, w.client)
	resp, _ := bobKey.Register(opts.PublicKey)
	bs, err := w.svc.EnrolComplete(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client)
	if err != nil {
		t.Fatal(err)
	}
	if bs.Principal.ID != core.PrincipalID(bob) || len(bs.Principal.Roles) != 0 || bs.Principal.HasScope(core.ScopeAdminPolicy) {
		t.Fatalf("bob: %s", dump(bs.Principal))
	}
	h := hashOf("r")
	code(t, w.svc.VerifyStepUp(w.ctx, p, h, w.stepUp(p, h, bobKey)), problem.StepUpRequired)
	// The owner's passkey is not Bob's either.
	bp, _ := w.auth(bs.Cookie)
	code(t, w.svc.VerifyStepUp(w.ctx, bp, h, w.stepUp(bp, h, w.key)), problem.StepUpRequired)
	if err := w.svc.VerifyStepUp(w.ctx, bp, h, w.stepUp(bp, h, bobKey)); err != nil {
		t.Fatal(err)
	}
}

// Exactly one of many concurrent uses of one proof succeeds (run with -race).
func TestStepUpConcurrentUseOnce(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	h := hashOf("r")
	a := w.stepUp(p, h, w.key)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 8 {
		wg.Go(func() {
			if w.svc.VerifyStepUp(w.ctx, p, h, a) == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d uses of one proof succeeded", ok)
	}
}

func TestStepUpForTokenPrincipals(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	dev := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(ids.New(ids.PrefixDevice)), Kind: ids.KindDevice,
		Family: core.FamilyID(ids.New(ids.PrefixFamily)), Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(w.owner)}}}
	dev.Chain.IDs = append(dev.Chain.IDs, dev.ID)
	h := hashOf("r")
	if err := w.svc.VerifyStepUp(w.ctx, dev, h, w.stepUp(dev, h, w.key)); err != nil {
		t.Fatal(err)
	}
	// Another family of the same device can't use it.
	a := w.stepUp(dev, h, w.key)
	other := dev
	other.Family = core.FamilyID(ids.New(ids.PrefixFamily))
	code(t, w.svc.VerifyStepUp(w.ctx, other, h, a), problem.StepUpRequired)
	// The user's own top-level token from the code flow (kelso login --admin) steps up too, bound to its family; a
	// standard or bearer user token can't, nor a top family minted for another client.
	top := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(w.owner), Kind: ids.KindUser, Level: core.LevelTop, DPoP: true,
		ClientID: authn.CLIClientID, Family: core.FamilyID(ids.New(ids.PrefixFamily)), Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(w.owner)}}}
	if err := w.svc.VerifyStepUp(w.ctx, top, h, w.stepUp(top, h, w.key)); err != nil {
		t.Fatal(err)
	}
	stdUser, bearerTop, otherClient := top, top, top
	stdUser.Level, bearerTop.DPoP, otherClient.ClientID = core.LevelStandard, false, "some-mcp-client"
	for _, p := range []core.Principal{stdUser, bearerTop, otherClient} {
		_, err := w.svc.StepUpOptions(w.ctx, p, adopt("x"), hashOf("x"))
		code(t, err, problem.InsufficientScope)
	}
	// A chain not rooted at a user can't step up at all, and neither can an agent or app acting for the user:
	// only the user's own web session or CLI device opens a step-up.
	app := core.Principal{Workspace: w.wsp, ID: "app_x", Family: "fam_x", Chain: core.Chain{IDs: []core.PrincipalID{"app_x"}}}
	agent := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(ids.New(ids.PrefixAgent)), Kind: ids.KindAgent, Family: dev.Family}
	agent.Chain.IDs = []core.PrincipalID{core.PrincipalID(w.owner), dev.ID, agent.ID}
	userApp := core.Principal{Workspace: w.wsp, ID: "app_y", Family: "fam_y", Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(w.owner), "app_y"}}}
	browserAgent := agent
	browserAgent.WebSession, browserAgent.Family = "wss_x", ""
	for _, p := range []core.Principal{app, agent, userApp, browserAgent} {
		_, err := w.svc.StepUpOptions(w.ctx, p, adopt("x"), hashOf("x"))
		code(t, err, problem.InsufficientScope)
		code(t, w.svc.VerifyStepUp(w.ctx, p, h, a), problem.InsufficientScope)
	}
	// The hash must be the request's; a route without a step-up, or a bad request, is refused.
	_, err := w.svc.StepUpOptions(w.ctx, dev, adopt("x"), hashOf("y"))
	code(t, err, problem.InvalidInput)
	ws := testWorkspace
	for _, req := range []core.StepUpRequest{
		{Workspace: ws, Method: "GET", Route: "/v1/me"},
		{Workspace: ws, Method: "POST", Route: "/v1/admin/connections/{connection}/adopt"}, // path parameter missing
		{Workspace: ws, Method: "TRACE", Route: "/v1/admin/connections/{connection}/adopt", Params: map[string]string{"connection": "con_x"}},
		{Workspace: ws, Method: "POST", Route: "/v1/admin/connections/{connection}/adopt", Params: map[string]string{"connection": "con_x"},
			Body: json.RawMessage(`{"label":"a","label":"b"}`)}, // duplicate names
	} {
		_, err := w.svc.StepUpOptions(w.ctx, dev, req, [32]byte{})
		code(t, err, problem.InvalidInput)
	}
	// A body with a key its route doesn't take, spelled otherwise or unknown, is refused though its hash is right:
	// encoding/json would fold "Label" or "ſcope" into the field the statement doesn't show.
	for _, body := range []string{`{"label":"a","Label":"b","scope":"shared"}`, `{"label":"a","ſcope":"personal"}`,
		`{"label":"a","scope":"shared","extra":1}`} {
		req := adopt("x")
		req.Body = json.RawMessage(body)
		_, err := w.svc.StepUpOptions(w.ctx, dev, req, hashReq(req))
		if !strings.Contains(fmt.Sprint(err), "spelled exactly") {
			t.Fatalf("%s: %v", body, err)
		}
	}
	// A request for another workspace (or none) is refused: the hash binds the workspace.
	foreign := adopt("x")
	for _, o := range []string{"wsp_other", ""} {
		foreign.Workspace = o
		_, err = w.svc.StepUpOptions(w.ctx, dev, foreign, [32]byte{})
		code(t, err, problem.WorkspaceMismatch)
	}
}

func TestStepUpHandOff(t *testing.T) {
	w := newWorld(t)
	browser, _ := w.auth(w.mustEnrol().Cookie)
	cli := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(ids.New(ids.PrefixDevice)), Kind: ids.KindDevice,
		Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	cli.Chain.IDs = []core.PrincipalID{core.PrincipalID(w.owner), cli.ID}
	h := hashOf("github-org")
	opts, err := w.svc.StepUpOptions(w.ctx, cli, adopt("github-org"), h)
	if err != nil {
		t.Fatal(err)
	}
	id := opts.ChallengeID
	st, err := w.svc.StepUpStatus(w.ctx, cli, id)
	if err != nil || st.Status != core.StepUpPending || st.Summary != adoptSummary || st.Assertion != nil {
		t.Fatalf("status %s %v", dump(st), err)
	}
	// Only the creator polls; only a web session of the same user hands off.
	for _, p := range []core.Principal{browser, {Workspace: w.wsp, ID: cli.ID, Family: "fam_other", Chain: cli.Chain}} {
		_, err := w.svc.StepUpStatus(w.ctx, p, id)
		code(t, err, problem.NotFound)
	}
	_, err = w.svc.StepUpHandOff(w.ctx, cli, id)
	code(t, err, problem.NotFound)
	ho, err := w.svc.StepUpHandOff(w.ctx, browser, id)
	if err != nil || ho.Summary != adoptSummary || ho.RequestHash != h || ho.Options.ChallengeID != id ||
		ho.RequestedBy != (core.StepUpRequester{Principal: cli.ID, Kind: ids.KindDevice, Via: "cli"}) {
		t.Fatalf("hand-off %s %v", dump(ho), err)
	}
	// The page gets the bound request and can recompute the hash itself.
	if rh, err := authn.StepUpRequestHash(ho.Request); err != nil || rh != h || ho.Request.Params["connection"] == "" {
		t.Fatalf("hand-off request %s %v", dump(ho.Request), err)
	}
	ra, _ := w.key.AssertRaw(ho.Options.PublicKey)
	a := core.StepUpAssertion{ChallengeID: id, CredentialID: ra.CredentialID, AuthenticatorData: ra.AuthenticatorData,
		ClientDataJSON: ra.ClientDataJSON, Signature: ra.Signature}
	// A forged deposit is refused and leaves the step-up pending.
	bad := a
	bad.Signature = bytes.Clone(a.Signature)
	bad.Signature[8] ^= 1
	code(t, w.svc.CompleteStepUpHandOff(w.ctx, browser, bad, w.client), problem.Unauthenticated)
	if err := w.svc.CompleteStepUpHandOff(w.ctx, browser, a, w.client); err != nil {
		t.Fatal(err)
	}
	code(t, w.svc.CompleteStepUpHandOff(w.ctx, browser, a, w.client), problem.NotFound) // once
	st, _ = w.svc.StepUpStatus(w.ctx, cli, id)
	if st.Status != core.StepUpCompleted || st.Assertion == nil || !bytes.Equal(st.Assertion.Signature, a.Signature) {
		t.Fatalf("status %s", dump(st))
	}
	// The browser's session can't use it; the CLI's bound request can, once.
	code(t, w.svc.VerifyStepUp(w.ctx, browser, h, *st.Assertion), problem.StepUpRequired)
	st, _ = w.svc.StepUpStatus(w.ctx, cli, id)
	if st.Status != core.StepUpCompleted {
		t.Fatalf("another principal's attempt left it %s", st.Status)
	}
	if err := w.svc.VerifyStepUp(w.ctx, cli, h, *st.Assertion); err != nil {
		t.Fatal(err)
	}

	// Again, used by the right principal.
	opts, _ = w.svc.StepUpOptions(w.ctx, cli, adopt("github-org"), h)
	ho, _ = w.svc.StepUpHandOff(w.ctx, browser, opts.ChallengeID)
	ra, _ = w.key.AssertRaw(ho.Options.PublicKey)
	a = core.StepUpAssertion{ChallengeID: opts.ChallengeID, CredentialID: ra.CredentialID, AuthenticatorData: ra.AuthenticatorData,
		ClientDataJSON: ra.ClientDataJSON, Signature: ra.Signature}
	if err := w.svc.CompleteStepUpHandOff(w.ctx, browser, a, w.client); err != nil {
		t.Fatal(err)
	}
	st, _ = w.svc.StepUpStatus(w.ctx, cli, opts.ChallengeID)
	code(t, w.svc.VerifyStepUp(w.ctx, cli, hashOf("another request"), *st.Assertion), problem.StepUpRequired)
	opts, _ = w.svc.StepUpOptions(w.ctx, cli, adopt("github-org"), h)
	ho, _ = w.svc.StepUpHandOff(w.ctx, browser, opts.ChallengeID)
	ra, _ = w.key.AssertRaw(ho.Options.PublicKey)
	a = core.StepUpAssertion{ChallengeID: opts.ChallengeID, CredentialID: ra.CredentialID, AuthenticatorData: ra.AuthenticatorData,
		ClientDataJSON: ra.ClientDataJSON, Signature: ra.Signature}
	_ = w.svc.CompleteStepUpHandOff(w.ctx, browser, a, w.client)
	st, _ = w.svc.StepUpStatus(w.ctx, cli, opts.ChallengeID)
	if err := w.svc.VerifyStepUp(w.ctx, cli, h, *st.Assertion); err != nil {
		t.Fatal(err)
	}
	if st, _ = w.svc.StepUpStatus(w.ctx, cli, opts.ChallengeID); st.Status != core.StepUpConsumed {
		t.Fatalf("status %s", st.Status)
	}
	// Expiry: a pending step-up can't be completed after 120 s.
	opts, _ = w.svc.StepUpOptions(w.ctx, cli, adopt("github-org"), h)
	ho, _ = w.svc.StepUpHandOff(w.ctx, browser, opts.ChallengeID)
	w.clock.Advance(core.StepUpTTL)
	if st, _ = w.svc.StepUpStatus(w.ctx, cli, opts.ChallengeID); st.Status != core.StepUpExpired {
		t.Fatalf("status %s", st.Status)
	}
	_, err = w.svc.StepUpHandOff(w.ctx, browser, opts.ChallengeID)
	code(t, err, problem.NotFound)
}

// A pending hand-off denied in the browser ends (05 Confirmations): only a web session of the same user denies it,
// once; the creator's poll answers step_up_denied, it can't be confirmed or used afterwards, and the denial is a
// stepup.denied audit entry.
func TestStepUpHandOffDenied(t *testing.T) {
	w := newWorld(t)
	browser, _ := w.auth(w.mustEnrol().Cookie)
	cli := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(ids.New(ids.PrefixDevice)), Kind: ids.KindDevice,
		Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	cli.Chain.IDs = []core.PrincipalID{core.PrincipalID(w.owner), cli.ID}
	h := hashOf("deny-me")
	opts, err := w.svc.StepUpOptions(w.ctx, cli, adopt("deny-me"), h)
	if err != nil {
		t.Fatal(err)
	}
	id := opts.ChallengeID
	ho, err := w.svc.StepUpHandOff(w.ctx, browser, id)
	if err != nil {
		t.Fatal(err)
	}
	// The CLI can't deny its own step-up, nor can another session of another kind.
	code(t, w.svc.DenyStepUpHandOff(w.ctx, cli, id, w.client), problem.NotFound)
	code(t, w.svc.DenyStepUpHandOff(w.ctx, browser, "cch_unknown", w.client), problem.NotFound)
	if len(w.events(authn.EventStepUpDenied)) != 0 {
		t.Fatal("a refused denial was logged")
	}
	if err := w.svc.DenyStepUpHandOff(w.ctx, browser, id, w.client); err != nil {
		t.Fatal(err)
	}
	code(t, w.svc.DenyStepUpHandOff(w.ctx, browser, id, w.client), problem.NotFound) // once
	_, err = w.svc.StepUpStatus(w.ctx, cli, id)
	code(t, err, problem.StepUpDenied)
	// Another principal still can't tell it exists.
	_, err = w.svc.StepUpStatus(w.ctx, browser, id)
	code(t, err, problem.NotFound)
	_, err = w.svc.StepUpHandOff(w.ctx, browser, id)
	code(t, err, problem.NotFound)
	// An assertion made before the denial can't be deposited or used.
	ra, _ := w.key.AssertRaw(ho.Options.PublicKey)
	a := core.StepUpAssertion{ChallengeID: id, CredentialID: ra.CredentialID, AuthenticatorData: ra.AuthenticatorData,
		ClientDataJSON: ra.ClientDataJSON, Signature: ra.Signature}
	code(t, w.svc.CompleteStepUpHandOff(w.ctx, browser, a, w.client), problem.NotFound)
	code(t, w.svc.VerifyStepUp(w.ctx, cli, h, a), problem.StepUpDenied)
	ev := w.events(authn.EventStepUpDenied)
	if len(ev) != 1 || ev[0].Fields["challenge_id"] != id || ev[0].Fields["user"] != string(w.owner) ||
		ev[0].Fields["requested_by"] != string(cli.ID) || ev[0].Fields["via"] != "cli" || ev[0].Fields["summary"] != ho.Summary ||
		ev[0].Fields["request_hash"] != b64(h[:]) || ev[0].Fields["connection"] != adopt("").Params["connection"] {
		t.Fatalf("audit %s", dump(ev))
	}
	if len(w.events(authn.EventStepUp)) != 0 {
		t.Fatal("a denied step-up was logged as used")
	}

	// A confirmed hand-off is no longer pending: it can't be denied, and the CLI uses it.
	opts, _ = w.svc.StepUpOptions(w.ctx, cli, adopt("deny-me"), h)
	ho, _ = w.svc.StepUpHandOff(w.ctx, browser, opts.ChallengeID)
	ra, _ = w.key.AssertRaw(ho.Options.PublicKey)
	a = core.StepUpAssertion{ChallengeID: opts.ChallengeID, CredentialID: ra.CredentialID, AuthenticatorData: ra.AuthenticatorData,
		ClientDataJSON: ra.ClientDataJSON, Signature: ra.Signature}
	if err := w.svc.CompleteStepUpHandOff(w.ctx, browser, a, w.client); err != nil {
		t.Fatal(err)
	}
	code(t, w.svc.DenyStepUpHandOff(w.ctx, browser, opts.ChallengeID, w.client), problem.NotFound)
	if err := w.svc.VerifyStepUp(w.ctx, cli, h, a); err != nil {
		t.Fatal(err)
	}
	if st, _ := w.svc.StepUpStatus(w.ctx, cli, opts.ChallengeID); st.Status != core.StepUpConsumed {
		t.Fatalf("status %s", st.Status)
	}
	// An expired one can't be denied either.
	opts, _ = w.svc.StepUpOptions(w.ctx, cli, adopt("deny-me"), h)
	w.clock.Advance(core.StepUpTTL)
	code(t, w.svc.DenyStepUpHandOff(w.ctx, browser, opts.ChallengeID, w.client), problem.NotFound)
}

func TestStepUpHandOffRateLimited(t *testing.T) {
	w := newWorld(t)
	browser, _ := w.auth(w.mustEnrol().Cookie)
	opts, _ := w.svc.StepUpOptions(w.ctx, browser, adopt("r"), hashOf("r"))
	bad := core.StepUpAssertion{ChallengeID: opts.ChallengeID, CredentialID: w.key.CredentialID,
		AuthenticatorData: bytes.Repeat([]byte{1}, 37), ClientDataJSON: []byte("{}"), Signature: []byte{1}}
	var last error
	for i := range 7 {
		last = w.svc.CompleteStepUpHandOff(w.ctx, browser, bad, core.ClientInfo{RemoteAddr: "198.51.100." + string(rune('1'+i))})
	}
	code(t, last, problem.RateLimited)
}

// A person's passkeys are theirs to see: an app and an agent, which act for them, aren't told the names, nor what is there.
func TestOnlyThePersonSeesTheirPasskeys(t *testing.T) {
	w := newWorld(t)
	web, _ := w.auth(w.mustEnrol().Cookie)
	user, dev, agt := web.ID, core.PrincipalID(ids.New(ids.PrefixDevice)), core.PrincipalID(ids.New(ids.PrefixAgent))
	as := func(kind ids.PrincipalKind, app string, chain ...core.PrincipalID) core.Principal {
		return core.Principal{Workspace: web.Workspace, ID: chain[len(chain)-1], Kind: kind, App: app,
			Family: core.FamilyID(ids.New(ids.PrefixFamily)), Chain: core.Chain{IDs: chain}}
	}
	for who, p := range map[string]core.Principal{"web": web, "device": as(ids.KindDevice, "", user, dev)} {
		if pks, err := w.svc.ListPasskeys(w.ctx, p); err != nil || len(pks) != 1 {
			t.Errorf("%s: %s %v", who, dump(pks), err)
		}
	}
	for who, p := range map[string]core.Principal{"app": as(ids.KindUser, "app_x", user), "agent": as(ids.KindAgent, "", user, agt),
		"an app's agent": as(ids.KindAgent, "app_x", user, agt)} {
		if pks, err := w.svc.ListPasskeys(w.ctx, p); kelso.CodeOf(err) != problem.InsufficientScope || len(pks) != 0 {
			t.Errorf("%s: %s %v", who, dump(pks), err)
		}
	}
}

func TestPasskeysAddListRemove(t *testing.T) {
	w := newWorld(t)
	made := w.mustEnrol()
	p, _ := w.auth(made.Cookie)
	pks, err := w.svc.ListPasskeys(w.ctx, p)
	if err != nil || len(pks) != 1 || pks[0].Name != "mac" {
		t.Fatalf("passkeys %s %v", dump(pks), err)
	}
	code(t, w.svc.RemovePasskey(w.ctx, p, pks[0].ID, w.ownStepUp(p, removeReq(pks[0].ID))), problem.Conflict) // the last one stays

	phone := webauthntest.New(origin, rpID, webauthntest.Ed25519)
	opts, err := w.svc.AddPasskeyOptions(w.ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(opts.PublicKey), b64(w.key.CredentialID)) {
		t.Fatal("the existing passkey is not excluded")
	}
	resp, _ := phone.Register(opts.PublicKey)
	add := core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "phone", Credential: resp}
	// Without a step-up, or with one for another request, nothing is added and the ceremony stays usable.
	_, err = w.svc.AddPasskey(w.ctx, p, add, core.StepUp{})
	code(t, err, problem.StepUpRequired)
	renamed := add
	renamed.Name = "laptop"
	_, err = w.svc.AddPasskey(w.ctx, p, add, w.ownStepUp(p, addReq(renamed)))
	code(t, err, problem.StepUpRequired)
	_, err = w.svc.AddPasskey(w.ctx, p, add, w.ownStepUp(p, removeReq(pks[0].ID)))
	code(t, err, problem.StepUpRequired)
	added, err := w.svc.AddPasskey(w.ctx, p, add, w.ownStepUp(p, addReq(add)))
	if err != nil || added.Name != "phone" {
		t.Fatalf("add %s %v", dump(added), err)
	}
	// The same ceremony again, or another session's ceremony, is refused.
	again := core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}
	_, err = w.svc.AddPasskey(w.ctx, p, again, w.ownStepUp(p, addReq(again)))
	code(t, err, problem.Unauthenticated)
	q, _ := w.auth(w.mustSignIn().Cookie)
	opts, _ = w.svc.AddPasskeyOptions(w.ctx, q)
	resp, _ = webauthntest.New(origin, rpID, webauthntest.ES256).Register(opts.PublicKey)
	other := core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}
	_, err = w.svc.AddPasskey(w.ctx, p, other, w.ownStepUp(p, addReq(other)))
	code(t, err, problem.Unauthenticated)

	phoneSession, err := w.signIn(phone)
	if err != nil {
		t.Fatal(err)
	}
	code(t, w.svc.RemovePasskey(w.ctx, p, added.ID, core.StepUp{}), problem.StepUpRequired)
	code(t, w.svc.RemovePasskey(w.ctx, p, added.ID, w.ownStepUp(p, removeReq(pks[0].ID))), problem.StepUpRequired)
	if err := w.svc.RemovePasskey(w.ctx, p, added.ID, w.ownStepUp(p, removeReq(added.ID))); err != nil {
		t.Fatal(err)
	}
	if _, err := w.auth(phoneSession.Cookie); err == nil {
		t.Fatal("a session of a removed passkey still works")
	}
	if _, err := w.auth(made.Cookie); err != nil {
		t.Fatalf("the other passkey's session ended: %v", err)
	}
	_, err = w.signIn(phone)
	code(t, err, problem.Unauthenticated)
	_, err = w.svc.PublicKey(w.ctx, w.wsp, phone.CredentialID)
	code(t, err, problem.NotFound)
	code(t, w.svc.RemovePasskey(w.ctx, p, added.ID, w.ownStepUp(p, removeReq(added.ID))), problem.NotFound)
	// A token principal can't register passkeys (no browser session).
	tok := p
	tok.WebSession, tok.Family = "", "fam_x"
	_, err = w.svc.AddPasskeyOptions(w.ctx, tok)
	code(t, err, problem.Unauthenticated)
	if len(w.events(authn.EventPasskeyRegistered)) != 2 || len(w.events(authn.EventPasskeyRemoved)) != 1 {
		t.Fatalf("audit %s", dump(w.audit.Entries()))
	}
}

func TestRecoveryReplacesPasskeys(t *testing.T) {
	w := newWorld(t)
	old := w.mustEnrol()
	lost := w.key
	// Recovery with a new authenticator: the old passkey and its sessions stop working.
	w.key = webauthntest.New(origin, rpID, webauthntest.ES256)
	if _, err := w.enrol(w.key); err != nil {
		t.Fatal(err)
	}
	if _, err := w.auth(old.Cookie); err == nil {
		t.Fatal("an old session survived recovery")
	}
	_, err := w.signIn(lost)
	code(t, err, problem.Unauthenticated)
	if rec := w.events(audit.EventAccountRecovered); len(rec) != 1 || rec[0].Fields["user"] != string(w.owner) {
		t.Fatalf("account.recovered entries %s", dump(rec))
	}
	// A removed credential is never revived, not even by its owner: its pk_ id keeps naming the old key.
	pkBefore := w.events(authn.EventPasskeyRegistered)[0].Fields["passkey"]
	lost.Counter = 0
	_, err = w.enrol(lost)
	code(t, err, problem.Conflict)
	_, err = w.signIn(lost)
	code(t, err, problem.Unauthenticated)
	// The same authenticator with a new credential (what real authenticators make) gets a new pk_ id.
	lost.CredentialID = bytes.Repeat([]byte{7}, 16)
	if _, err := w.enrol(lost); err != nil {
		t.Fatal(err)
	}
	regs := w.events(authn.EventPasskeyRegistered)
	if last := regs[len(regs)-1].Fields["passkey"]; last == pkBefore {
		t.Fatal("a new credential reused a passkey id")
	}
	if _, err := w.signIn(lost); err != nil {
		t.Fatal(err)
	}
}

func TestFailedAttemptsAreRateLimited(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	for range 5 {
		_, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: "AAAA-AAAA"}, w.client)
		code(t, err, problem.Unauthenticated)
	}
	_, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: w.code()}, w.client)
	code(t, err, problem.RateLimited)
	_, err = w.svc.SignInOptions(w.ctx, w.client)
	code(t, err, problem.RateLimited)
	// Another address is not affected; a minute later the first one isn't either.
	if _, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: w.code()}, core.ClientInfo{RemoteAddr: "203.0.113.1"}); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(time.Minute)
	if _, err := w.signIn(w.key); err != nil {
		t.Fatal(err)
	}
	if n := len(w.events(authn.EventAssertionFailed)); n != 5 {
		t.Fatalf("%d failure entries, want 5 (rate-capped)", n)
	}
}

// A refused ceremony is logged also when the client hung up before the entry was written.
func TestFailureIsLoggedWhenTheClientIsGone(t *testing.T) {
	w := newWorld(t)
	ctx, leave := context.WithCancel(w.ctx)
	leave()
	code(t, w.svc.Failed(ctx, core.ClientInfo{RemoteAddr: "203.0.113.1"}, "challenge"), problem.Unauthenticated)
	if n := len(w.events(authn.EventAssertionFailed)); n != 1 {
		t.Fatalf("%d failure entries", n)
	}
}

func TestBrowserRequestChecks(t *testing.T) {
	w := newWorld(t)
	c := w.mustEnrol().Cookie
	ok := func(r *http.Request) {
		t.Helper()
		if _, err := w.svc.Authenticate(w.ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(r *http.Request, want problem.Code) {
		t.Helper()
		_, err := w.svc.Authenticate(w.ctx, r)
		code(t, err, want)
	}
	ok(request(http.MethodGet, "/v1/me", c))
	r := request(http.MethodPost, "/v1/auth/sign-out", c)
	ok(r)
	r = request(http.MethodGet, "/v1/me", c)
	r.Host = "rebound.example"
	refused(r, problem.Unauthenticated)
	r = request(http.MethodPost, "/v1/auth/sign-out", c)
	r.Header.Del("Origin")
	refused(r, problem.Unauthenticated)
	r = request(http.MethodPost, "/v1/auth/sign-out", c)
	r.Header.Set("Origin", "https://evil.example")
	refused(r, problem.Unauthenticated)
	r = request(http.MethodPost, "/v1/auth/sign-out", c)
	r.Body, r.ContentLength = http.NoBody, 2
	r.Header.Set("Content-Type", "application/json")
	// An unbound session's request with a body carries Kelso-Request: 1.
	refused(r, problem.Unauthenticated)
	r.Header.Set(authn.RequestHeader, "0")
	refused(r, problem.Unauthenticated)
	r.Header.Set(authn.RequestHeader, "1")
	r.Header.Set("Content-Type", "text/plain")
	refused(r, problem.InvalidInput)
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	ok(r)
	r = request(http.MethodGet, "/v1/me", c)
	r.Header.Add("Cookie", core.WebSessionCookie+"="+"x")
	refused(r, problem.Unauthenticated)
	refused(request(http.MethodGet, "/v1/me", "not-a-session"), problem.Unauthenticated)
}

func TestDPoPBoundSession(t *testing.T) {
	w := newWorld(t)
	svc, err := authn.New(w.config(false))
	if err != nil {
		t.Fatal(err)
	}
	w.svc = svc
	// Without a proof, no session starts; a proof for another URL (the caller can't choose htu) is refused too.
	_, err = w.enrol(w.key)
	code(t, err, problem.InvalidDPoP)
	w.client.DPoP = proof("jkt-a", "0", "POST", "https://attacker.example/v1/auth/enrol")
	_, err = w.enrol(w.key)
	code(t, err, problem.InvalidDPoP)
	w.client.DPoP = proof("jkt-a", "1", "POST", origin+"/v1/auth/enrol")
	made, err := w.enrol(w.key)
	if err != nil {
		t.Fatal(err)
	}
	if !made.Principal.DPoP {
		t.Fatal("session not bound")
	}
	r := request(http.MethodGet, "/v1/me", made.Cookie)
	_, err = w.svc.Authenticate(w.ctx, r)
	code(t, err, problem.InvalidDPoP)
	r.Header.Set("DPoP", proof("jkt-b", "2", "GET", origin+"/v1/me"))
	_, err = w.svc.Authenticate(w.ctx, r)
	code(t, err, problem.InvalidDPoP)
	r.Header.Set("DPoP", proof("jkt-a", "3", "GET", origin+"/v1/me"))
	p, err := w.svc.Authenticate(w.ctx, r)
	if err != nil || !p.DPoP {
		t.Fatalf("%v %v", p.DPoP, err)
	}
	_, err = w.svc.Authenticate(w.ctx, r) // the same proof again
	code(t, err, problem.InvalidDPoP)
	// A bad proof at sign-in refuses the sign-in.
	w.client.DPoP = "garbage"
	_, err = w.signIn(w.key)
	code(t, err, problem.InvalidDPoP)
	w.client.DPoP = proof("jkt-c", "4", "POST", origin+"/v1/auth/sign-in")
	if s, err := w.signIn(w.key); err != nil || !s.Principal.DPoP {
		t.Fatalf("sign-in with a proof: %v", err)
	}
	// A configuration that requires binding refuses an unbound session made earlier.
	w.svc, _ = authn.New(w.config(true))
	w.client.DPoP = ""
	unbound := w.mustSignIn()
	w.svc = svc
	_, err = w.auth(unbound.Cookie)
	code(t, err, problem.InvalidDPoP)
	// Without a verifier, binding can't be required.
	cfg := w.config(false)
	cfg.DPoP = nil
	if _, err := authn.New(cfg); err == nil {
		t.Fatal("required binding without a verifier")
	}
}

func TestTokenRequests(t *testing.T) {
	w := newWorld(t)
	made := w.mustEnrol()
	// Only web sessions are this service's; the HTTP surfaces verify access tokens themselves. A request with an
	// Authorization header is never signed in by the cookie next to it.
	for _, h := range []string{"DPoP tok-1", "Bearer tok-1", "Basic dG9rLTE=", "DPoP"} {
		r := httptest(http.MethodGet, "/v1/me", h)
		_, err := w.svc.Authenticate(w.ctx, r)
		code(t, err, problem.Unauthenticated)
		r.Header.Add("Cookie", core.WebSessionCookie+"="+made.Cookie)
		_, err = w.svc.Authenticate(w.ctx, r)
		code(t, err, problem.Unauthenticated)
	}
}

func httptest(method, path, authz string) *http.Request {
	r := request(method, path, "")
	r.Header.Set("Authorization", authz)
	return r
}

func TestPublicKeyForApprovals(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	k, err := w.svc.PublicKey(w.ctx, w.wsp, w.key.CredentialID)
	if err != nil || k.Alg != -7 || k.User != w.owner || k.ID == "" || k.Removed {
		t.Fatalf("%s %v", dump(k), err)
	}
	_, err = w.svc.PublicKey(w.ctx, "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", w.key.CredentialID)
	code(t, err, problem.NotFound)
	_, err = w.svc.PublicKey(w.ctx, w.wsp, []byte("unknown"))
	code(t, err, problem.NotFound)
}

func TestSecretsStayOutOfAuditAndErrors(t *testing.T) {
	w := newWorld(t)
	c := w.code()
	opts, _ := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: c}, w.client)
	resp, _ := w.key.Register(opts.PublicKey)
	made, err := w.svc.EnrolComplete(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := w.auth(made.Cookie)
	h := hashOf("r")
	bad := w.stepUp(p, h, w.key, webauthntest.Options{Origin: "https://evil.example"})
	err = w.svc.VerifyStepUp(w.ctx, p, h, bad)
	all := dump(w.audit.Entries()) + err.Error()
	for _, secret := range []string{made.Cookie, strings.ReplaceAll(c, "-", ""), b64(bad.ClientDataJSON), "evil.example"} {
		if strings.Contains(all, secret) {
			t.Fatalf("%q leaked into the audit log or an error", secret)
		}
	}
}

// adoptSummary is the gateway-written summary of adopt("github-org").
const adoptSummary = `Adopt connection "con_aaaaaaaaaaaaaaaaaaaaaaaaaa" (label: "github-org", scope: "shared", shortcut: "approve-writes")`

// addReq is the request POST /v1/me/passkeys with resp as its body.
func addReq(resp core.WebAuthnResponse) core.StepUpRequest {
	body, _ := json.Marshal(resp)
	return core.StepUpRequest{Workspace: testWorkspace, Method: http.MethodPost, Route: "/v1/me/passkeys", Body: body}
}

// removeReq is the request DELETE /v1/me/passkeys/{id}.
func removeReq(id core.PasskeyID) core.StepUpRequest {
	return core.StepUpRequest{Workspace: testWorkspace, Method: http.MethodDelete, Route: "/v1/me/passkeys/{passkey}", Params: map[string]string{"passkey": string(id)}}
}

// ownStepUp is a step-up of req made by p with the world's key.
func (w *world) ownStepUp(p core.Principal, req core.StepUpRequest) core.StepUp {
	w.t.Helper()
	return core.StepUp{Request: req, Assertion: w.stepUp(p, hashReq(req), w.key)}
}

// A synced passkey (BE, BS) is stored with its flags; an assertion whose backup eligibility changed is refused,
// and a backup state without eligibility never registers.
func TestBackupFlags(t *testing.T) {
	w := newWorld(t)
	w.key.BackupEligible, w.key.BackupState = true, true
	w.mustEnrol()
	no, yes := false, true
	var pk identitydb.AccountPasskey
	read := func() {
		_ = w.idn.WithIdentity(w.ctx, func(q *identitydb.Queries) error {
			var err error
			pk, err = q.GetAccountPasskeyByCredential(w.ctx, w.key.CredentialID)
			return err
		})
	}
	read()
	if !pk.BackupEligible || !pk.BackupState {
		t.Fatalf("stored flags %v %v", pk.BackupEligible, pk.BackupState)
	}
	if _, err := w.signIn(w.key, webauthntest.Options{BS: &no}); err != nil {
		t.Fatal(err)
	}
	if read(); pk.BackupState {
		t.Fatal("backup state not updated")
	}
	_, err := w.signIn(w.key, webauthntest.Options{BE: &no, BS: &no})
	code(t, err, problem.Unauthenticated)
	if f := w.events(authn.EventAssertionFailed); len(f) == 0 || f[len(f)-1].Fields["reason"] != "backup" {
		t.Fatalf("failure entry %s", dump(f))
	}
	other := webauthntest.New(origin, rpID, webauthntest.ES256)
	_, err = w.enrol(other, webauthntest.Options{BS: &yes})
	code(t, err, problem.Unauthenticated)
}

// Passkey names can't carry bidi overrides or zero-width characters.
func TestPasskeyNameRefusesFormatCharacters(t *testing.T) {
	w := newWorld(t)
	opts, _ := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: w.code()}, w.client)
	resp, _ := w.key.Register(opts.PublicKey)
	_, err := w.svc.EnrolComplete(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "mac\u202egnp", Credential: resp}, w.client)
	code(t, err, problem.InvalidInput)
}

// Expired challenges of this package are cleaned up; the approval challenges are not ours to delete. Step-ups and
// connection hand-offs are confirm_challenges rows, swept by step-up options; sign-in ceremonies are the identity
// side's webauthn_ceremonies, swept by sign-in options.
func TestExpiredChallengeCleanupLeavesApprovals(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	past := w.clock.Now().Add(-time.Hour)
	made := map[string]string{}
	err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		for _, purpose := range []string{"approval", "step_up", "connection"} {
			made[purpose] = ids.New(ids.PrefixConfirmChallenge)
			if _, err := q.ConfirmCreate(w.ctx, store.ConfirmCreateParams{WorkspaceID: string(w.wsp), ID: made[purpose],
				Purpose: purpose, Method: "passkey", Challenge: []byte("0123456789abcdef"), BoundHash: []byte{1},
				ExpiresAt: past, Now: past.Add(-time.Minute)}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	made["sign_in"] = ids.New(ids.PrefixChallenge)
	if err := w.idn.WithIdentity(w.ctx, func(q *identitydb.Queries) error {
		_, err := q.CreateCeremony(w.ctx, identitydb.CreateCeremonyParams{ID: made["sign_in"], Kind: "sign_in",
			Challenge: []byte("0123456789abcdef"), ExpiresAt: past, Now: past.Add(-time.Minute)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.stepUp(p, hashOf("x"), w.key) // StepUpOptions sweeps expired step-ups and hand-offs
	if _, err := w.svc.SignInOptions(w.ctx, w.client); err != nil {
		t.Fatal(err)
	}
	_ = w.idn.WithIdentity(w.ctx, func(q *identitydb.Queries) error {
		if _, err := q.ConsumeCeremony(w.ctx, past.Add(-2*time.Minute), made["sign_in"], "sign_in"); !store.IsNotFound(err) {
			t.Errorf("expired sign-in ceremony left: %v", err)
		}
		return nil
	})
	_ = w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		for _, purpose := range []string{"step_up", "connection"} {
			if _, err := q.ConfirmGet(w.ctx, string(w.wsp), made[purpose]); !store.IsNotFound(err) {
				t.Errorf("expired %s challenge left: %v", purpose, err)
			}
		}
		if _, err := q.ConfirmGet(w.ctx, string(w.wsp), made["approval"]); err != nil {
			t.Errorf("approval challenge deleted: %v", err)
		}
		return nil
	})
}

// A client address with a port, or another address of the same IPv6 /64, shares one failure budget.
func TestRateLimitByNormalisedAddress(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	for i := range 5 {
		addr := []string{"198.51.100.9:1000", "198.51.100.9:1001", "198.51.100.9", "[198.51.100.9]:5", "::ffff:198.51.100.9"}[i]
		_, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: "AAAA-AAAA"}, core.ClientInfo{RemoteAddr: addr})
		code(t, err, problem.Unauthenticated)
	}
	_, err := w.svc.SignInOptions(w.ctx, core.ClientInfo{RemoteAddr: "198.51.100.9:2000"})
	code(t, err, problem.RateLimited)
	for i := range 5 {
		_, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: "AAAA-AAAA"}, core.ClientInfo{RemoteAddr: "2001:db8:1:2::" + string(rune('a'+i))})
		code(t, err, problem.Unauthenticated)
	}
	_, err = w.svc.SignInOptions(w.ctx, core.ClientInfo{RemoteAddr: "[2001:db8:1:2:ffff::1]:443"})
	code(t, err, problem.RateLimited)
	// No address is a wiring error, not a shared budget.
	_, err = w.svc.SignInOptions(w.ctx, core.ClientInfo{})
	code(t, err, problem.Internal)
}

// Sign-in challenges are capped per address, so nobody can fill the table.
func TestChallengeIssuanceIsCapped(t *testing.T) {
	w := newWorld(t)
	var err error
	for range 31 {
		_, err = w.svc.SignInOptions(w.ctx, core.ClientInfo{RemoteAddr: "198.51.100.77"})
	}
	code(t, err, problem.RateLimited)
}

// A proof refused for the server nonce (the browser's first proof has none) leaves the ceremony's challenge
// unspent, so the browser's retry with the nonce completes the same enrolment or sign-in (RFC 9449 §8).
func TestNonceRetryKeepsTheChallenge(t *testing.T) {
	w := newWorld(t)
	svc, err := authn.New(w.config(false))
	if err != nil {
		t.Fatal(err)
	}
	w.svc = svc
	w.dpop.nonce = "n1"
	opts, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: w.code()}, w.client)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := w.key.Register(opts.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resp := core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "mac", Credential: cred}
	w.client.DPoP = proof("jkt-a", "", "POST", origin+"/v1/auth/enrol")
	_, err = w.svc.EnrolComplete(w.ctx, resp, w.client)
	code(t, err, problem.InvalidDPoP)
	w.client.DPoP = proof("jkt-a", "n1", "POST", origin+"/v1/auth/enrol")
	if s, err := w.svc.EnrolComplete(w.ctx, resp, w.client); err != nil || !s.Principal.DPoP {
		t.Fatalf("the retry with the nonce: %v", err)
	}

	sopts, err := w.svc.SignInOptions(w.ctx, w.client)
	if err != nil {
		t.Fatal(err)
	}
	a, err := w.key.Assert(sopts.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sresp := core.WebAuthnResponse{ChallengeID: sopts.ChallengeID, Credential: a}
	w.client.DPoP = proof("jkt-b", "stale", "POST", origin+"/v1/auth/sign-in")
	_, err = w.svc.SignIn(w.ctx, sresp, w.client)
	code(t, err, problem.InvalidDPoP)
	w.client.DPoP = proof("jkt-b", "n1", "POST", origin+"/v1/auth/sign-in")
	if s, err := w.svc.SignIn(w.ctx, sresp, w.client); err != nil || !s.Principal.DPoP {
		t.Fatalf("the sign-in retry with the nonce: %v", err)
	}
	// The challenge is still single use once a proof was accepted.
	w.client.DPoP = proof("jkt-c", "n1", "POST", origin+"/v1/auth/sign-in")
	_, err = w.svc.SignIn(w.ctx, sresp, w.client)
	code(t, err, problem.Unauthenticated)
}

// Background polls (Kelso-Background: 1) authenticate but are not activity: a session only polled ends when idle.
func TestBackgroundPollsDontExtendIdleExpiry(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	// Background polls authenticate but are not activity: a session only polled for 160 minutes ends.
	polled, err := w.signIn(w.key)
	if err != nil {
		t.Fatal(err)
	}
	poll := func() error {
		r := request(http.MethodGet, "/v1/approvals", polled.Cookie)
		r.Header.Set(authn.BackgroundHeader, "1")
		_, err := w.svc.Authenticate(w.ctx, r)
		return err
	}
	for range 2 {
		w.clock.Advance(50 * time.Minute)
		if err := poll(); err != nil {
			t.Fatalf("a background poll inside the idle window: %v", err)
		}
	}
	// 160 minutes after sign-in, 60 after the last poll: a poll would have kept it alive had it counted.
	w.clock.Advance(60 * time.Minute)
	if err := poll(); err == nil {
		t.Fatal("background polls kept a session alive for 160 minutes")
	}
}

// publicKey is the COSE key of a passkey.registered entry, as bytes (the form the offline verifier reads).
// publicKey is passkey.registered's public key; the entry comes through the audit outbox, as JSON (base64).
func publicKey(e core.AuditEntry) []byte {
	s, _ := e.Fields["public_key"].(string)
	b, _ := base64.StdEncoding.DecodeString(s)
	return b
}

func TestSessionExpiriesReported(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	s, err := w.signIn(w.key)
	if err != nil {
		t.Fatal(err)
	}
	signedAt := w.clock.Now()
	if got := s.Principal.WebSessionIdleExpiresAt; !got.Equal(signedAt.Add(authn.DefaultIdleTimeout)) {
		t.Fatalf("sign-in idle expiry %v", got)
	}
	// A request after 5 minutes moves the idle expiry; a background poll later reports it without moving it.
	w.clock.Advance(5 * time.Minute)
	p, err := w.svc.Authenticate(w.ctx, request(http.MethodGet, "/v1/me", s.Cookie))
	if err != nil {
		t.Fatal(err)
	}
	moved := signedAt.Add(5*time.Minute + authn.DefaultIdleTimeout)
	if !p.WebSessionIdleExpiresAt.Equal(moved) || p.WebSessionIdle != authn.DefaultIdleTimeout ||
		!p.WebSessionExpiresAt.Equal(signedAt.Add(authn.DefaultAbsoluteTimeout)) {
		t.Fatalf("expiries %v %v %v", p.WebSessionIdleExpiresAt, p.WebSessionIdle, p.WebSessionExpiresAt)
	}
	w.clock.Advance(5 * time.Minute)
	r := request(http.MethodGet, "/v1/me", s.Cookie)
	r.Header.Set(authn.BackgroundHeader, "1")
	p, err = w.svc.Authenticate(w.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if !p.WebSessionIdleExpiresAt.Equal(moved) {
		t.Fatalf("a background poll moved the idle expiry to %v", p.WebSessionIdleExpiresAt)
	}
}

func TestSessionTimeoutBounds(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		idle, abs time.Duration
		ok        bool
	}{
		{time.Hour, 24 * time.Hour, true},
		{8 * time.Hour, 72 * time.Hour, true},
		{time.Minute, 12 * time.Hour, true},
		{30 * time.Second, time.Hour, false},
		{8*time.Hour + time.Minute, 24 * time.Hour, false},
		{12 * time.Hour, 7 * 24 * time.Hour, false},
		{time.Hour, 72*time.Hour + time.Minute, false},
		{9 * time.Hour, 8 * time.Hour, false},
	} {
		cfg := w.config(true)
		cfg.IdleTimeout, cfg.AbsoluteTimeout = c.idle, c.abs
		if _, err := authn.New(cfg); (err == nil) != c.ok {
			t.Errorf("idle %v, lifetime %v: %v", c.idle, c.abs, err)
		}
	}
}

// The step-up summary shows the details the gateway gives for the request (for a loosening, every reason) in full,
// one line each, escaped; details too long to show are refused, never cut.
func TestStepUpShowsEveryDetail(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	cli := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(ids.New(ids.PrefixDevice)), Kind: ids.KindDevice,
		Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	cli.Chain.IDs = []core.PrincipalID{core.PrincipalID(w.owner), cli.ID}
	var lines []string
	for i := range 40 {
		lines = append(lines, fmt.Sprintf("- permissions for conn-%02d: the override of %s is looser", i, strings.Repeat("x", 90)))
	}
	lines = append(lines, "- permissions for evil\u202egro: write is looser")
	var asked core.StepUpRequest
	cfg := w.config(false)
	cfg.StepUpDetails = func(_ context.Context, p core.Principal, req core.StepUpRequest) ([]string, error) {
		if p.ID != cli.ID {
			t.Errorf("details asked as %s", p.ID)
		}
		asked = req
		return append([]string{"This loosens what agents may do:"}, lines...), nil
	}
	svc, err := authn.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := svc.StepUpOptions(w.ctx, cli, adopt("github-org"), hashOf("github-org"))
	if err != nil {
		t.Fatal(err)
	}
	if asked.Route != "/v1/admin/connections/{connection}/adopt" {
		t.Fatalf("details asked for %+v", asked)
	}
	// The options carry the lines as they are, for a page to show (and translate) them itself.
	if !slices.Equal(opts.Details, append([]string{"This loosens what agents may do:"}, lines...)) {
		t.Fatalf("options details: %q", opts.Details)
	}
	st, err := svc.StepUpStatus(w.ctx, cli, opts.ChallengeID)
	if err != nil {
		t.Fatal(err)
	}
	want := adoptSummary + "\nThis loosens what agents may do:\n" + strings.Join(lines[:40], "\n") +
		"\n- permissions for evil\\u202egro: write is looser"
	if st.Summary != want {
		t.Fatalf("summary:\n%s\nwant:\n%s", st.Summary, want)
	}
	// Too much to show in one step-up: refused, not cut.
	cfg.StepUpDetails = func(context.Context, core.Principal, core.StepUpRequest) ([]string, error) {
		return []string{strings.Repeat("y", 70<<10)}, nil
	}
	if svc, err = authn.New(cfg); err != nil {
		t.Fatal(err)
	}
	_, err = svc.StepUpOptions(w.ctx, cli, adopt("github-org"), hashOf("github-org"))
	code(t, err, problem.InvalidInput)
	// A request the gateway can't describe gets no step-up.
	cfg.StepUpDetails = func(context.Context, core.Principal, core.StepUpRequest) ([]string, error) {
		return nil, kelso.New(problem.Conflict, "If-Match does not match the active policy version")
	}
	if svc, err = authn.New(cfg); err != nil {
		t.Fatal(err)
	}
	_, err = svc.StepUpOptions(w.ctx, cli, adopt("github-org"), hashOf("github-org"))
	code(t, err, problem.Conflict)
}

// A step-up is a confirm_challenges row of purpose step_up and method passkey, bound to the request hash; its
// challenge spends only as a step-up (an approval of the same id finds nothing), and a spent one verifies nothing.
func TestStepUpIsAConfirmChallenge(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	h := hashOf("confirm-row")
	a := w.stepUp(p, h, w.key)
	var ch store.ConfirmChallenge
	err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		var err error
		if ch, err = q.ConfirmGet(w.ctx, string(w.wsp), a.ChallengeID); err != nil {
			return err
		}
		_, err = q.ConfirmSpend(w.ctx, store.ConfirmSpendParams{Now: w.clock.Now(), WorkspaceID: string(w.wsp),
			ID: a.ChallengeID, Purpose: "approval", Method: "passkey"})
		if !store.IsNotFound(err) {
			t.Errorf("a step-up spent as an approval: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if ch.Purpose != "step_up" || ch.Method != "passkey" || !bytes.Equal(ch.BoundHash, h[:]) || ch.UsedAt != nil ||
		ch.UserID == nil || *ch.UserID != string(w.owner) {
		t.Fatalf("step-up row: %+v", ch)
	}
	if err := w.svc.VerifyStepUp(w.ctx, p, h, a); err != nil {
		t.Fatal(err)
	}
	code(t, w.svc.VerifyStepUp(w.ctx, p, h, a), problem.StepUpRequired)
}

// What a step-up shows is worked out again when it is used; when the gateway's state now derives another statement for
// the same request (a connection's fence, a refresh's plan, a loosening), the step-up applies nothing and is refused
// with conflict; the same statement verifies.
func TestStepUpAppliesOnlyWhatWasShown(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	shown := "+ the credential in slot \"default\" is sent to https://api.example/"
	cfg := w.config(false)
	cfg.StepUpDetails = func(context.Context, core.Principal, core.StepUpRequest) ([]string, error) {
		return []string{shown}, nil
	}
	svc, err := authn.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w.svc = svc
	h := hashOf("shown")
	a := w.stepUp(p, h, w.key)
	shown = "+ the credential in slot \"default\" is sent to https://elsewhere.example/"
	code(t, svc.VerifyStepUp(w.ctx, p, h, a), problem.Conflict)
	if ups := w.events(authn.EventStepUp); len(ups) != 0 {
		t.Fatalf("a refused step-up was logged as used: %s", dump(ups))
	}
	b := w.stepUp(p, h, w.key)
	// The lines it showed are handed to the change in its context, which compares them under its own lock with what it
	// then derives.
	ctx, _ := core.WithStepUpShown(w.ctx)
	if err := svc.VerifyStepUp(ctx, p, h, b); err != nil {
		t.Fatal(err)
	}
	if core.ShownMatches(ctx, []string{shown}) != nil || kelso.CodeOf(core.ShownMatches(ctx, []string{"another"})) != problem.Conflict {
		t.Fatal("the verified lines aren't in the context")
	}
}
