package authn_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
)

// Passkeys and web sessions (29 Account, Passkey provenance, Web sessions): passkeys and web sessions are the
// account's, on the identity side, and a session acts in a workspace only through the two-sided membership check.

// admin runs sql as the test database's owner; ident names an identity-side table.
func (w *world) admin(sql string, args ...any) {
	w.t.Helper()
	team.New(w.t, w.db).Exec(sql, args...)
}

func (w *world) ident(table string) string { return team.New(w.t, w.db).Ident(table) }

// logBuffer collects log lines for the membership_inconsistent checks.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// withLog rebuilds the world's service with a log it can read.
func (w *world) withLog() *logBuffer {
	w.t.Helper()
	lb := &logBuffer{}
	cfg := w.config(true)
	cfg.Log = slog.New(slog.NewTextHandler(lb, nil))
	svc, err := authn.New(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	w.svc = svc
	return lb
}

func TestInitWritesTheInstanceAndBothMembershipSides(t *testing.T) {
	w := newWorld(t)
	var in identitydb.Instance
	var m identitydb.Membership
	if err := w.idn.WithIdentity(w.ctx, func(q *identitydb.Queries) error {
		var err error
		if in, err = q.GetInstance(w.ctx); err != nil {
			return err
		}
		m, err = q.GetActiveMembership(w.ctx, string(w.acct), string(w.wsp))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if in.RpID != rpID || in.Origin != origin || in.OperatorWorkspace != string(w.wsp) || m.UserID != string(w.owner) {
		t.Fatalf("instance %+v membership %+v", in, m)
	}
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		ws, err := q.GetWorkspace(w.ctx, string(w.wsp))
		if err != nil || ws.Slug != store.DefaultSlug {
			t.Errorf("workspace %+v %v", ws, err)
		}
		u, err := q.GetUser(w.ctx, string(w.wsp), string(w.owner))
		if err != nil || u.AccountID == nil || *u.AccountID != string(w.acct) {
			t.Errorf("owner %+v %v", u, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The owner signs in with the enrol code's passkey.
	w.mustEnrol()
	if _, err := w.signIn(w.key); err != nil {
		t.Fatal(err)
	}
	// init runs once per install.
	if _, err := authn.InitInstance(w.ctx, w.store, w.idn, rpID, origin, store.BootstrapParams{WorkspaceName: "Again",
		Slug: "again", OwnerHandle: "owner"}); !errors.Is(err, authn.ErrInstanceExists) {
		t.Fatalf("second init: %v", err)
	}
	// serve refuses another origin, and passes the instance's.
	if _, err := authn.CheckInstance(w.ctx, w.idn, "https://other.example.org"); !errors.Is(err, authn.ErrOriginMismatch) {
		t.Fatalf("origin mismatch: %v", err)
	}
	if op, err := authn.CheckInstance(w.ctx, w.idn, origin); err != nil || op != w.wsp {
		t.Fatalf("check instance: %s %v", op, err)
	}
}

// A session whose membership ends on either side is refused at its next request; when the two sides disagree, the
// refusal is membership_inconsistent and is logged.
func TestSessionNeedsBothMembershipSides(t *testing.T) {
	cases := []struct {
		name         string
		break_       func(w *world)
		want         problem.Code
		inconsistent bool
	}{
		{"users row disabled", func(w *world) {
			w.admin(`UPDATE users SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, w.wsp, w.owner)
		}, problem.Unauthenticated, false},
		{"users row left", func(w *world) {
			w.admin(`UPDATE users SET status = 'left' WHERE workspace_id = $1 AND id = $2`, w.wsp, w.owner)
		}, problem.MembershipInconsistent, true},
		{"index row missing", func(w *world) {
			w.admin(`DELETE FROM `+w.ident("memberships")+` WHERE account_id = $1`, w.acct)
		}, problem.Unauthenticated, false},
		{"index row ended", func(w *world) {
			w.admin(`UPDATE `+w.ident("memberships")+` SET status = 'ended', ended_at = now() WHERE account_id = $1`, w.acct)
		}, problem.Unauthenticated, false},
		{"index row names another user", func(w *world) {
			other := team.New(w.t, w.db).WorkspaceOnly(string(w.wsp), "", "mallory")
			w.admin(`UPDATE `+w.ident("memberships")+` SET user_id = $2 WHERE account_id = $1`, w.acct, other)
		}, problem.MembershipInconsistent, true},
		{"users row names another account", func(w *world) {
			w.admin(`UPDATE users SET account_id = $3 WHERE workspace_id = $1 AND id = $2`, w.wsp, w.owner, ids.New(ids.PrefixAccount))
		}, problem.MembershipInconsistent, true},
		{"account disabled", func(w *world) {
			w.admin(`UPDATE `+w.ident("accounts")+` SET status = 'disabled' WHERE id = $1`, w.acct)
		}, problem.Unauthenticated, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			logs := w.withLog()
			s := w.mustEnrol()
			if _, err := w.auth(s.Cookie); err != nil {
				t.Fatal(err)
			}
			c.break_(w)
			_, err := w.auth(s.Cookie)
			code(t, err, c.want)
			if got := strings.Contains(logs.String(), "membership_inconsistent"); got != c.inconsistent {
				t.Fatalf("membership_inconsistent logged = %v, want %v\n%s", got, c.inconsistent, logs)
			}
			// Nor does the account sign in again, or its passkey count for the workspace.
			_, err = w.signIn(w.key)
			code(t, err, problem.Unauthenticated)
			_, err = w.svc.PublicKey(w.ctx, w.wsp, w.key.CredentialID)
			code(t, err, problem.NotFound)
		})
	}
}

func TestCredentialIDIsUniquePerInstance(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	// Another account, in the same workspace, presenting the owner's credential id.
	bob, _ := w.member("bob")
	stolen := webauthntest.New(origin, rpID, webauthntest.ES256)
	stolen.CredentialID = bytes.Clone(w.key.CredentialID)
	c, _, err := w.svc.NewEnrolCode(w.ctx, bob)
	if err != nil {
		t.Fatal(err)
	}
	opts, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: c}, w.client)
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := stolen.Register(opts.PublicKey)
	_, err = w.svc.EnrolComplete(w.ctx, core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Credential: resp}, w.client)
	code(t, err, problem.Conflict)
	if k, err := w.svc.PublicKey(w.ctx, w.wsp, w.key.CredentialID); err != nil || k.User != w.owner {
		t.Fatalf("the owner's key: %+v %v", k, err)
	}
}

func TestPasskeyRegisteredCarriesAccountAndProvenance(t *testing.T) {
	w := newWorld(t)
	p, _ := w.auth(w.mustEnrol().Cookie)
	// A passkey added from a session an account passkey admitted is an account passkey too.
	opts, err := w.svc.AddPasskeyOptions(w.ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	phone := webauthntest.New(origin, rpID, webauthntest.ES256)
	resp, _ := phone.Register(opts.PublicKey)
	add := core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "phone", Credential: resp}
	if _, err := w.svc.AddPasskey(w.ctx, p, add, w.ownStepUp(p, addReq(add))); err != nil {
		t.Fatal(err)
	}
	regs := w.events(authn.EventPasskeyRegistered)
	if len(regs) != 2 {
		t.Fatalf("passkey.registered %s", dump(regs))
	}
	for _, e := range regs {
		if e.Fields["account"] != string(w.acct) || e.Fields["provenance"] != "account" || e.Fields["user"] != string(w.owner) ||
			e.Workspace != w.wsp {
			t.Fatalf("entry %s", dump(e))
		}
	}
	if added := w.events(audit.EventAccountPasskeyAdded); len(added) != 2 {
		t.Fatalf("account.passkey_added %s", dump(added))
	}
	var rows []identitydb.AccountPasskey
	_ = w.idn.WithIdentity(w.ctx, func(q *identitydb.Queries) error {
		var err error
		rows, err = q.ListAccountPasskeys(w.ctx, string(w.acct))
		return err
	})
	if len(rows) != 2 || rows[0].Provenance != "account" || rows[1].Provenance != "account" {
		t.Fatalf("passkeys %+v", rows)
	}
}

// insertPasskey stores an account passkey directly (an idp passkey: what a provider session registers).
func (w *world) insertPasskey(acc core.AccountID, key *webauthntest.Key, provenance string, idpWsp *string) string {
	w.t.Helper()
	key.UserHandle = []byte(acc) // as a registration of the account would have set it
	id := ids.New(ids.PrefixPasskey)
	if err := w.idn.WithIdentity(w.ctx, func(q *identitydb.Queries) error {
		_, err := q.InsertAccountPasskey(w.ctx, identitydb.InsertAccountPasskeyParams{ID: id, AccountID: string(acc),
			CredentialID: key.CredentialID, PublicKey: key.COSEKey(), Alg: -7, Transports: []string{}, Name: "k",
			Provenance: provenance, IdpWorkspace: idpWsp, Now: w.clock.Now()})
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return id
}

// An idp passkey reaches only its workspace (29 Passkey provenance): it signs nothing in another workspace of the
// same account, and the directory shows it only there.
func TestIdPPasskeyReachesItsWorkspaceOnly(t *testing.T) {
	u := newUpWorld(t, upOpts{})
	w := u.world
	p, _ := w.auth(w.mustEnrol().Cookie)
	other := team.New(t, w.db).Workspace("other")
	team.New(t, w.db).Member(other, string(w.acct), "owner-elsewhere")
	elsewhere := webauthntest.New(origin, rpID, webauthntest.ES256)
	w.insertPasskey(w.acct, elsewhere, "idp", &other)
	_, err := w.svc.PublicKey(w.ctx, w.wsp, elsewhere.CredentialID)
	code(t, err, problem.NotFound)
	recs, err := w.svc.Directory().ForUser(w.ctx, w.wsp, w.owner)
	if err != nil || len(recs) != 1 || !bytes.Equal(recs[0].CredentialID, w.key.CredentialID) {
		t.Fatalf("for user: %+v %v", recs, err)
	}
	r, err := w.svc.Directory().Credential(w.ctx, core.WorkspaceID(other), elsewhere.CredentialID)
	if err != nil || r.Provenance != core.ProvenanceIdP || r.IdPWorkspace != core.WorkspaceID(other) || r.Account != w.acct {
		t.Fatalf("in its workspace: %+v %v", r, err)
	}
	// It doesn't sign in here, nor answer a step-up here.
	_, err = w.signIn(elsewhere)
	code(t, err, problem.Unauthenticated)
	h := hashOf("idp")
	code(t, w.svc.VerifyStepUp(w.ctx, p, h, w.stepUp(p, h, elsewhere)), problem.StepUpRequired)
	// The account passkey reaches both workspaces.
	if r, err := w.svc.Directory().Credential(w.ctx, core.WorkspaceID(other), w.key.CredentialID); err != nil ||
		r.User == w.owner || r.User == "" {
		t.Fatalf("account passkey elsewhere: %+v %v", r, err)
	}
	// A session admitted by an idp passkey registers idp passkeys of that workspace only. Such a passkey follows the
	// provider: the owner has a link there.
	u.mustLink(w.owner, "alice")
	idpHere := webauthntest.New(origin, rpID, webauthntest.ES256)
	ws := string(w.wsp)
	w.insertPasskey(w.acct, idpHere, "idp", &ws)
	s, err := w.signIn(idpHere)
	if err != nil {
		t.Fatal(err)
	}
	ip, _ := w.auth(s.Cookie)
	w.key = idpHere
	opts, err := w.svc.AddPasskeyOptions(w.ctx, ip)
	if err != nil {
		t.Fatal(err)
	}
	next := webauthntest.New(origin, rpID, webauthntest.ES256)
	resp, _ := next.Register(opts.PublicKey)
	add := core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "next", Credential: resp}
	if _, err := w.svc.AddPasskey(w.ctx, ip, add, w.ownStepUp(ip, addReq(add))); err != nil {
		t.Fatal(err)
	}
	r, err = w.svc.Directory().Credential(w.ctx, w.wsp, next.CredentialID)
	if err != nil || r.Provenance != core.ProvenanceIdP || r.IdPWorkspace != w.wsp {
		t.Fatalf("registered from an idp session: %+v %v", r, err)
	}
	if _, err := w.svc.Directory().Credential(w.ctx, core.WorkspaceID(other), next.CredentialID); err == nil {
		t.Fatal("an idp passkey of this workspace reached another")
	}
	// Its passkey.registered entry goes only to the workspace it reaches; account.passkey_added to both.
	last := w.events(authn.EventPasskeyRegistered)
	if e := last[len(last)-1]; e.Workspace != w.wsp || e.Fields["provenance"] != "idp" {
		t.Fatalf("entry %s", dump(e))
	}
	added := 0
	for _, e := range w.events(audit.EventAccountPasskeyAdded) {
		if e.Workspace == core.WorkspaceID(other) {
			added++
		}
	}
	if added != 1 { // the enrolment's came before the account joined it
		t.Fatalf("account.passkey_added in the other workspace: %d", added)
	}
}

func TestWebSessionState(t *testing.T) {
	w := newWorld(t)
	s := w.mustEnrol()
	p, _ := w.auth(s.Cookie)
	st, err := w.svc.WebSession(w.ctx, w.wsp, p.WebSession)
	if err != nil || st.User != w.owner || st.Ended || !st.Live(w.clock.Now()) {
		t.Fatalf("live session: %+v %v", st, err)
	}
	_, err = w.svc.WebSession(w.ctx, core.WorkspaceID(team.New(t, w.db).Workspace("other")), p.WebSession)
	code(t, err, problem.NotFound)
	w.admin(`UPDATE users SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, w.wsp, w.owner)
	if st, err = w.svc.WebSession(w.ctx, w.wsp, p.WebSession); err != nil || st.User != "" || st.Live(w.clock.Now()) {
		t.Fatalf("disabled member: %+v %v", st, err)
	}
	w.admin(`UPDATE users SET status = 'active' WHERE workspace_id = $1 AND id = $2`, w.wsp, w.owner)
	if err := w.svc.SignOut(w.ctx, p, false); err != nil {
		t.Fatal(err)
	}
	if st, err = w.svc.WebSession(w.ctx, w.wsp, p.WebSession); err != nil || !st.Ended || st.Live(w.clock.Now()) {
		t.Fatalf("signed out: %+v %v", st, err)
	}
}

// Current follows the session as the next request would, and is no activity: an open page alone doesn't keep it alive.
func TestCurrentFollowsTheWebSession(t *testing.T) {
	w := newWorld(t)
	s := w.mustEnrol()
	p, err := w.auth(s.Cookie)
	if err != nil {
		t.Fatal(err)
	}
	now, err := w.svc.Current(w.ctx, p)
	if err != nil || now.ID != p.ID || now.WebSession != p.WebSession || !slices.Equal(now.Scopes, p.Scopes) {
		t.Fatalf("live session: %+v %v", now, err)
	}
	w.admin(`UPDATE users SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, w.wsp, w.owner)
	_, err = w.svc.Current(w.ctx, p)
	code(t, err, problem.Unauthenticated)
	w.admin(`UPDATE users SET status = 'active' WHERE workspace_id = $1 AND id = $2`, w.wsp, w.owner)
	w.clock.Advance(p.WebSessionIdle / 2)
	if _, err := w.svc.Current(w.ctx, p); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(p.WebSessionIdle/2 + time.Second)
	_, err = w.svc.Current(w.ctx, p)
	code(t, err, problem.Unauthenticated)
	in, err := w.signIn(w.key)
	if err != nil {
		t.Fatal(err)
	}
	if p, err = w.auth(in.Cookie); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.SignOut(w.ctx, p, false); err != nil {
		t.Fatal(err)
	}
	_, err = w.svc.Current(w.ctx, p)
	code(t, err, problem.Unauthenticated)
}

func TestOwnerPasskeysThroughTheDirectory(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	set, err := w.svc.Approvers(w.ctx, w.wsp)
	if err != nil || len(set.Approvers) != 1 || set.Approvers[0].User != string(w.owner) || set.RPID != rpID {
		t.Fatalf("approvers %+v %v", set, err)
	}
	// A second owner whose index row is missing (one side only) contributes nothing.
	f := team.New(t, w.db)
	acc := core.AccountID(f.Account("eve"))
	eve := core.UserID(f.WorkspaceOnly(string(w.wsp), string(acc), "eve", "owner"))
	w.insertPasskey(acc, webauthntest.New(origin, rpID, webauthntest.ES256), "account", nil)
	if set, err = w.svc.Approvers(w.ctx, w.wsp); err != nil || len(set.Approvers) != 1 {
		t.Fatalf("one-sided owner: %+v %v", set, err)
	}
	f.IndexOnly(string(w.wsp), string(acc), string(eve))
	if set, err = w.svc.Approvers(w.ctx, w.wsp); err != nil || len(set.Approvers) != 2 {
		t.Fatalf("both sides: %+v %v", set, err)
	}
	// Another workspace's brokers pin that workspace's owners, not the configured one's.
	other := f.Workspace("other")
	mallory := f.Account("mallory")
	owner := f.Member(other, mallory, "mallory", "owner")
	if set, err = w.svc.Approvers(w.ctx, core.WorkspaceID(other)); err != nil || len(set.Approvers) != 0 {
		t.Fatalf("another workspace without a passkey: %+v %v", set, err)
	}
	w.insertPasskey(core.AccountID(mallory), webauthntest.New(origin, rpID, webauthntest.ES256), "account", nil)
	if set, err = w.svc.Approvers(w.ctx, core.WorkspaceID(other)); err != nil || len(set.Approvers) != 1 || set.Approvers[0].User != owner {
		t.Fatalf("another workspace: %+v %v", set, err)
	}
}

func TestEnrolCodeForAnAccount(t *testing.T) {
	w := newWorld(t)
	bob, bobAcc := w.member("bob")
	w.admin(`INSERT INTO `+w.ident("account_emails")+` (account_id, address, verified_at, verified_by) VALUES ($1, $2, now(), 'code')`,
		bobAcc, "bob@example.org")
	for _, who := range []string{"bob", "bob@EXAMPLE.org"} {
		if u, err := w.svc.ResolveAccount(w.ctx, who); err != nil || u != bob {
			t.Fatalf("resolve %q: %s %v", who, u, err)
		}
	}
	_, err := w.svc.ResolveAccount(w.ctx, "nobody")
	code(t, err, problem.NotFound)
	// A managed user has no account, so no enrol code.
	managed := core.UserID(team.New(t, w.db).ManagedUser(string(w.wsp), "robot"))
	_, err = w.svc.ResolveAccount(w.ctx, "robot")
	code(t, err, problem.NotFound)
	_, _, err = w.svc.NewEnrolCode(w.ctx, managed)
	code(t, err, problem.NotFound)
	// The code's locator is written with it, and removed when the code is spent.
	c, _, err := w.svc.NewEnrolCode(w.ctx, bob)
	if err != nil {
		t.Fatal(err)
	}
	locators := func() int {
		return team.New(t, w.db).Count(`SELECT count(*) FROM `+w.ident("credential_locators")+
			` WHERE kind = 'enrol_code' AND workspace_id = $1`, w.wsp)
	}
	if locators() != 1 {
		t.Fatal("no locator for the enrol code")
	}
	if _, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: c}, w.client); err != nil {
		t.Fatal(err)
	}
	if locators() != 0 {
		t.Fatal("the spent code's locator is left")
	}
}

// The last-passkey rule holds in every workspace of the account: an account passkey that is the only one reaching
// another workspace can't be removed here, even when an idp passkey of this workspace stays.
func TestLastPasskeyHoldsInEveryWorkspace(t *testing.T) {
	w := newWorld(t)
	p, err := w.auth(w.mustEnrol().Cookie)
	if err != nil {
		t.Fatal(err)
	}
	f := team.New(t, w.db)
	other := f.Workspace("other")
	elsewhere := core.UserID(f.Member(other, string(w.acct), "owner-elsewhere"))
	ws := string(w.wsp)
	w.insertPasskey(w.acct, webauthntest.New(origin, rpID, webauthntest.ES256), "idp", &ws)
	pks, err := w.svc.ListPasskeys(w.ctx, p)
	if err != nil || len(pks) != 2 {
		t.Fatalf("passkeys %s %v", dump(pks), err)
	}
	var account core.PasskeyID
	for _, pk := range pks {
		if bytes.Equal(pk.CredentialID, w.key.CredentialID) {
			account = pk.ID
		}
	}
	code(t, w.svc.RemovePasskey(w.ctx, p, account, w.ownStepUp(p, removeReq(account))), problem.Conflict)
	if recs, err := w.svc.Directory().ForUser(w.ctx, core.WorkspaceID(other), elsewhere); err != nil || len(recs) != 1 {
		t.Fatalf("the other workspace lost its only passkey: %d %v", len(recs), err)
	}
}

// Two removals at once can't take an account's last passkey: one of them is refused.
func TestConcurrentRemovalsKeepAPasskey(t *testing.T) {
	w := newWorld(t)
	p, err := w.auth(w.mustEnrol().Cookie)
	if err != nil {
		t.Fatal(err)
	}
	second := w.insertPasskey(w.acct, webauthntest.New(origin, rpID, webauthntest.ES256), "account", nil)
	pks, err := w.svc.ListPasskeys(w.ctx, p)
	if err != nil || len(pks) != 2 {
		t.Fatalf("passkeys %s %v", dump(pks), err)
	}
	ids := []core.PasskeyID{pks[0].ID, pks[1].ID}
	if ids[0] != core.PasskeyID(second) && ids[1] != core.PasskeyID(second) {
		t.Fatal("the inserted passkey isn't listed")
	}
	// Both step-ups first (each a fresh challenge), then both removals together.
	sus := []core.StepUp{w.ownStepUp(p, removeReq(ids[0])), w.ownStepUp(p, removeReq(ids[1]))}
	errs := make([]error, 2)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = w.svc.RemovePasskey(w.ctx, p, ids[i], sus[i])
		}()
	}
	close(start)
	wg.Wait()
	left := team.New(t, w.db).Count(`SELECT count(*) FROM `+w.ident("account_passkeys")+
		` WHERE account_id = $1 AND removed_at IS NULL`, w.acct)
	if left != 1 {
		t.Fatalf("%d passkeys left after two concurrent removals (%v, %v)", left, errs[0], errs[1])
	}
}

// A session of a disabled account is no live session for the packages that check one (approvals, setup mode).
func TestWebSessionOfADisabledAccount(t *testing.T) {
	w := newWorld(t)
	p, err := w.auth(w.mustEnrol().Cookie)
	if err != nil {
		t.Fatal(err)
	}
	w.admin(`UPDATE `+w.ident("accounts")+` SET status = 'disabled' WHERE id = $1`, w.acct)
	st, err := w.svc.WebSession(w.ctx, w.wsp, p.WebSession)
	if err != nil {
		t.Fatal(err)
	}
	if st.User != "" || st.Live(w.clock.Now()) {
		t.Fatalf("a disabled account's session is live: %+v", st)
	}
}

// The enrol code finds an account by a verified address only: an unverified address an account added doesn't take
// another member's recovery code.
func TestEnrolCodeIgnoresUnverifiedAddresses(t *testing.T) {
	w := newWorld(t)
	carol, _ := w.member("carol")
	_, malloryAcc := w.member("mallory")
	w.admin(`UPDATE users SET email = $3 WHERE workspace_id = $1 AND id = $2`, w.wsp, carol, "carol@example.org")
	w.admin(`INSERT INTO `+w.ident("account_emails")+` (account_id, address) VALUES ($1, $2)`, malloryAcc, "carol@example.org")
	u, err := w.svc.ResolveAccount(w.ctx, "carol@example.org")
	if err != nil || u != carol {
		t.Fatalf("resolve carol@example.org: %s %v (carol is %s)", u, err, carol)
	}
}

// failingAudit refuses the entries of one event, as a log that can't be written would.
type failingAudit struct {
	core.AuditLog
	event string
}

func (f failingAudit) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	if e.Event == f.event {
		return errors.New("audit unavailable")
	}
	return f.AuditLog.Append(ctx, q, e)
}

// withAudit returns a service like w.svc that appends through log.
func (w *world) withAudit(log core.AuditLog) *authn.Service {
	w.t.Helper()
	cfg := w.config(true)
	cfg.Audit = log
	svc, err := authn.New(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	return svc
}

// accountEvents counts the entries a registration or recovery writes, in every workspace.
func (w *world) accountEvents() int {
	return len(w.events(audit.EventAccountRecovered)) + len(w.events(audit.EventPasskeyRegistered)) +
		len(w.events(audit.EventAccountPasskeyAdded))
}

// Recovery's entries go to the audit outbox in the identity transaction that removes the passkeys and ends the
// sessions (29 Account events in workspace logs): account.recovered records what that transaction ended, and the
// entries reach every workspace the account is a member of once it commits, even when a log can't be written at
// first.
func TestRecoveryRecordsWhatItEnded(t *testing.T) {
	w := newWorld(t)
	first := w.mustEnrol()
	second, err := w.signIn(w.key)
	if err != nil {
		t.Fatal(err)
	}
	other := team.New(t, w.db).Workspace("other")
	team.New(t, w.db).Member(other, string(w.acct), "owner-elsewhere")

	// The log refuses account.recovered: the recovery still happens, and the entries wait in the outbox.
	good := w.svc
	w.svc = w.withAudit(failingAudit{AuditLog: w.audit, event: audit.EventAccountRecovered})
	w.key = webauthntest.New(origin, rpID, webauthntest.ES256)
	if _, err := w.enrol(w.key); err != nil {
		t.Fatalf("recovery refused for its audit log: %v", err)
	}
	w.svc = good
	for _, s := range []core.SignedIn{first, second} {
		if _, err := w.auth(s.Cookie); err == nil {
			t.Fatal("a session outlived the recovery")
		}
	}
	if n := len(w.events(audit.EventAccountRecovered)); n != 0 {
		t.Fatalf("account.recovered appended by a failing log: %d", n)
	}
	f := team.New(t, w.db)
	outbox := "SELECT count(*) FROM " + w.ident("audit_outbox")
	if n := f.Count(outbox); n != 2 {
		t.Fatalf("outbox holds %d entries, want account.recovered for both workspaces", n)
	}

	// Delivered later (the gateway retries on start and then periodically): once in each workspace, however often
	// delivery runs, also for an entry delivered before whose outbox row survived (a crash before its deletion).
	w.admin("CREATE TABLE " + w.ident("outbox_copy") + " AS SELECT * FROM " + w.ident("audit_outbox"))
	for range 2 {
		if err := w.svc.DeliverAudit(w.ctx); err != nil {
			t.Fatal(err)
		}
	}
	w.admin("INSERT INTO " + w.ident("audit_outbox") + " OVERRIDING SYSTEM VALUE SELECT * FROM " + w.ident("outbox_copy"))
	if err := w.svc.DeliverAudit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if n := f.Count(outbox); n != 0 {
		t.Fatalf("outbox holds %d entries after delivery", n)
	}
	rec := w.events(audit.EventAccountRecovered)
	if len(rec) != 2 || rec[0].Workspace == rec[1].Workspace {
		t.Fatalf("account.recovered entries %s", dump(rec))
	}
	for _, e := range rec {
		if fmt.Sprint(e.Fields["passkeys_removed"]) != "1" || fmt.Sprint(e.Fields["sessions_ended"]) != "2" {
			t.Fatalf("account.recovered fields %s", dump(e))
		}
	}

	// The delivery markers stay while an outbox row could need them, then the job prunes them, those of one workspace.
	markers := "SELECT count(*) FROM audit_outbox_delivered WHERE workspace_id = $1"
	n := f.Count(markers, string(w.wsp))
	if n == 0 {
		t.Fatal("no delivery markers")
	}
	if err := w.svc.PruneMarkers(w.ctx, w.wsp); err != nil || f.Count(markers, string(w.wsp)) != n {
		t.Fatalf("markers pruned early: %v", err)
	}
	w.clock.Advance(25 * time.Hour)
	if err := w.svc.PruneMarkers(w.ctx, w.wsp); err != nil || f.Count(markers, string(w.wsp)) != 0 {
		t.Fatalf("markers kept: %d %v", f.Count(markers, string(w.wsp)), err)
	}
}

// A passkey doesn't reach a workspace while its passkey.registered there waits in the outbox: an approval it
// decided would come before the key's registration in the log, which offline verification refuses for good
// (tlog.VerifyApprovalBundle). Sign-in and step-up say why, and the refusals don't count as failed ceremonies.
// Once the entry is delivered the passkey works.
func TestPendingRegistrationDoesNotReach(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	good := w.svc
	w.svc = w.withAudit(failingAudit{AuditLog: w.audit, event: audit.EventPasskeyRegistered})
	w.key = webauthntest.New(origin, rpID, webauthntest.ES256)
	recovered, err := w.enrol(w.key)
	if err != nil {
		t.Fatalf("recovery: %v", err)
	}
	w.svc = good
	dir := w.svc.Directory()
	if _, err := dir.Credential(w.ctx, w.wsp, w.key.CredentialID); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("a passkey whose registration is pending reaches the workspace: %v", err)
	}
	if rs, err := dir.ForUser(w.ctx, w.wsp, w.owner); err != nil || len(rs) != 0 {
		t.Fatalf("for user: %d passkeys, %v", len(rs), err)
	}
	failures := len(w.events(authn.EventAssertionFailed))
	for range 7 { // more than FailuresPerMinute
		_, err := w.signIn(w.key)
		code(t, err, problem.Transient)
		if !strings.Contains(err.Error(), "audit log") {
			t.Fatalf("sign-in refusal doesn't say why: %v", err)
		}
	}
	if n := len(w.events(authn.EventAssertionFailed)); n != failures {
		t.Fatalf("pending refusals recorded as %d failed assertions", n-failures)
	}
	// The recovery's session is live; its step-up has no passkey to offer yet, and says so.
	p, err := w.auth(recovered.Cookie)
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.svc.StepUpOptions(w.ctx, p, adopt("a"), hashOf("a"))
	code(t, err, problem.Transient)
	if err := w.svc.DeliverAudit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.Credential(w.ctx, w.wsp, w.key.CredentialID); err != nil {
		t.Fatalf("after delivery: %v", err)
	}
	if rs, err := dir.ForUser(w.ctx, w.wsp, w.owner); err != nil || len(rs) != 1 {
		t.Fatalf("for user after delivery: %d passkeys, %v", len(rs), err)
	}
	if _, err := w.signIn(w.key); err != nil {
		t.Fatalf("sign-in after delivery: %v", err)
	}
}

// refusingAudit refuses the entries of the events it names, as a log that can't take them would.
type refusingAudit struct {
	core.AuditLog
	events map[string]bool
}

func (r refusingAudit) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	if r.events[e.Event] {
		return errors.New("refused")
	}
	return r.AuditLog.Append(ctx, q, e)
}

// A stuck outbox entry shows: an error line naming its workspace and event, the readiness check audit_outbox, and
// the operator's listing; it holds the workspace's later entries but not a passkey.registered, and the operator
// can drop it, which is audited.
func TestStuckOutboxEntry(t *testing.T) {
	w := newWorld(t)
	w.mustEnrol()
	good := w.svc
	// The recovery's entries all fail at first: account.recovered, passkey.registered, account.passkey_added.
	w.svc = w.withAudit(refusingAudit{AuditLog: w.audit, events: map[string]bool{audit.EventAccountRecovered: true,
		audit.EventPasskeyRegistered: true, audit.EventAccountPasskeyAdded: true}})
	w.key = webauthntest.New(origin, rpID, webauthntest.ES256)
	if _, err := w.enrol(w.key); err != nil {
		t.Fatalf("recovery: %v", err)
	}
	// account.recovered keeps failing (a poison entry).
	w.svc = good
	cfg := w.config(true)
	cfg.Audit = refusingAudit{AuditLog: w.audit, events: map[string]bool{audit.EventAccountRecovered: true}}
	lb := &logBuffer{}
	cfg.Log = slog.New(slog.NewTextHandler(lb, nil))
	poisoned, err := authn.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := poisoned.DeliverAudit(w.ctx); err == nil {
		t.Fatal("the poison entry was delivered")
	}
	// passkey.registered went past it, account.passkey_added waits behind it.
	if len(w.events(audit.EventPasskeyRegistered)) != 2 || len(w.events(audit.EventAccountPasskeyAdded)) != 1 {
		t.Fatalf("delivered: %d passkey.registered, %d account.passkey_added", len(w.events(audit.EventPasskeyRegistered)),
			len(w.events(audit.EventAccountPasskeyAdded)))
	}
	if _, err := w.signIn(w.key); err != nil {
		t.Fatalf("the recovered passkey is held behind the poison entry: %v", err)
	}
	if err := poisoned.OutboxHealth(w.ctx); err != nil {
		t.Fatalf("stuck after one pass: %v", err)
	}
	// However many passes fail, an entry is stuck only once it is old enough (outboxStuckAfter, 5 minutes).
	for range 12 {
		_ = poisoned.DeliverAudit(w.ctx)
	}
	if err := poisoned.OutboxHealth(w.ctx); err != nil {
		t.Fatalf("stuck by its attempts alone: %v", err)
	}
	if strings.Contains(lb.String(), "level=ERROR") {
		t.Fatalf("an error line before the entry is stuck:\n%s", lb.String())
	}
	w.clock.Advance(6 * time.Minute)
	_ = poisoned.DeliverAudit(w.ctx)
	if err := poisoned.OutboxHealth(w.ctx); err == nil {
		t.Fatal("readiness doesn't show the stuck entry")
	}
	logs := lb.String()
	if !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, "event="+audit.EventAccountRecovered) ||
		!strings.Contains(logs, "workspace="+string(w.wsp)) {
		t.Fatalf("no error line naming the stuck entry:\n%s", logs)
	}
	pending, total, err := poisoned.PendingOutbox(w.ctx)
	if err != nil || total != 2 || len(pending) != 2 || !pending[0].Stuck || pending[0].Event != audit.EventAccountRecovered ||
		pending[1].Event != audit.EventAccountPasskeyAdded {
		t.Fatalf("pending %s %d %v", dump(pending), total, err)
	}

	// The operator drops it: the drop is audited and the entries behind it go through.
	if _, err := poisoned.DropOutbox(w.ctx, pending[0].ID, "host:root"); err != nil {
		t.Fatal(err)
	}
	_, err = poisoned.DropOutbox(w.ctx, pending[0].ID, "host:root")
	code(t, err, problem.NotFound)
	w.svc = good
	if err := w.svc.DeliverAudit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.svc.OutboxHealth(w.ctx); err != nil {
		t.Fatalf("after the drop: %v", err)
	}
	dropped := w.events(authn.EventOutboxDropped)
	if len(dropped) != 1 || dropped[0].Fields["entry_event"] != audit.EventAccountRecovered ||
		len(w.events(audit.EventAccountPasskeyAdded)) != 2 || len(w.events(audit.EventAccountRecovered)) != 0 {
		t.Fatalf("after the drop: %s", dump(w.audit.Entries()))
	}
	// The record says who dropped it and what: the stored entry, its hash, and the member it was about.
	f := dropped[0].Fields
	entry, _ := f["entry"].(string)
	sum := sha256.Sum256([]byte(entry))
	if f["by"] != "host:root" || !strings.Contains(entry, `"passkeys_removed"`) || f["entry_sha256"] != hex.EncodeToString(sum[:]) ||
		f["entry_user"] != string(w.owner) {
		t.Fatalf("drop record %s", dump(dropped[0]))
	}
}

// A recovery that rolls back after its entries are written leaves nothing in any workspace's log: they are in the
// outbox, in its transaction.
func TestRecoveryRolledBackLeavesNoAuditEntry(t *testing.T) {
	w := newWorld(t)
	first := w.mustEnrol()
	other := team.New(t, w.db).Workspace("other")
	team.New(t, w.db).Member(other, string(w.acct), "owner-elsewhere")
	before := w.accountEvents()

	// The enrolment's session can't be created: the recovery fails after removing, inserting and auditing.
	w.admin(`CREATE FUNCTION ` + w.ident("refuse") + `() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'refused'; END $$`)
	w.admin(`CREATE TRIGGER refuse BEFORE INSERT ON ` + w.ident("account_sessions") + ` FOR EACH ROW EXECUTE FUNCTION ` +
		w.ident("refuse") + `()`)
	if _, err := w.enrol(webauthntest.New(origin, rpID, webauthntest.ES256)); err == nil {
		t.Fatal("recovery succeeded without its session")
	}
	w.admin(`DROP TRIGGER refuse ON ` + w.ident("account_sessions"))
	if err := w.svc.DeliverAudit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if after := w.accountEvents(); after != before {
		t.Fatalf("a rolled-back recovery left %d entries: %s", after-before, dump(w.audit.Entries()))
	}
	if _, err := w.auth(first.Cookie); err != nil {
		t.Fatalf("a session ended by a recovery that didn't happen: %v", err)
	}
	if _, err := w.signIn(w.key); err != nil {
		t.Fatalf("the old passkey stopped working: %v", err)
	}
}

// enrolResponse prepares a recovery with key: the response to send to EnrolComplete.
func (w *world) enrolResponse(key *webauthntest.Key) core.WebAuthnResponse {
	w.t.Helper()
	opts, err := w.svc.EnrolOptions(w.ctx, core.EnrolRequest{Code: w.code()}, w.client)
	if err != nil {
		w.t.Fatal(err)
	}
	resp, err := key.Register(opts.PublicKey)
	if err != nil {
		w.t.Fatal(err)
	}
	return core.WebAuthnResponse{ChallengeID: opts.ChallengeID, Name: "new", Credential: resp}
}

// A sign-in whose passkey a recovery takes away while it runs doesn't leave a live session: the use is recorded,
// refusing a removed passkey, in the transaction that creates the session, with the account locked as a recovery
// locks it. A recovery that commits between the assertion's check and that transaction refuses the sign-in; one
// that starts while the transaction runs waits for it and ends the session.
func TestSignInRacingARecoveryLeavesNoSession(t *testing.T) {
	t.Run("recovery before the transaction", func(t *testing.T) {
		w := newWorld(t)
		w.mustEnrol()
		resp := w.enrolResponse(webauthntest.New(origin, rpID, webauthntest.ES256))
		defer authn.SetSignInHook(func(point string) {
			if point == "checked" {
				if _, err := w.svc.EnrolComplete(w.ctx, resp, w.client); err != nil {
					t.Errorf("recovery: %v", err)
				}
			}
		})()
		if s, err := w.signIn(w.key); err == nil {
			t.Fatalf("a removed passkey signed in (session %s)", s.Principal.WebSession)
		}
	})
	t.Run("recovery during the transaction", func(t *testing.T) {
		w := newWorld(t)
		w.mustEnrol()
		resp := w.enrolResponse(webauthntest.New(origin, rpID, webauthntest.ES256))
		f := team.New(t, w.db)
		done := make(chan error, 1)
		defer authn.SetSignInHook(func(point string) {
			if point != "recorded" {
				return
			}
			go func() { _, err := w.svc.EnrolComplete(w.ctx, resp, w.client); done <- err }()
			// Wait until the recovery waits for the account this transaction locked.
			deadline := time.Now().Add(10 * time.Second)
			for f.Count("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'") == 0 {
				if time.Now().After(deadline) {
					t.Error("the recovery never waited for the sign-in's lock")
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		})()
		s, err := w.signIn(w.key)
		if err != nil {
			t.Fatalf("sign-in before the recovery: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("recovery: %v", err)
		}
		if _, err := w.auth(s.Cookie); err == nil {
			t.Fatal("a live session admitted by a removed passkey")
		}
		rec := w.events(audit.EventAccountRecovered)
		if len(rec) != 1 || fmt.Sprint(rec[0].Fields["sessions_ended"]) != "2" {
			t.Fatalf("account.recovered %s", dump(rec))
		}
	})
}

// What admin enrol-code shows before it issues a recovery code: whose account the code is for, and the passkeys and
// live sessions spending it removes, in every workspace the account is a member of.
func TestRecoveryTarget(t *testing.T) {
	w := newWorld(t)
	tg, err := w.svc.RecoveryTarget(w.ctx, w.owner)
	if err != nil || tg.User != w.owner || tg.Account != string(w.acct) || tg.Handle != "owner" || tg.Name != "The Owner" ||
		tg.Passkeys != 0 || tg.Sessions != 0 || tg.Workspaces != 1 {
		t.Fatalf("before enrolment: %+v %v", tg, err)
	}
	w.mustEnrol()
	if _, err := w.signIn(w.key); err != nil {
		t.Fatal(err)
	}
	other := team.New(t, w.db).Workspace("other")
	team.New(t, w.db).Member(other, string(w.acct), "owner-elsewhere")
	if tg, err = w.svc.RecoveryTarget(w.ctx, w.owner); err != nil || tg.Passkeys != 1 || tg.Sessions != 2 || tg.Workspaces != 2 {
		t.Fatalf("after enrolment: %+v %v", tg, err)
	}
	// Expired sessions are not counted: they end nothing.
	w.clock.Advance(authn.DefaultAbsoluteTimeout + time.Minute)
	if tg, err = w.svc.RecoveryTarget(w.ctx, w.owner); err != nil || tg.Sessions != 0 {
		t.Fatalf("after expiry: %+v %v", tg, err)
	}
	managed := core.UserID(team.New(t, w.db).ManagedUser(string(w.wsp), "robot"))
	_, err = w.svc.RecoveryTarget(w.ctx, managed)
	code(t, err, problem.NotFound)
}
