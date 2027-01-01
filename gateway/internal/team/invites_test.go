package team_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/team"
)

func TestInviteShapeAndStorage(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.member("ada", "admin")
	inv, err := e.svc.Invite(ctx, e.as(admin), "member", 0)
	if err != nil {
		t.Fatal(err)
	}
	id, secret, err := team.ParseInvite(inv.Token)
	if err != nil || id != inv.ID || !strings.HasPrefix(inv.Token, "kelso_inv_inv_") {
		t.Fatalf("token %q: %v", inv.Token, err)
	}
	if got := inv.ExpiresAt.Sub(e.clock.Now()); got != team.DefaultInviteTTL {
		t.Fatalf("lifetime = %v", got)
	}
	// Only the secret's hash is stored, never the token or the secret.
	stored := e.scalar(`SELECT secret_hash FROM invites WHERE id = $1`, string(id)).([]byte)
	if len(stored) != 32 || strings.Contains(string(stored), secret) {
		t.Fatalf("stored = %x", stored)
	}
	// The locator is written with it, on the identity side.
	if n := e.scalar(`SELECT count(*) FROM `+e.db.IdentitySchema+`.credential_locators WHERE kind = 'invite' AND public_id = $1`, string(id)).(int64); n != 1 {
		t.Fatalf("locators = %d", n)
	}
	if u := e.svc.InviteURL(inv.Token); u != "https://gw.test/invite#"+inv.Token {
		t.Fatalf("url = %q", u)
	}
	// Longer than the workspace's lifetime: refused, naming the lifetime in words, not as a Go duration ("168h0m0s").
	if _, err := e.svc.Invite(ctx, e.as(admin), "member", 8*24*time.Hour); code(err) != problem.InvalidInput ||
		!strings.Contains(err.Error(), "the workspace's invite lifetime, 7 days") {
		t.Fatalf("an invite longer than the lifetime: %v", err)
	}
	if _, err := e.svc.Invite(ctx, e.as(admin), "owner", 0); code(err) != problem.InvalidInput {
		t.Fatalf("invite as owner: %v", err)
	}
	member, _ := e.member("bob", "member")
	if _, err := e.svc.Invite(ctx, e.as(member), "member", 0); code(err) != problem.LevelRequired {
		t.Fatalf("a member invites: %v", err)
	}
	if len(e.events("user.invited")) != 1 {
		t.Fatal("no user.invited entry")
	}
	for _, en := range e.audit.Entries() {
		for _, v := range en.Fields {
			if s, ok := v.(string); ok && strings.Contains(s, secret) {
				t.Fatalf("the secret is in %s", en.Event)
			}
		}
	}
}

func TestInviteLookupAndInvalid(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	inv, err := e.svc.Invite(ctx, e.as(e.owner), "admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	o, err := e.svc.Lookup(ctx, e.wsp, inv.Token)
	if err != nil || o.Workspace != "Acme" || o.Role != "admin" || o.IdPRequired {
		t.Fatalf("offer = %+v %v", o, err)
	}
	id, secret, _ := team.ParseInvite(inv.Token)
	for name, tok := range map[string]string{
		"garbage":      "kelso_inv_nope",
		"wrong secret": team.FormatInvite(id, strings.Repeat("A", len(secret))),
		"unknown id":   team.FormatInvite(core.InviteID("inv_aaaaaaaaaaaaaaaaaaaaaaaaaa"), secret),
	} {
		if _, err := e.svc.Lookup(ctx, e.wsp, tok); code(err) != problem.InviteInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.clock.Advance(time.Hour)
	if _, err := e.svc.Lookup(ctx, e.wsp, inv.Token); code(err) != problem.InviteInvalid {
		t.Fatalf("expired: %v", err)
	}
	if _, _, err := e.joinNew(ctx, e.wsp, inv.Token, "Late"); code(err) != problem.InviteInvalid {
		t.Fatalf("accept expired: %v", err)
	}
}

func TestInviteRevoked(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	inv, err := e.svc.Invite(ctx, e.as(e.owner), "member", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeInvite(ctx, e.as(e.owner), inv.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeInvite(ctx, e.as(e.owner), inv.ID); code(err) != problem.NotFound {
		t.Fatalf("revoke twice: %v", err)
	}
	if _, _, err := e.joinNew(ctx, e.wsp, inv.Token, "Eve"); code(err) != problem.InviteInvalid {
		t.Fatalf("accept revoked: %v", err)
	}
	if len(e.events("invite.revoked")) != 1 {
		t.Fatal("no invite.revoked entry")
	}
	list, err := e.svc.Invites(ctx, e.as(e.owner))
	if err != nil || len(list) != 1 || list[0].RevokedAt == nil || list[0].Token != "" {
		t.Fatalf("invites = %+v %v", list, err)
	}
}

// Accepting without an account creates exactly one account and one membership, both sides; the invite works once.
func TestJoinAsNewAccountOnce(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	inv, err := e.svc.Invite(ctx, e.as(e.owner), "member", 0)
	if err != nil {
		t.Fatal(err)
	}
	acc, u, err := e.joinNew(ctx, e.wsp, inv.Token, "Carol Smith")
	if err != nil {
		t.Fatal(err)
	}
	if u.Account != acc || u.Status != core.UserActive || len(u.Roles) != 1 || u.Roles[0] != "member" {
		t.Fatalf("user = %+v", u)
	}
	got, err := store.CheckMembership(ctx, e.st, e.idn, string(acc), e.wsp)
	if err != nil || got != u.ID {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
	if _, _, err := e.joinNew(ctx, e.wsp, inv.Token, "Mallory"); code(err) != problem.InviteInvalid {
		t.Fatalf("second accept: %v", err)
	}
	if n := e.scalar(`SELECT count(*) FROM ` + e.db.IdentitySchema + `.accounts`).(int64); n != 2 { // the owner's and Carol's
		t.Fatalf("accounts = %d", n)
	}
	if len(e.events("user.joined")) != 1 {
		t.Fatal("no user.joined entry")
	}
}

// Concurrent accepts of one invite: exactly one wins, one account, one membership.
func TestAcceptConcurrent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	inv, err := e.svc.Invite(ctx, e.as(e.owner), "member", 0)
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { _, _, errs[i] = e.joinNew(ctx, e.wsp, inv.Token, "Racer") })
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case code(err) != problem.InviteInvalid:
			t.Errorf("err = %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d accepts succeeded", ok)
	}
	if c := e.scalar(`SELECT count(*) FROM ` + e.db.IdentitySchema + `.accounts`).(int64); c != 2 {
		t.Fatalf("accounts = %d", c)
	}
	if c := e.scalar(`SELECT count(*) FROM users WHERE workspace_id = $1`, string(e.wsp)).(int64); c != 2 {
		t.Fatalf("users = %d", c)
	}
}

// Accepting with a signed-in account adds a membership to it and creates no account.
func TestJoinWithAccountOnce(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	acc := core.AccountID(e.fix.Account("Dana"))
	inv, err := e.svc.Invite(ctx, e.as(e.owner), "auditor", 0)
	if err != nil {
		t.Fatal(err)
	}
	before := e.scalar(`SELECT count(*) FROM ` + e.db.IdentitySchema + `.accounts`).(int64)
	u, err := e.svc.JoinWithAccount(ctx, e.wsp, inv.Token, acc)
	if err != nil {
		t.Fatal(err)
	}
	if u.Account != acc || u.DisplayName != "Dana" {
		t.Fatalf("user = %+v", u)
	}
	if after := e.scalar(`SELECT count(*) FROM ` + e.db.IdentitySchema + `.accounts`).(int64); after != before {
		t.Fatalf("accounts %d -> %d", before, after)
	}
	if got, err := store.CheckMembership(ctx, e.st, e.idn, string(acc), e.wsp); err != nil || got != u.ID {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
	// A second invite for the same account: already a member.
	inv2, _ := e.svc.Invite(ctx, e.as(e.owner), "member", 0)
	if _, err := e.svc.JoinWithAccount(ctx, e.wsp, inv2.Token, acc); code(err) != problem.Conflict {
		t.Fatalf("accept as a member: %v", err)
	}
	if _, err := e.svc.Lookup(ctx, e.wsp, inv2.Token); err != nil {
		t.Fatalf("the refused accept spent the invite: %v", err)
	}
}

// A failed index write is repaired from the workspace side, which is authoritative.
func TestReconcileRepairsTheIndex(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u, acc := e.member("erin", "member")
	e.exec(`DELETE FROM `+e.db.IdentitySchema+`.memberships WHERE user_id = $1`, string(u))
	if _, err := store.CheckMembership(ctx, e.st, e.idn, string(acc), e.wsp); err == nil {
		t.Fatal("a one-sided membership admitted")
	}
	n, err := e.svc.Reconcile(ctx, e.wsp)
	if err != nil || n != 1 {
		t.Fatalf("reconcile = %d, %v", n, err)
	}
	if got, err := store.CheckMembership(ctx, e.st, e.idn, string(acc), e.wsp); err != nil || got != u {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
	// A users row that left while its index row stayed active: the index row ends.
	e.exec(`UPDATE users SET status = 'left', left_at = now() WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(u))
	if n, err = e.svc.Reconcile(ctx, e.wsp); err != nil || n != 1 {
		t.Fatalf("reconcile = %d, %v", n, err)
	}
	if st := e.scalar(`SELECT status FROM `+e.db.IdentitySchema+`.memberships WHERE user_id = $1`, string(u)).(string); st != "ended" {
		t.Fatalf("index status = %s", st)
	}
	if n, err = e.svc.Reconcile(ctx, e.wsp); err != nil || n != 0 {
		t.Fatalf("a second reconcile = %d, %v", n, err)
	}
}

// A member whose index row can't be written, and never will be, keeps none of the others.
func TestReconcileGoesOnBehindAFailure(t *testing.T) {
	e := newEnv(t)
	var users []string
	for _, h := range []string{"ada", "bob", "cleo"} {
		u, _ := e.member(h, "member")
		users = append(users, string(u))
	}
	slices.Sort(users)
	idx := e.db.IdentitySchema + ".memberships"
	e.exec(`DELETE FROM `+idx+` WHERE user_id = ANY($1)`, users)
	e.exec(`CREATE FUNCTION ` + e.db.IdentitySchema + `.stuck() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'stuck'; END $$`)
	e.exec(`CREATE TRIGGER stuck BEFORE INSERT ON ` + idx + ` FOR EACH ROW WHEN (NEW.user_id = '` + users[0] + `') EXECUTE FUNCTION ` +
		e.db.IdentitySchema + `.stuck()`)
	n, err := e.svc.Reconcile(t.Context(), e.wsp)
	if n != 2 || err == nil || !strings.Contains(err.Error(), users[0]) || strings.Contains(err.Error(), users[1]) {
		t.Errorf("%d rows, %v; want the two others, and the first named", n, err)
	}
	e.exec(`DROP TRIGGER stuck ON ` + idx)
	if n, err := e.svc.Reconcile(t.Context(), e.wsp); n != 1 || err != nil {
		t.Errorf("when nothing keeps it any more: %d rows, %v", n, err)
	}
}

// What happens while the repairs run counts: somebody who leaves before their turn gets no index row, and an account whose membership
// ended elsewhere keeps the sign-in it has made since.
func TestReconcileSeesWhatHappensMeanwhile(t *testing.T) {
	e := newEnv(t)
	accounts := map[string]string{}
	var users []string
	for _, h := range []string{"ada", "bob", "cleo"} {
		u, acc := e.member(h, "member")
		users, accounts[string(u)] = append(users, string(u)), string(acc)
	}
	slices.Sort(users)
	first, leaves, ended := users[0], users[1], users[2]
	idx, sess := e.db.IdentitySchema+".memberships", ids.New("wss_")
	e.exec(`DELETE FROM `+idx+` WHERE user_id = ANY($1)`, []string{first, leaves})
	e.exec(`UPDATE users SET status = 'left', left_at = now() WHERE workspace_id = $1 AND id = $2`, string(e.wsp), ended)
	e.exec(`INSERT INTO `+e.db.IdentitySchema+`.account_sessions (id, id_hash, account_id, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, now() + interval '1 hour', now() + interval '1 day')`, sess, []byte(sess), accounts[ended])
	e.exec(`INSERT INTO `+e.db.IdentitySchema+`.session_grants (session_id, workspace_id, method, expires_at)
		VALUES ($1, $2, 'passkey', now() + interval '1 day')`, sess, string(e.wsp))
	table := e.scalar(`SELECT current_schema()`).(string) + ".users"
	e.exec(`CREATE FUNCTION ` + e.db.IdentitySchema + `.meanwhile() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
		UPDATE ` + table + ` SET status = 'left', left_at = now() WHERE id = '` + leaves + `';
		UPDATE ` + idx + ` SET status = 'ended', ended_at = now() WHERE user_id = '` + ended + `';
		RETURN NEW; END $$`)
	e.exec(`CREATE TRIGGER meanwhile BEFORE INSERT ON ` + idx + ` FOR EACH ROW WHEN (NEW.user_id = '` + first + `') EXECUTE FUNCTION ` +
		e.db.IdentitySchema + `.meanwhile()`)
	if n, err := e.svc.Reconcile(t.Context(), e.wsp); n != 1 || err != nil {
		t.Errorf("%d rows, %v; want the first one's", n, err)
	}
	if n := e.scalar(`SELECT count(*) FROM `+idx+` WHERE user_id = $1`, leaves).(int64); n != 0 {
		t.Error("who left meanwhile has an index row")
	}
	if n := e.scalar(`SELECT count(*) FROM `+e.db.IdentitySchema+`.session_grants WHERE session_id = $1 AND ended_at IS NULL`, sess).(int64); n != 1 {
		t.Error("the sign-in made meanwhile ended")
	}
}

// An account that left and joined again as another user gets its new index row, whichever of the two users comes first.
func TestReconcileOfAnAccountThatCameBack(t *testing.T) {
	e := newEnv(t)
	for i := range 4 {
		old, acc := e.member(fmt.Sprint("old", i), "member")
		e.exec(`UPDATE users SET status = 'left', left_at = now() WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(old))
		e.fix.WorkspaceOnly(string(e.wsp), string(acc), fmt.Sprint("new", i), "member")
	}
	if n, err := e.svc.Reconcile(t.Context(), e.wsp); n != 8 || err != nil {
		t.Errorf("%d rows, %v; want 8", n, err)
	}
}

func TestAcceptNeedsIdentity(t *testing.T) {
	e := newEnv(t, func(c *team.Config) { c.Identity = nil })
	inv, err := e.svc.Invite(context.Background(), e.as(e.owner), "member", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.joinNew(context.Background(), e.wsp, inv.Token, "X"); code(err) != problem.Internal {
		t.Fatalf("accept without the identity side: %v", err)
	}
}
