package team_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Joining by invite, the three ways (29 Invitations).

// joinNew accepts token for a new account named name (the registration's entry, without its passkey).
func (e *env) joinNew(ctx context.Context, wsp core.WorkspaceID, token, name string) (core.AccountID, core.TeamUser, error) {
	acc := core.AccountID(ids.New(ids.PrefixAccount))
	u, err := e.svc.JoinAsNewAccount(ctx, wsp, token, acc, name)
	return acc, u, err
}

func (e *env) upstreamMode() {
	e.t.Helper()
	e.exec(`UPDATE workspaces SET settings = jsonb_set(coalesce(settings, '{}'), '{confirmations}', '{"method": "upstream"}')
	        WHERE workspace_id = $1`, string(e.wsp))
}

func (e *env) count(table string) int64 {
	e.t.Helper()
	return e.scalar(`SELECT count(*) FROM ` + table).(int64)
}

func (e *env) invite(role string) core.Invite {
	e.t.Helper()
	inv, err := e.svc.Invite(context.Background(), e.as(e.owner), role, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	return inv
}

// An existing account joins with its own confirmation: a membership is added to it and no account is created; in
// a workspace that confirms at its provider, the passkey way is refused and the invite stays open.
func TestJoinWithAccount(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	acc := core.AccountID(e.fix.Account("Dana"))
	inv := e.invite("member")
	accounts := e.count(e.db.IdentitySchema + `.accounts`)
	u, err := e.svc.JoinWithAccount(ctx, e.wsp, inv.Token, acc)
	if err != nil {
		t.Fatal(err)
	}
	if u.Account != acc || u.DisplayName != "Dana" || e.count(e.db.IdentitySchema+`.accounts`) != accounts {
		t.Fatalf("user %+v; accounts %d -> %d", u, accounts, e.count(e.db.IdentitySchema+`.accounts`))
	}
	if got, err := store.CheckMembership(ctx, e.st, e.idn, string(acc), e.wsp); err != nil || got != u.ID {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
	if _, err := e.svc.JoinWithAccount(ctx, e.wsp, inv.Token, core.AccountID(e.fix.Account("Eve"))); code(err) != problem.InviteInvalid {
		t.Fatalf("the invite twice: %v", err)
	}
	e.upstreamMode()
	inv2 := e.invite("member")
	if _, err := e.svc.JoinWithAccount(ctx, e.wsp, inv2.Token, core.AccountID(e.fix.Account("Finn"))); code(err) != problem.ConfirmationMethodMismatch {
		t.Fatalf("a passkey join in upstream mode: %v", err)
	}
	if _, err := e.svc.Lookup(ctx, e.wsp, inv2.Token); err != nil {
		t.Fatalf("the refused join spent the invite: %v", err)
	}
	if _, err := e.svc.JoinWithAccount(ctx, e.wsp, inv2.Token, core.AccountID(ids.New(ids.PrefixAccount))); code(err) != problem.NotFound {
		t.Fatalf("an unknown account: %v", err)
	}
}

// A passkey registration by invite creates exactly the account its ceremony named, once; an existing account's id
// is refused (that would attach a membership to it without its confirmation).
func TestJoinAsNewAccount(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	inv := e.invite("member")
	existing := core.AccountID(e.fix.Account("Dana"))
	if _, err := e.svc.JoinAsNewAccount(ctx, e.wsp, inv.Token, existing, "Dana"); code(err) != problem.Conflict {
		t.Fatalf("an existing account as new: %v", err)
	}
	accounts := e.count(e.db.IdentitySchema + `.accounts`)
	acc := core.AccountID(ids.New(ids.PrefixAccount))
	u, err := e.svc.JoinAsNewAccount(ctx, e.wsp, inv.Token, acc, "Carol")
	if err != nil {
		t.Fatal(err)
	}
	if u.Account != acc || e.count(e.db.IdentitySchema+`.accounts`) != accounts+1 {
		t.Fatalf("user %+v; accounts %d -> %d", u, accounts, e.count(e.db.IdentitySchema+`.accounts`))
	}
	if got, err := store.CheckMembership(ctx, e.st, e.idn, string(acc), e.wsp); err != nil || got != u.ID {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
	e.upstreamMode()
	inv2 := e.invite("member")
	if _, err := e.svc.JoinAsNewAccount(ctx, e.wsp, inv2.Token, core.AccountID(ids.New(ids.PrefixAccount)), "Gus"); code(err) != problem.ConfirmationMethodMismatch {
		t.Fatalf("a registration in upstream mode: %v", err)
	}
}

// An invite's provider link: the challenge is begun with the token and spent once at the callback, the link runs in
// the transaction that writes the membership (a failed link leaves the invite open and no users row), and an invite
// revoked meanwhile joins nobody.
func TestJoinByInviteLink(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.upstreamMode() // the provider way works in either mode
	inv := e.invite("member")
	if _, err := e.svc.BeginInviteLink(ctx, e.wsp, "kelso_inv_nope", "Hal", time.Minute); code(err) != problem.InviteInvalid {
		t.Fatalf("begin with a bad token: %v", err)
	}
	ch, err := e.svc.BeginInviteLink(ctx, e.wsp, inv.Token, "Hal", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	users := e.count(`users`)
	boom := kelso.New(problem.Conflict, "this identity is linked already")
	if _, err := e.svc.JoinByInviteLink(ctx, e.wsp, ch, core.AccountID(ids.New(ids.PrefixAccount)),
		func(context.Context, *store.Queries, core.UserID) error { return boom }); !errors.Is(err, boom) && code(err) != problem.Conflict {
		t.Fatalf("a failed link: %v", err)
	}
	if e.count(`users`) != users {
		t.Fatal("a failed link left a users row")
	}
	if _, err := e.svc.Lookup(ctx, e.wsp, inv.Token); err != nil {
		t.Fatalf("a failed link spent the invite: %v", err)
	}
	// The failed callback rolled back the challenge's spend too; it is spent by the next callback, once.
	acc := core.AccountID(ids.New(ids.PrefixAccount))
	var linked core.UserID
	u, err := e.svc.JoinByInviteLink(ctx, e.wsp, ch, acc, func(_ context.Context, _ *store.Queries, user core.UserID) error {
		linked = user
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if u.Account != acc || u.DisplayName != "Hal" || linked != u.ID {
		t.Fatalf("user %+v, linked %s", u, linked)
	}
	if got, err := store.CheckMembership(ctx, e.st, e.idn, string(acc), e.wsp); err != nil || got != u.ID {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
	if _, err := e.svc.JoinByInviteLink(ctx, e.wsp, ch, core.AccountID(ids.New(ids.PrefixAccount)), nil); code(err) != problem.InviteInvalid {
		t.Fatalf("the challenge twice: %v", err)
	}
	// Revoked between the begin and the callback.
	inv2 := e.invite("member")
	ch2, err := e.svc.BeginInviteLink(ctx, e.wsp, inv2.Token, "Ida", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeInvite(ctx, e.as(e.owner), inv2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.JoinByInviteLink(ctx, e.wsp, ch2, core.AccountID(ids.New(ids.PrefixAccount)), nil); code(err) != problem.InviteInvalid {
		t.Fatalf("a revoked invite: %v", err)
	}
	// The challenge never outlives the invite or its own lifetime.
	inv3 := e.invite("member")
	ch3, err := e.svc.BeginInviteLink(ctx, e.wsp, inv3.Token, "Jo", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(2 * time.Minute)
	if _, err := e.svc.JoinByInviteLink(ctx, e.wsp, ch3, core.AccountID(ids.New(ids.PrefixAccount)), nil); code(err) != problem.InviteInvalid {
		t.Fatalf("an expired challenge: %v", err)
	}
	// A link challenge of a signed-in user is no invite's.
	other := e.scalar(`SELECT count(*) FROM confirm_challenges WHERE user_id IS NOT NULL`).(int64)
	if other != 0 {
		t.Fatalf("unexpected challenges: %d", other)
	}
}

// Concurrent callbacks of one invite's link join once.
func TestJoinByInviteLinkConcurrent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	inv := e.invite("member")
	var chs []core.ConfirmChallengeID
	for range 4 {
		ch, err := e.svc.BeginInviteLink(ctx, e.wsp, inv.Token, "Kim", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		chs = append(chs, ch)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for _, ch := range chs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.svc.JoinByInviteLink(ctx, e.wsp, ch, core.AccountID(ids.New(ids.PrefixAccount)), nil)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case code(err) != problem.InviteInvalid && code(err) != problem.Conflict:
				t.Errorf("join: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d joins", ok)
	}
	if n := e.scalar(`SELECT count(*) FROM users WHERE display_name = 'Kim'`).(int64); n != 1 {
		t.Fatalf("%d users", n)
	}
}

// An invite grants at most admin, whichever way it is accepted: owner is offered after joining, with the
// offering owner's step-up and the grantee's own confirmation (TestOwnerTakesTwoPeople).
func TestNoInviteGrantsOwner(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.Invite(context.Background(), e.as(e.owner), "owner", 0); code(err) != problem.InvalidInput {
		t.Fatalf("an owner invite: %v", err)
	}
	if n := e.count(`invites`); n != 0 {
		t.Fatalf("%d invites", n)
	}
}

// user.joined says which way the member joined: an existing account's passkey, a new account's registration, or a
// new account through the provider.
func TestUserJoinedNamesTheWay(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.svc.JoinWithAccount(ctx, e.wsp, e.invite("member").Token, core.AccountID(e.fix.Account("Dana"))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.joinNew(ctx, e.wsp, e.invite("member").Token, "Carol"); err != nil {
		t.Fatal(err)
	}
	ch, err := e.svc.BeginInviteLink(ctx, e.wsp, e.invite("member").Token, "Hal", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.JoinByInviteLink(ctx, e.wsp, ch, core.AccountID(ids.New(ids.PrefixAccount)), nil); err != nil {
		t.Fatal(err)
	}
	var ways []any
	for _, en := range e.events("user.joined") {
		ways = append(ways, en.Fields["via"])
	}
	if len(ways) != 3 || ways[0] != "account" || ways[1] != "registration" || ways[2] != "provider" {
		t.Fatalf("user.joined via = %v", ways)
	}
}
