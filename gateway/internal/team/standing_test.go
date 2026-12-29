package team_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/team"
)

// An owner offer is the offering owner's act: once they are no active owner (demoted, disabled or gone), the
// grantee can't take it.
func TestOwnerOfferEndsWithTheOfferersOwnership(t *testing.T) {
	for name, end := range map[string]func(e *env, offerer core.UserID) error{
		"demoted": func(e *env, offerer core.UserID) error {
			_, err := e.svc.RevokeRole(stepped(), e.as(e.owner), offerer, "owner")
			return err
		},
		"disabled": func(e *env, offerer core.UserID) error {
			st := core.UserDisabled
			_, err := e.svc.Update(stepped(), e.as(e.owner), offerer, nil, &st)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ctx := stepped()
			second, _ := e.member("sam", "owner", "admin")
			grantee, _ := e.member("ada", "admin")
			if ch, err := e.svc.GrantRole(ctx, e.as(second), grantee, "owner"); err != nil || !ch.Offered {
				t.Fatalf("offer: %+v %v", ch, err)
			}
			if err := end(e, second); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.GrantRole(ctx, e.as(grantee), grantee, "owner"); code(err) != problem.LevelRequired {
				t.Fatalf("took the offer of a former owner: %v", err)
			}
			if u, _ := e.svc.User(ctx, e.as(e.owner), grantee); len(u.Roles) != 1 || u.Roles[0] != "admin" {
				t.Fatalf("roles = %v", u.Roles)
			}
		})
	}
}

// A per-invite lifetime is at most the workspace's invite lifetime (29 Invitations: 7 days by default).
func TestInviteTTLAtMostTheLifetime(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	if _, err := e.svc.Invite(ctx, e.as(e.owner), "member", 365*24*time.Hour); code(err) != problem.InvalidInput {
		t.Fatalf("a year-long invite: %v", err)
	}
	if _, err := e.svc.Invite(ctx, e.as(e.owner), "member", 1<<62); code(err) != problem.InvalidInput {
		t.Fatalf("an endless invite: %v", err)
	}
	e.exec(`UPDATE workspaces SET invite_ttl_s = 3600 WHERE workspace_id = $1`, string(e.wsp))
	if _, err := e.svc.Invite(ctx, e.as(e.owner), "member", 2*time.Hour); code(err) != problem.InvalidInput {
		t.Fatalf("over the workspace's setting: %v", err)
	}
	if _, err := e.svc.Invite(ctx, e.as(e.owner), "member", time.Hour); err != nil {
		t.Fatal(err)
	}
}

// A disabled member can't step around the disable with another invite: their account holds a membership here.
func TestAcceptRefusesADisabledMembersAccount(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	u, acc := e.member("bob", "member")
	st := core.UserDisabled
	if _, err := e.svc.Update(ctx, e.as(e.owner), u, nil, &st); err != nil {
		t.Fatal(err)
	}
	inv, err := e.svc.Invite(ctx, e.as(e.owner), "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.JoinWithAccount(ctx, e.wsp, inv.Token, acc); code(err) != problem.Conflict {
		t.Fatalf("a disabled member's account accepted: %v", err)
	}
	if n := e.scalar(`SELECT count(*) FROM users WHERE workspace_id = $1 AND account_id = $2`, string(e.wsp), string(acc)).(int64); n != 1 {
		t.Fatalf("memberships of the account = %d", n)
	}
	if _, err := e.svc.Lookup(ctx, e.wsp, inv.Token); err != nil {
		t.Fatalf("the refused accept spent the invite: %v", err)
	}
	// After leaving, the account may join again: a new membership.
	if _, err := e.svc.RemoveUser(ctx, e.as(e.owner), u); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.JoinWithAccount(ctx, e.wsp, inv.Token, acc); err != nil {
		t.Fatalf("rejoin: %v", err)
	}
}

// The open invites a manager created end when they can no longer invite: removed, gone, disabled or no longer an
// owner or admin. They saw the tokens, and an invite is a bearer link.
func TestInvitesEndWithTheirCreatorsStanding(t *testing.T) {
	for name, end := range map[string]func(e *env, admin core.UserID) error{
		"removed": func(e *env, admin core.UserID) error {
			_, err := e.svc.RemoveUser(stepped(), e.as(e.owner), admin)
			return err
		},
		"left": func(e *env, admin core.UserID) error {
			_, err := e.svc.LeaveSelf(stepped(), e.as(admin))
			return err
		},
		"disabled": func(e *env, admin core.UserID) error {
			st := core.UserDisabled
			_, err := e.svc.Update(stepped(), e.as(e.owner), admin, nil, &st)
			return err
		},
		"demoted": func(e *env, admin core.UserID) error {
			_, err := e.svc.RevokeRole(stepped(), e.as(e.owner), admin, "admin")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ctx := stepped()
			admin, _ := e.member("ada", "admin", "member")
			inv, err := e.svc.Invite(ctx, e.as(admin), "admin", 0)
			if err != nil {
				t.Fatal(err)
			}
			kept, err := e.svc.Invite(ctx, e.as(e.owner), "member", 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := end(e, admin); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.Lookup(ctx, e.wsp, inv.Token); code(err) != problem.InviteInvalid {
				t.Fatalf("the former admin's invite: %v", err)
			}
			if _, _, err := e.joinNew(ctx, e.wsp, inv.Token, "Mallory"); code(err) != problem.InviteInvalid {
				t.Fatalf("accepted the former admin's invite: %v", err)
			}
			if _, err := e.svc.Lookup(ctx, e.wsp, kept.Token); err != nil {
				t.Fatalf("another manager's invite: %v", err)
			}
			id, _, _ := team.ParseInvite(inv.Token)
			if n := e.scalar(`SELECT count(*) FROM `+e.db.IdentitySchema+`.credential_locators WHERE kind = 'invite' AND public_id = $1`, string(id)).(int64); n != 0 {
				t.Fatalf("locators = %d", n)
			}
			if len(e.events("invite.revoked")) != 1 {
				t.Fatalf("invite.revoked entries = %d", len(e.events("invite.revoked")))
			}
		})
	}
	// A demotion that leaves the user a manager (owner and admin, losing admin) keeps their invites.
	e := newEnv(t)
	ctx := stepped()
	second, _ := e.member("sam", "owner", "admin")
	inv, err := e.svc.Invite(ctx, e.as(second), "member", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RevokeRole(ctx, e.as(e.owner), second, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Lookup(ctx, e.wsp, inv.Token); err != nil {
		t.Fatalf("an owner's invite: %v", err)
	}
}

// The reconcile ends only index rows it knows to be stale: a membership whose workspace side it didn't read (written
// after it read that side, by an accept running alongside) keeps its index row.
func TestReconcileKeepsAMembershipItDidntRead(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	acc := e.fix.Account("Nora")
	ghost := ids.New(ids.PrefixUser)
	e.fix.IndexOnly(string(e.wsp), acc, ghost)
	if _, err := e.svc.Reconcile(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	if st := e.scalar(`SELECT status FROM `+e.db.IdentitySchema+`.memberships WHERE user_id = $1`, ghost).(string); st != "active" {
		t.Fatalf("index status = %s", st)
	}
	// The workspace side lands: the membership is whole.
	e.exec(`INSERT INTO users (workspace_id, id, handle, display_name, account_id) VALUES ($1, $2, 'nora', 'Nora', $3)`,
		string(e.wsp), ghost, acc)
	if got, err := store.CheckMembership(ctx, e.st, e.idn, acc, e.wsp); err != nil || string(got) != ghost {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
}
