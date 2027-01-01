package team_test

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/team"
)

// A leave narrows (14 Members leaving, step 4): when the only listed member of a shared connection leaves or is
// removed, the connection lists nobody who may use it; it never falls back to "everyone".
func TestSoleListedMemberLeavingDoesNotWiden(t *testing.T) {
	for name, end := range map[string]func(e *env, u core.UserID) error{
		"left": func(e *env, u core.UserID) error {
			_, err := e.svc.LeaveSelf(stepped(), e.as(u))
			return err
		},
		"removed": func(e *env, u core.UserID) error {
			_, err := e.svc.RemoveUser(stepped(), e.as(e.owner), u)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ctx := stepped()
			bob, _ := e.member("bob", "member")
			carol, _ := e.member("carol", "member")
			group, brk := e.broker()
			shared := e.connection(group, brk, "shared", "")
			if _, err := e.svc.SetMembers(ctx, e.as(e.owner), shared, false, []core.UserID{bob}, nil, nil); err != nil {
				t.Fatal(err)
			}
			m := team.NewMembership(e.st)
			if ok, err := m.Visible(ctx, e.as(carol), shared); err != nil || ok {
				t.Fatalf("carol before: %v %v", ok, err)
			}
			if err := end(e, bob); err != nil {
				t.Fatal(err)
			}
			for _, u := range []core.UserID{carol, bob, e.owner} {
				if ok, err := m.Visible(ctx, e.as(u), shared); err != nil || ok {
					t.Fatalf("%s sees the connection after bob went: %v %v", u, ok, err)
				}
			}
			got, err := e.svc.Members(ctx, e.as(e.owner), shared)
			if err != nil || got.Everyone || len(got.Users) != 0 {
				t.Fatalf("members after bob went = %+v %v", got, err)
			}
			// Giving it to someone again is a widening, with a step-up.
			if _, err := e.svc.SetMembers(ctx, e.as(e.owner), shared, false, []core.UserID{carol}, nil, nil); code(err) != problem.StepUpRequired {
				t.Fatalf("re-listing without a step-up: %v", err)
			}
		})
	}
}

// An invite holds only while its creator may invite: an accept checks the creator's standing under the invite's
// lock, so an invite that a demotion or disable didn't sweep (one written while it ran) still can't be used.
func TestAcceptChecksTheCreatorsStanding(t *testing.T) {
	for name, end := range map[string]func(e *env, admin core.UserID){
		// The role binding goes without the service's sweep, as a demotion racing the invite's insert leaves it.
		"demoted": func(e *env, admin core.UserID) {
			e.exec(`DELETE FROM role_bindings WHERE workspace_id = $1 AND user_id = $2`, string(e.wsp), string(admin))
		},
		"disabled": func(e *env, admin core.UserID) {
			e.exec(`UPDATE users SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(admin))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ctx := stepped()
			admin, _ := e.member("ada", "admin")
			inv, err := e.svc.Invite(ctx, e.as(admin), "admin", 0)
			if err != nil {
				t.Fatal(err)
			}
			end(e, admin)
			if _, err := e.svc.Lookup(ctx, e.wsp, inv.Token); code(err) != problem.InviteInvalid {
				t.Fatalf("lookup: %v", err)
			}
			if _, _, err := e.joinNew(ctx, e.wsp, inv.Token, "Mallory"); code(err) != problem.InviteInvalid {
				t.Fatalf("accepted an invite whose creator can't invite: %v", err)
			}
			if n := e.scalar(`SELECT count(*) FROM users WHERE workspace_id = $1 AND handle LIKE 'mallory%'`, string(e.wsp)).(int64); n != 0 {
				t.Fatalf("users written = %d", n)
			}
		})
	}
}

// When a leave's identity transaction failed, the reconcile ends the index row and the account's session grants
// for the workspace, and a rejoin works afterwards.
func TestReconcileEndsTheGrantsOfAStaleIndexRow(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	bob, acc := e.member("bob", "member")
	sess := ids.New("wss_")
	e.exec(`INSERT INTO `+e.db.IdentitySchema+`.account_sessions (id, id_hash, account_id, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, $3, now() + interval '1 hour', now() + interval '1 day')`, sess, []byte(sess), string(acc))
	e.exec(`INSERT INTO `+e.db.IdentitySchema+`.session_grants (session_id, workspace_id, method, expires_at)
		VALUES ($1, $2, 'passkey', now() + interval '1 day')`, sess, string(e.wsp))
	// The leave's workspace side committed; its identity side didn't run.
	e.exec(`UPDATE users SET status = 'left', left_at = now() WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(bob))
	if n, err := e.svc.Reconcile(ctx, e.wsp); err != nil || n != 1 {
		t.Fatalf("reconcile = %d, %v", n, err)
	}
	if n := e.scalar(`SELECT count(*) FROM `+e.db.IdentitySchema+`.session_grants WHERE session_id = $1 AND ended_at IS NULL`, sess).(int64); n != 0 {
		t.Fatal("the grant survived the reconcile")
	}
	inv, err := e.svc.Invite(ctx, e.as(e.owner), "member", 0)
	if err != nil {
		t.Fatal(err)
	}
	u, err := e.svc.JoinWithAccount(ctx, e.wsp, inv.Token, acc)
	if err != nil {
		t.Fatalf("rejoin: %v", err)
	}
	if got, err := store.CheckMembership(ctx, e.st, e.idn, string(acc), e.wsp); err != nil || got != u.ID {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
}

// Renaming a member is audited with the old and the new name.
func TestDisplayNameChangeIsAudited(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	bob, _ := e.member("bob", "member")
	before, err := e.svc.User(ctx, e.as(e.owner), bob)
	if err != nil {
		t.Fatal(err)
	}
	name := "Robert"
	if _, err := e.svc.Update(ctx, e.as(e.owner), bob, &name, nil); err != nil {
		t.Fatal(err)
	}
	ev := e.events("user.role_changed")
	if len(ev) != 1 || ev[0].Fields["display_name"] != "Robert" || ev[0].Fields["previous_display_name"] != before.DisplayName ||
		ev[0].Fields["user"] != string(bob) {
		t.Fatalf("user.role_changed = %+v", ev)
	}
}

// An owner offer ends with the grantee's standing: a demotion from admin or a disable drops it, and it doesn't come
// back when they are made admin again or re-enabled.
func TestOwnerOfferEndsWithTheGranteesStanding(t *testing.T) {
	for name, end := range map[string]func(e *env, u core.UserID) error{
		"demoted": func(e *env, u core.UserID) error {
			if _, err := e.svc.RevokeRole(stepped(), e.as(e.owner), u, "admin"); err != nil {
				return err
			}
			_, err := e.svc.GrantRole(stepped(), e.as(e.owner), u, "admin")
			return err
		},
		"disabled": func(e *env, u core.UserID) error {
			off, on := core.UserDisabled, core.UserActive
			if _, err := e.svc.Update(stepped(), e.as(e.owner), u, nil, &off); err != nil {
				return err
			}
			_, err := e.svc.Update(stepped(), e.as(e.owner), u, nil, &on)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			ctx := stepped()
			ada, _ := e.member("ada", "admin")
			if ch, err := e.svc.GrantRole(ctx, e.as(e.owner), ada, "owner"); err != nil || !ch.Offered {
				t.Fatalf("offer: %+v %v", ch, err)
			}
			if err := end(e, ada); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.GrantRole(ctx, e.as(ada), ada, "owner"); code(err) != problem.LevelRequired {
				t.Fatalf("took an offer made before the demotion or disable: %v", err)
			}
		})
	}
}
