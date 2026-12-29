package team_test

import (
	"slices"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
)

func TestRolesAdminsAndOwners(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	admin, _ := e.member("ada", "admin")
	member, _ := e.member("bob", "member")

	if _, err := e.svc.GrantRole(ctx, e.as(member), admin, "approver"); code(err) != problem.LevelRequired {
		t.Fatalf("a member grants: %v", err)
	}
	ch, err := e.svc.GrantRole(ctx, e.as(admin), member, "approver")
	if err != nil || !ch.Changed {
		t.Fatalf("admin grants approver: %+v %v", ch, err)
	}
	if ch, err = e.svc.GrantRole(ctx, e.as(admin), member, "approver"); err != nil || ch.Changed {
		t.Fatalf("granting a held role again: %+v %v", ch, err)
	}
	if _, err := e.svc.GrantRole(ctx, e.as(admin), member, "superuser"); code(err) != problem.NotFound {
		t.Fatalf("an unknown role: %v", err)
	}
	// An admin can't change an owner: neither its roles nor owner itself.
	if _, err := e.svc.GrantRole(ctx, e.as(admin), e.owner, "auditor"); code(err) != problem.LevelRequired {
		t.Fatalf("admin grants to an owner: %v", err)
	}
	if _, err := e.svc.RevokeRole(ctx, e.as(admin), e.owner, "owner"); code(err) != problem.LevelRequired {
		t.Fatalf("admin demotes an owner: %v", err)
	}
	if _, err := e.svc.GrantRole(ctx, e.as(admin), admin, "owner"); code(err) != problem.LevelRequired {
		t.Fatalf("admin takes owner without an offer: %v", err)
	}
	// The last owner can't be demoted, even by themselves.
	if _, err := e.svc.RevokeRole(ctx, e.as(e.owner), e.owner, "owner"); code(err) != problem.LastOwner {
		t.Fatalf("last owner demoted: %v", err)
	}
	if _, err := e.svc.RevokeRole(ctx, e.as(admin), member, "approver"); err != nil {
		t.Fatal(err)
	}
}

func TestOwnerTakesTwoPeople(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	admin, _ := e.member("ada", "admin")
	member, _ := e.member("bob", "member")

	if _, err := e.svc.GrantRole(ctx, e.as(e.owner), member, "owner"); code(err) != problem.InvalidInput {
		t.Fatalf("owner offered to a non-admin: %v", err)
	}
	ch, err := e.svc.GrantRole(ctx, e.as(e.owner), admin, "owner")
	if err != nil || !ch.Offered || ch.Changed {
		t.Fatalf("offer: %+v %v", ch, err)
	}
	u, _ := e.svc.User(ctx, e.as(e.owner), admin)
	if slices.Contains(u.Roles, "owner") {
		t.Fatal("an offer granted owner by itself")
	}
	// The grantee takes it with their own request.
	if ch, err = e.svc.GrantRole(ctx, e.as(admin), admin, "owner"); err != nil || !ch.Changed {
		t.Fatalf("take: %+v %v", ch, err)
	}
	if u, _ = e.svc.User(ctx, e.as(e.owner), admin); !slices.Contains(u.Roles, "owner") {
		t.Fatalf("roles = %v", u.Roles)
	}
	// Now two owners: either may be demoted, not both.
	if _, err := e.svc.RevokeRole(ctx, e.as(admin), e.owner, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RevokeRole(ctx, e.as(admin), admin, "owner"); code(err) != problem.LastOwner {
		t.Fatalf("second demotion: %v", err)
	}
}

func TestOwnerOfferExpires(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	admin, _ := e.member("ada", "admin")
	if _, err := e.svc.GrantRole(ctx, e.as(e.owner), admin, "owner"); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(8 * 24 * time.Hour)
	if _, err := e.svc.GrantRole(ctx, e.as(admin), admin, "owner"); code(err) != problem.LevelRequired {
		t.Fatalf("an expired offer: %v", err)
	}
}

// Two owners demoting each other at once leave one owner: the owner bindings' lock serialises the checks.
func TestConcurrentDemotionsLeaveAnOwner(t *testing.T) {
	for range 5 {
		e := newEnv(t)
		ctx := stepped()
		second, _ := e.member("ada", "owner", "admin")
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Go(func() { _, errs[0] = e.svc.RevokeRole(ctx, e.as(e.owner), second, "owner") })
		wg.Go(func() { _, errs[1] = e.svc.RevokeRole(ctx, e.as(second), e.owner, "owner") })
		wg.Wait()
		n := e.scalar(`SELECT count(*) FROM role_bindings b JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
			WHERE b.workspace_id = $1 AND r.name = 'owner'`, string(e.wsp)).(int64)
		if n != 1 {
			t.Fatalf("owners left = %d (errs %v)", n, errs)
		}
		if (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("errs = %v, want exactly one refused", errs)
		}
		// The second sees the first's change: as last_owner, or, when the first demoted it already, as a caller who
		// is no owner any more.
		for _, err := range errs {
			if err != nil && code(err) != problem.LastOwner && code(err) != problem.LevelRequired {
				t.Fatalf("err = %v", err)
			}
		}
	}
}

var _ = core.UserActive
