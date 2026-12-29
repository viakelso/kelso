package catalog_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// The membership hook: without it a shared connection is everyone's; with it a shared connection with members is
// visible to them only, in resolution and in the ops list.
func TestMembershipNarrowsVisibility(t *testing.T) {
	ctx := context.Background()
	list := conns{conn("con_team", "team", "shared", "", catalog.StatusActive)}
	a := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	b := core.Principal{Workspace: "wsp_x", ID: "usr_b", Chain: core.Chain{IDs: []core.PrincipalID{"usr_b"}}}

	open := catalog.New(registry(t), list, nil)
	if _, _, err := open.Resolve(ctx, b, "team", "github.repo.get", 0); err != nil {
		t.Fatalf("no membership port: %v", err)
	}
	c := catalog.New(registry(t), list, nil)
	c.UseMembership(&fakes.Membership{Members: map[core.ConnectionID][]core.UserID{"con_team": {"usr_a"}}})
	if _, _, err := c.Resolve(ctx, a, "team", "github.repo.get", 0); err != nil {
		t.Fatalf("member: %v", err)
	}
	if _, _, err := c.Resolve(ctx, b, "team", "github.repo.get", 0); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("not a member: %v", err)
	}
	if ops, _ := c.Ops(ctx, b); len(ops) != 0 {
		t.Fatalf("a non-member lists %d ops", len(ops))
	}
}
