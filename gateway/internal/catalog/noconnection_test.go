package catalog_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// A login that follows an empty bundle carries a list that allows nothing. Read as an empty list it would see everything.
func TestALoginWithoutAConnectionSeesNone(t *testing.T) {
	ctx := context.Background()
	c := catalog.New(registry(t), conns{conn("con_team", "team", "shared", "", catalog.StatusActive)}, nil)
	p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
	if ops, err := c.Ops(ctx, p); err != nil || len(ops) == 0 {
		t.Fatalf("without a limit: %d ops, %v", len(ops), err)
	}
	p.Constraints.Connections = []string{core.NoConnection}
	if _, err := c.Connection(ctx, p, "team"); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("the connection: %v", err)
	}
	if _, _, err := c.Resolve(ctx, p, "con_team", "github.repo.get", 0); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("an op: %v", err)
	}
	if ops, _ := c.Ops(ctx, p); len(ops) != 0 {
		t.Errorf("%d ops", len(ops))
	}
}
