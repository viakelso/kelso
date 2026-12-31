package policy

import (
	"context"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// What a person confirms about a broker group is a request with its id; they read its name. A caller who can't read the
// groups doesn't learn a name this way.
func TestShowNamesOfBrokerGroups(t *testing.T) {
	e := newPersonalEnv(t, nil)
	ctx := context.Background()
	id, unknown := ids.New(ids.PrefixBrokerGroup), ids.New(ids.PrefixBrokerGroup)
	if err := e.tx(ctx, e.ta, func(q *store.Queries) error {
		_, err := q.BrokerGroupInsert(ctx, store.BrokerGroupInsertParams{WorkspaceID: string(e.ta), ID: id, Name: "corp-vpn",
			Labels: []byte(`{}`), RequiredAssurance: "none", Now: e.clock.Now()})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	line := "Make a join token for broker group " + id + ", not " + unknown
	as := func(scope string) string {
		return e.s.ShowNames(core.WithPrincipal(ctx, core.Principal{Workspace: e.ta, Scopes: []string{scope}}), e.ta, []string{line})[0]
	}
	if got, want := as(core.ScopeAdminBrokers), "Make a join token for broker group corp-vpn, not "+unknown; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := as(core.ScopeOpsRead); got != line {
		t.Errorf("a caller without the right to read groups got %q", got)
	}
}
