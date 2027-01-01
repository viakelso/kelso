package team_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/pkg/manifest"
)

// noLineage is the lineage of creators whose tokens have all ended, so the keeper renews.
type noLineage struct{}

func (noLineage) CheckLineage(context.Context, core.WorkspaceID, core.FamilyID, core.Descriptor) (core.Principal, error) {
	return core.Principal{}, errors.New("ended")
}

// A draft that kelso stops renewing posts by itself. So whoever made it may be ended, or lose the connection, and it is renewed all
// the same, while that one can use the connection for nothing else. A connection that is stopped, or that is another's own, isn't used.
func TestDraftsAreRenewedWhoeverStillSeesTheConnection(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	mf, err := manifests.Get(slack.ID, slack.Major)
	if err != nil {
		t.Fatal(err)
	}
	man, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: man, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	cat := catalog.New(reg, routing.NewConnections(e.st.WithWorkspace), nil)
	cat.UseMembership(team.NewMembership(e.st))
	kept := keeper.Store{Tx: e.st.WithWorkspace}
	sent := map[core.ConnectionID]int{}
	acts := e.clock.Now().Add(100 * 24 * time.Hour).UTC()
	pl, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: cat, Policy: &fakes.PolicyEngine{}, Approvals: &fakes.ApprovalService{}, Filter: &fakes.ContentFilter{},
		FieldMaps: cat, Audit: e.audit, Keeps: kept, Tx: e.st.WithWorkspace, Clock: e.clock,
		Runtime: &fakes.OpRuntime{Func: func(r core.RunRequest) (core.RunResult, error) {
			sent[r.Def.Connection.ID]++
			out, err := json.Marshal(slack.Draft{ID: "Q2", Channel: "C1", PostsAt: acts.Format(time.RFC3339), RenewsAt: acts.Add(-7 * 24 * time.Hour).Format(time.RFC3339)})
			return core.RunResult{Output: out, Status: 200}, err
		}}})
	if err != nil {
		t.Fatal(err)
	}
	k, err := keeper.New(keeper.Config{Items: kept, Renewer: pl, Lineage: noLineage{}, Clock: e.clock, InUse: core.AlwaysInUse, MayEnd: core.AlwaysEnds,
		MayKeep: core.AlwaysUsable})
	if err != nil {
		t.Fatal(err)
	}
	group, brk := e.broker()
	con := func(scope string, owner core.UserID) core.ConnectionID {
		id := e.connection(group, brk, scope, owner)
		e.exec(`UPDATE connections SET connector = 'slack' WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(id))
		return id
	}
	e.exec(`UPDATE workspaces SET shared_person_accounts = true WHERE workspace_id = $1`, string(e.wsp))
	bob, _ := e.member("bob", "member")
	ann, _ := e.member("ann", "member")
	for _, c := range []struct {
		name    string
		con     core.ConnectionID
		by      func(core.ConnectionID) core.Principal
		after   func(core.ConnectionID, core.Principal)
		renewed bool
	}{
		{"an agent of the workspace was ended", con("shared", ""), func(c core.ConnectionID) core.Principal { return e.workspaceAgent(false, c) },
			func(_ core.ConnectionID, p core.Principal) {
				e.exec(`UPDATE agents SET status = 'revoked' WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(p.ID))
			}, true},
		{"the connection was taken from it", con("shared", ""), func(c core.ConnectionID) core.Principal { return e.workspaceAgent(false, c) },
			func(c core.ConnectionID, p core.Principal) {
				e.exec(`DELETE FROM agent_connections WHERE workspace_id = $1 AND agent_id = $2 AND connection_id = $3`, string(e.wsp), string(p.ID), string(c))
			}, true},
		{"a person was taken off the member list", con("shared", ""), func(core.ConnectionID) core.Principal { return e.as(bob) },
			func(c core.ConnectionID, _ core.Principal) {
				storetest.AddConnectionMember(t, e.db, string(e.wsp), string(c), string(ann), "")
			}, true},
		{"the connection was disabled", con("shared", ""), func(core.ConnectionID) core.Principal { return e.as(bob) },
			func(c core.ConnectionID, _ core.Principal) {
				e.exec(`UPDATE connections SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(c))
			}, false},
		{"another's own connection", con("personal", ann), func(core.ConnectionID) core.Principal { return e.as(bob) },
			func(core.ConnectionID, core.Principal) {}, false},
	} {
		p := c.by(c.con)
		var chain []string
		for _, id := range p.Chain.IDs {
			chain = append(chain, string(id))
		}
		now := e.clock.Now()
		if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
			return q.KeptPut(ctx, store.KeptPutParams{WorkspaceID: string(e.wsp), ConnectionID: string(c.con), Op: "slack.draft.renew", Item: "Q1",
				Input:   json.RawMessage(`{"channel":"C1","id":"Q1","posts_at":"` + acts.Format(time.RFC3339) + `","digest":"d"}`),
				RenewAt: now, ActsAt: &acts, CallID: "call_x", Chain: chain, Consumer: "kelso", Now: now})
		}); err != nil {
			t.Fatal(err)
		}
		c.after(c.con, p)
		n, err := k.Sweep(ctx, e.wsp)
		if err != nil || (n == 1) != c.renewed || (sent[c.con] == 1) != c.renewed {
			t.Errorf("%s: renewed %d, sent %d (%v), want %v", c.name, n, sent[c.con], err, c.renewed)
		}
		if _, _, err := cat.Resolve(ctx, p, string(c.con), "slack.draft.create", 0); err == nil || c.renewed && code(err) != problem.NotFound {
			t.Errorf("%s: its maker can still use the connection: %v", c.name, err)
		}
		// What failed is tried again later, which the next case must not see.
		e.exec(`DELETE FROM kept_items WHERE workspace_id = $1`, string(e.wsp))
	}
}
