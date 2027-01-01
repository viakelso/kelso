package admin_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// asAdmin is id's request with the admin's rights its session was given, whatever the workspace records of id now.
func (w *world) asAdmin(id core.PrincipalID) context.Context {
	return core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: id, Kind: ids.KindUser, Roles: []string{"admin"},
		Scopes: roleScopes("admin"), Chain: core.Chain{IDs: []core.PrincipalID{id}}})
}

func (w *world) setRole(user core.PrincipalID, role string, on bool) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		r, err := q.GetRoleByName(w.ctx, string(w.wsp), role)
		if err != nil {
			return err
		}
		if on {
			_, err = q.TeamGrantRole(w.ctx, string(w.wsp), ids.New(ids.PrefixRoleBinding), string(user), r.ID)
		} else {
			_, err = q.TeamRevokeRole(w.ctx, string(w.wsp), string(user), r.ID)
		}
		return err
	})
}

// Whoever makes a broker's join token or approves a broker is read as the workspace records them in that transaction,
// not as their session was given: an admin who was demoted or disabled since lets no machine in, and nothing is made or
// approved. An admin who still is goes on.
func TestBrokerRightsAreTheRightsOfNow(t *testing.T) {
	w := newWorld(t)
	ann, bob := w.join("ann"), w.join("bob")
	w.setRole(ann, store.RoleAdmin, true)
	w.setRole(bob, store.RoleAdmin, true)
	token := func(who core.PrincipalID) error {
		_, err := w.admin.CreateJoinToken(w.asAdmin(who), gen.CreateJoinTokenRequestObject{Group: "default"})
		return err
	}
	approve := func(who core.PrincipalID, b core.BrokerID) error {
		_, err := w.admin.ApproveBroker(w.asAdmin(who), gen.ApproveBrokerRequestObject{Broker: string(b),
			Body: &gen.ApproveBrokerJSONRequestBody{Sas: "apple-banana-cherry"}})
		return err
	}
	status := func(b core.BrokerID) string {
		var got string
		w.q(func(q *store.Queries) error {
			rows, err := q.BrokerGet(w.ctx, string(w.wsp), string(b))
			if err == nil && len(rows) == 1 {
				got = rows[0].Status
			}
			return err
		})
		return got
	}

	w.setRole(ann, store.RoleAdmin, false)
	w.q(func(q *store.Queries) error {
		_, err := q.TeamSetUserStatus(w.ctx, "disabled", time.Now(), string(w.wsp), string(bob))
		return err
	})
	pending := w.addBroker("pending")
	for _, who := range []core.PrincipalID{ann, bob} {
		if err := token(who); kelso.CodeOf(err) != problem.LevelRequired {
			t.Errorf("a join token by %s: %v", who, err)
		}
		if err := approve(who, pending); kelso.CodeOf(err) != problem.LevelRequired {
			t.Errorf("an approval by %s: %v", who, err)
		}
	}
	if w.broker.joinTokens != 0 || status(pending) != "pending" {
		t.Fatalf("%d join tokens made, the broker is %s", w.broker.joinTokens, status(pending))
	}

	w.setRole(ann, store.RoleAdmin, true)
	if err := token(ann); err != nil {
		t.Fatal(err)
	}
	if err := approve(ann, pending); err != nil {
		t.Fatal(err)
	}
	if w.broker.joinTokens != 1 || status(pending) != "active" {
		t.Fatalf("%d join tokens made, the broker is %s", w.broker.joinTokens, status(pending))
	}
}
