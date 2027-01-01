// Package loginstate changes a login in the gateway's database in a way no request does, so end-to-end tests need no SQL of
// their own. It lives under testkit, the one surface outside the store allowed to touch SQL.
package loginstate

import (
	"context"
	"encoding/json"
	"fmt"

	"viakelso.com/kelso/conformance/testkit"
)

// Connection is one connection of a login and what the login may do there.
type Connection struct {
	ID  string   `json:"id"`
	May []string `json:"may"`
}

// LimitLender sets the connections of the login that agent's own login was lent from. It fails unless exactly one login
// changed: a test on an unchanged one would prove nothing.
func LimitLender(ctx context.Context, db *testkit.DB, agent string, connections ...Connection) error {
	only, err := json.Marshal(connections)
	if err != nil {
		return err
	}
	tag, err := db.Admin.Exec(ctx, `UPDATE token_families p SET constraints = jsonb_set(p.constraints, '{connections}', $1::jsonb), reach = 'fixed',
		constraints_version = p.constraints_version + 1 FROM token_families c WHERE c.principal_id = $2 AND p.id = c.parent_family_id`,
		string(only), agent)
	if err != nil {
		return err
	}
	if n := tag.RowsAffected(); n != 1 {
		return fmt.Errorf("%d logins changed, want 1", n)
	}
	return nil
}
