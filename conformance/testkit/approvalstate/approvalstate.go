// Package approvalstate reads an approval's consumed statement in the gateway's database, so end-to-end tests can
// check how many of its grants a run counted without SQL of their own. It lives under testkit, the one surface
// outside the store allowed to touch SQL.
package approvalstate

import (
	"context"

	"viakelso.com/kelso/conformance/testkit"
)

// GrantsUsed returns how many grants the statement of approval id counts (grants_used) and how many it allows (n).
func GrantsUsed(ctx context.Context, db *testkit.DB, id string) (used, n int, err error) {
	err = db.Admin.QueryRow(ctx, `SELECT grants_used, n FROM approval_statements WHERE approval_id = $1`, id).Scan(&used, &n)
	return used, n, err
}
