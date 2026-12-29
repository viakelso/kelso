package viatestkit

import (
	"testing"

	"viakelso.com/kelso/conformance/testkit"
)

func TestBypass(t *testing.T) {
	db := testkit.NewDB()
	_ = db.Admin.Exec("DELETE FROM users") // want `use of github.com/jackc/pgx/v5.Exec outside`
	_ = db.AppDSN                          // a DSN is fine: the code under test opens the store with it
}
