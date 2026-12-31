package storetest

import (
	"context"
	"regexp"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
)

// HeldOps are the ops that the approvals table takes without a connection.
func HeldOps(t *testing.T, db *testkit.DB) []string {
	t.Helper()
	var def string
	if err := db.Admin.QueryRow(context.Background(), `SELECT pg_get_constraintdef(oid) FROM pg_constraint
		WHERE conname = 'approvals_workspace_ops' AND conrelid = 'approvals'::regclass`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile(`kelso\.[a-z_.]+@[0-9]+`).FindAllString(def, -1)
}
