package store_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// storedRoots says, for every column that holds the root of a chain, or a chain or a caller as a whole, whether it may be an agent of the workspace. Whoever adds one
// decides, and looks at every query that takes it for a person.
var storedRoots = map[string]bool{
	"approvals.chain":                  true, // it asks; people decide
	"approvals.requester_root":         true,
	"call_starts.chain":                true,
	"content_releases.requester":       true, // without an owner it is a person's
	"kept_items.chain":                 true, // a draft that it scheduled
	"token_families.root_principal_id": true,
	"work_sessions.root_principal_id":  true,
	"write_marks.root_principal_id":    true, // what it wrote, to tell its own events apart

	"browser_runs.root":               false, // a browser is a person's
	"change_sets.proposer_root":       false, // needs a scope that it can't hold
	"sources.root_principal_id":       false, // its watches are refused
	"subscriptions.root_principal_id": false,
	"watches.chain":                   false,
	"watches.principal":               false,
	"watches.root_principal_id":       false,
}

func TestEveryStoredRootIsDecided(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	rows, err := db.Admin.Query(context.Background(), `SELECT c.table_name || '.' || c.column_name FROM information_schema.columns c
		JOIN information_schema.tables t USING (table_schema, table_name)
		WHERE t.table_type = 'BASE TABLE' AND c.table_schema = current_schema() AND (c.data_type = 'text' AND c.column_name ~ 'root'
			OR c.data_type IN ('ARRAY', 'jsonb') AND c.column_name IN ('chain', 'principal', 'requester'))`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var found []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		if c == "workspace_key_material.root_ref" { // the key that the others are sealed with
			continue
		}
		found = append(found, c)
		if _, ok := storedRoots[c]; !ok {
			t.Errorf("%s: may it be an agent of the workspace?", c)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for c := range storedRoots {
		if !slices.Contains(found, c) {
			t.Errorf("%s is not in the database", c)
		}
	}
}
