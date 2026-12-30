package store_test

import (
	"context"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
)

// What becomes of each table when a workspace is deleted for good. Every table of both schemas is in exactly one of the
// lists below.

// rowsOnly are the workspace's tables whose rows stand for nothing outside the database: deleting them is all there is
// to do.
var rowsOnly = strings.Fields(`agent_actor_jtis agents app_consents approval_decisions approval_statements approvals apps
	audit_cosignatures audit_entries audit_heads audit_outbox_delivered authorization_codes broker_groups
	broker_join_tokens broker_keysets broker_runs change_set_items change_sets confirm_challenges connection_activity
	connection_budget_shares connection_members connection_policies content_releases content_session_events
	device_authorizations devices enrol_codes event_dead_letters event_queue file_handles file_stage_chunks file_stages
	gateway_instances idempotency_keys identity_providers invites key_rewrap_jobs notify_settings notify_staged
	oauth_client_jtis oauth_clients oauth_flows oidc_links owner_offers passkey_enrolments pats policy_active
	policy_versions read_taints refresh_tokens role_bindings roles services setup_modes subscriptions
	taint_reader_sessions token_families upstream_consumed_tokens upstream_events upstream_keys upstream_requests
	upstream_sessions users watch_batches watches withheld_items work_sessions write_marks`)

// rowsAfter are the workspace's tables whose rows go too, but only after something else: what they stand for is outside
// the database, or something still needs them.
var rowsAfter = map[string]string{
	"audit_checkpoints":      "a trigger refuses every delete, for the owner too; the deletion of a workspace needs an exception",
	"audit_tree_hashes":      "a trigger refuses every delete, for the owner too; the deletion of a workspace needs an exception",
	"broker_cas":             "a broker's tunnel is recognised by them, so they stay until its store is gone",
	"broker_sessions":        "the broker's tunnel ends first",
	"brokers":                "the broker's store, its keys and its identity go first",
	"browser_hosts":          "its profiles go first",
	"browser_profiles":       "the profile on the host's disk goes first: without the row nobody knows it",
	"browser_sessions":       "the browser on the host ends first",
	"connections":            "the broker has destroyed the credential first",
	"credentials_sealed":     "a broker may still have to fetch or refuse it",
	"kept_items":             "the item is ended at the service first, with the credential that is destroyed after it",
	"sources":                "the broker has let go of the source first",
	"workspace_key_material": "the keys are destroyed first; what is left of them keeps new ones from being made",
	"workspace_keys":         "the keys are destroyed first",
	"workspaces":             "last: the foreign keys keep it until every table tied to it is empty",
}

// untied are the workspace's tables that no foreign key leads from to workspaces. The database deletes the workspace
// while they still have rows of it, so whoever deletes one has to count them.
var untied = strings.Fields(`change_set_items change_sets file_handles file_stage_chunks file_stages gateway_instances
	key_rewrap_jobs pats read_taints setup_modes workspace_key_material`)

// identityRemoval says the same of the tables on the identity side, which has no row-level security: only the statement
// that deletes says which rows are the workspace's.
var identityRemoval = map[string]string{
	"account_emails":      "stay: the address is the person's; what the workspace's provider vouched for counts as unverified",
	"account_passkeys":    "those the workspace's provider vouched for go, since they admit to no other workspace; the others stay",
	"account_sessions":    "stay: a sign-in is the person's, for all their workspaces",
	"accounts":            "stay: an account is the person's",
	"audit_outbox":        "go, after delivery: the log they are for goes too",
	"credential_locators": "go",
	"gateway_leases":      "stay: of no workspace",
	"instance":            "stay: of the install; its own workspace can't be deleted",
	"managing_app_keys":   "stay: of the managing app",
	"managing_apps":       "stay: of the operator",
	"memberships":         "go",
	"session_grants":      "go",
	"webauthn_ceremonies": "those for an invite or enrolment code of the workspace go",
	"workspace_directory": "goes after everything else, so that no row is left of a workspace nobody knows",
}

// identityNames are the columns on the identity side that name a workspace or something of one: by them a deletion finds
// its rows.
var identityNames = strings.Fields(`account_emails.verified_by account_passkeys.idp_workspace audit_outbox.workspace_id
	credential_locators.workspace_id instance.operator_workspace memberships.user_id memberships.workspace_id
	session_grants.idp_id session_grants.workspace_id webauthn_ceremonies.enrol_code_id webauthn_ceremonies.invite_id
	workspace_directory.workspace_id`)

// A new table must not be forgotten when a workspace is deleted: its rows would stay for good, and nothing would show it.
func TestEveryTableHasItsRemoval(t *testing.T) {
	db, _ := open(t, 1)
	const how = "%s: nothing says what becomes of it when a workspace is deleted; decide it in removal_test.go"

	main := removalStrings(t, db, `SELECT relname::text FROM pg_class
		WHERE relnamespace = to_regnamespace($1) AND relkind IN ('r', 'p') AND NOT relispartition`, db.Schema)
	if len(main) < 80 {
		t.Fatalf("only %d tables found", len(main))
	}
	listed := slices.Concat(rowsOnly, slices.Collect(maps.Keys(rowsAfter)))
	compareRemoval(t, main, listed, how)

	identity := removalStrings(t, db, `SELECT relname::text FROM pg_class
		WHERE relnamespace = to_regnamespace($1) AND relkind IN ('r', 'p') AND NOT relispartition`, db.IdentitySchema)
	compareRemoval(t, identity, slices.Collect(maps.Keys(identityRemoval)), how)

	// Without the column a deletion couldn't tell whose rows they are, and row-level security would have nothing to go by.
	without := removalStrings(t, db, `SELECT c.relname::text FROM pg_class c
		WHERE c.relnamespace = to_regnamespace($1) AND c.relkind IN ('r', 'p') AND NOT EXISTS (
			SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'workspace_id' AND a.attnotnull)`, db.Schema)
	for _, tb := range without {
		t.Errorf("%s has no workspace_id that is always set", tb)
	}

	loose := removalStrings(t, db, `WITH RECURSIVE tied AS (
			SELECT oid FROM pg_class WHERE relnamespace = to_regnamespace($1) AND relname = 'workspaces'
			UNION
			SELECT c.conrelid FROM pg_constraint c JOIN tied ON c.confrelid = tied.oid WHERE c.contype = 'f')
		SELECT relname::text FROM pg_class
		WHERE relnamespace = to_regnamespace($1) AND relkind IN ('r', 'p') AND NOT relispartition
			AND oid NOT IN (SELECT oid FROM tied)`, db.Schema)
	compareRemoval(t, loose, untied, "%s: no foreign key leads from it to workspaces, so nothing notices rows that a deletion "+
		"forgot; add the foreign key, or the table to untied")
}

// A new column on the identity side that names a workspace is something a deletion has to look for.
func TestEveryIdentityColumnOfAWorkspaceIsKnown(t *testing.T) {
	db, _ := open(t, 1)
	columns := removalStrings(t, db, `SELECT c.relname || '.' || a.attname || ' ' || coalesce((
			SELECT string_agg(pg_get_constraintdef(k.oid), ' ') FROM pg_constraint k
			WHERE k.conrelid = c.oid AND k.contype = 'c' AND k.conkey = ARRAY[a.attnum]), '')
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relnamespace = to_regnamespace($1) AND c.relkind IN ('r', 'p') AND NOT c.relispartition
			AND a.attnum > 0 AND NOT a.attisdropped`, db.IdentitySchema)
	names := regexp.MustCompile(`^\w+\.\w*(workspace|wsp|idp|invite|enrol|user_id)|wsp\\_|inv\\_`)
	var found []string
	for _, c := range columns {
		if names.MatchString(c) {
			name, _, _ := strings.Cut(c, " ")
			found = append(found, name)
		}
	}
	compareRemoval(t, found, identityNames, "%s names a workspace or something of one: say in identityRemoval what a deletion does "+
		"about it, and add it to identityNames")
}

// compareRemoval reports what is in the database and not listed (missing, with its name), listed twice, or gone.
func compareRemoval(t *testing.T, found, listed []string, missing string) {
	t.Helper()
	for _, f := range found {
		if !slices.Contains(listed, f) {
			t.Errorf(missing, f)
		}
	}
	seen := map[string]bool{}
	for _, l := range listed {
		if seen[l] {
			t.Errorf("%s is listed twice", l)
		}
		seen[l] = true
		if !slices.Contains(found, l) {
			t.Errorf("%s is listed, but isn't there or isn't one of these any more", l)
		}
	}
}

func removalStrings(t *testing.T, db *testkit.DB, query, schema string) []string {
	t.Helper()
	rows, err := db.Admin.Query(context.Background(), query, schema)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}
