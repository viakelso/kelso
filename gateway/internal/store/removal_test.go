package store_test

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store"
)

// What becomes of each table when a workspace is deleted for good. Every table of both schemas is in exactly one of the
// lists below.

// rowsOnly are the workspace's tables whose rows stand for nothing outside the database: deleting them is all there is
// to do.
var rowsOnly = strings.Fields(`access_bundle_entries access_bundles agent_actor_jtis agent_bundles agent_connections agent_ends_told agent_key_codes agent_offers agents app_consents service_question_answers service_questions service_question_calls approval_decisions approval_statements approvals apps
	audit_cosignatures audit_entries audit_heads audit_outbox_delivered authorization_codes broker_groups
	broker_consents broker_join_tokens broker_keysets broker_runs change_set_items change_sets confirm_challenges connect_sessions
	connection_activity connection_budget_shares connection_members connection_policies content_releases content_session_events credential_consents
	destroyed_connections device_authorizations devices enrol_codes event_dead_letters event_queue file_handles file_stage_chunks file_stages
	gateway_instances idempotency_keys identity_providers invites key_rewrap_jobs managed_work managed_work_users mcp_usage notify_settings notify_staged
	oauth_client_jtis oauth_clients oauth_flows oidc_links owner_offers passkey_enrolments pats policy_active
	policy_versions read_taints refresh_tokens role_bindings roles scheduled_left services setup_modes subscriptions
	taint_reader_sessions token_families token_family_bundles upstream_consumed_tokens upstream_events upstream_keys upstream_requests
	upstream_sessions users watch_batches watches withheld_items work_sessions workspace_manager write_marks`)

// rowsAfter are the workspace's tables whose rows go too, but only after something else: what they stand for is outside
// the database, or something still needs them.
var rowsAfter = map[string]string{
	"audit_checkpoints":       "a trigger refuses every delete, except the owner's in a sealed workspace once the log's time is over",
	"audit_tree_hashes":       "as audit_checkpoints",
	"broker_cas":              "a broker's tunnel is recognised by them, so they stay until its store is gone",
	"call_starts":             "a request may have left: the call's end, or the recovery, writes its entry and removes the row first",
	"broker_sessions":         "the broker's tunnel ends first",
	"brokers":                 "the broker's store, its keys and its identity go first",
	"browser_hosts":           "its profiles go first",
	"browser_profiles":        "the profile on the host's disk goes first: without the row nobody knows it",
	"browser_runs":            "the browser at the provider ends first",
	"browser_person_sessions": "the person's browser ends and its profile is saved or reported unconfirmed first",
	"browser_viewers":         "the viewer's browser ends first",
	"browser_sessions":        "the browser on the host ends first",
	"connections":             "the broker has destroyed the credential first",
	"credential_orders":       "the store that they are for is removed first",
	"sign_in_places":          "as credential_orders",
	"sign_ins_under_way":      "as credential_orders",
	"credentials_sealed":      "a broker may still have to fetch or refuse it",
	"kept_items":              "the item is ended at the service first, with the credential that is destroyed after it",
	"sources":                 "the broker has let go of the source first",
	"store_standings":         "as credential_orders",
	"workspace_key_material":  "the keys are destroyed first; what is left of them keeps new ones from being made",
	"workspace_keys":          "the keys are destroyed first",
	"workspaces":              "last: the foreign keys keep it until every table tied to it is empty",
}

// staysThere are the workspace's tables whose row outlives it.
var staysThere = map[string]string{
	"workspace_fences": "it holds the mark that refuses a late write; without it a gateway that was off could bring rows back",
}

// untied are the workspace's tables that no foreign key leads from to workspaces. The database deletes the workspace
// while they still have rows of it, so whoever deletes one has to count them.
var untied = strings.Fields(`change_set_items change_sets file_handles file_stage_chunks file_stages gateway_instances
	key_rewrap_jobs pats read_taints setup_modes workspace_key_material`)

// identityRemoval says the same of the tables on the identity side, which has no row-level security: only the statement
// that deletes says which rows are the workspace's.
var identityRemoval = map[string]string{
	"account_emails":       "stay: the address is the person's; what the workspace's provider vouched for counts as unverified",
	"account_passkeys":     "those the workspace's provider vouched for go, since they admit to no other workspace; the others stay",
	"account_sessions":     "stay: a sign-in is the person's, for all their workspaces",
	"accounts":             "stay: an account is the person's",
	"audit_outbox":         "go, after delivery: the log they are for goes too",
	"broker_pools":         "stay: of the operator. The workspace whose CA signs for a pool can't go before the pool",
	"credential_locators":  "go",
	"former_pool_stores":   "stay: as pool_stores",
	"gateway_leases":       "stay: of no workspace",
	"key_roles":            "stay: a key's role is for good, and names no workspace",
	"instance":             "stay: of the install; its own workspace can't be deleted",
	"managed_workspaces":   "stay, as deleted and without external_id: the managing app is still told so",
	"managing_app_counts":  "stay for an hour: a hash that names nobody, and the managing app's limit goes on counting it",
	"managing_app_jtis":    "stay until they expire: of the managing app",
	"managing_app_keys":    "stay: of the managing app",
	"managing_app_connect": "host settings remain with the managing app, outside every workspace",
	"managing_apps":        "stay: of the operator",
	"memberships":          "go",
	"pool_stores":          "stay: a store that a backup brings back must be removed again",
	"session_grants":       "go",
	"unreachable_accounts": "stay: of the person's account, which a deletion can leave without a workspace",
	"webauthn_ceremonies":  "those for an invite or enrolment code of the workspace go",
	"workspace_removals":   "stays: the record of the deletion, and the mark that refuses a late write",
	"workspace_directory":  "goes after everything else, so that no row is left of a workspace nobody knows",
}

// identityNames are the columns on the identity side that name a workspace or something of one: by them a deletion finds
// its rows.
var identityNames = strings.Fields(`account_emails.verified_by account_passkeys.idp_workspace audit_outbox.workspace_id
	broker_pools.workspace_id pool_stores.enrolment_id pool_stores.workspace_id
	former_pool_stores.enrolment_id former_pool_stores.workspace_id
	credential_locators.workspace_id instance.operator_workspace managed_workspaces.workspace_id memberships.user_id
	memberships.workspace_id
	session_grants.idp_id session_grants.workspace_id webauthn_ceremonies.enrol_code_id webauthn_ceremonies.invite_id
	workspace_directory.workspace_id workspace_removals.workspace_id`)

// identityOthers are all other columns there that could hold a name, by the reason why a deletion needn't look at them.
var identityOthers = map[string]string{
	"host settings name return addresses, connectors and branding, never a workspace": `managing_app_connect.settings`,
	"service ids, counts and release text, never workspace references":                `workspace_removals.service_access`,
	"connection ids and service outcomes, cleared at the seal":                        `pool_stores.service_endings former_pool_stores.service_endings`,
	"the account, its sign-ins and its passkeys are the person's": `accounts.id accounts.display_name accounts.status account_emails.account_id
		account_emails.address account_passkeys.id account_passkeys.account_id account_passkeys.credential_id account_passkeys.public_key
		account_passkeys.transports account_passkeys.aaguid account_passkeys.name account_passkeys.provenance account_sessions.id
		account_sessions.id_hash account_sessions.account_id account_sessions.passkey_id account_sessions.dpop_jkt
		unreachable_accounts.account_id`,
	"in a row that is found by its workspace_id": `session_grants.session_id session_grants.method session_grants.ended_reason
		memberships.account_id memberships.status audit_outbox.entry audit_outbox.last_error audit_outbox.passkey_id
		credential_locators.kind credential_locators.public_id managed_workspaces.app_id managed_workspaces.external_id
		managed_workspaces.state managed_workspaces.state_before managed_workspaces.deleted_by
		managed_workspaces.policy_read managed_workspaces.policy_write managed_workspaces.policy_outward
		managed_workspaces.policy_high_risk managed_workspaces.waits_for_job`,
	"in a row that is found by its invite or enrolment code, or is of no workspace": `webauthn_ceremonies.id webauthn_ceremonies.kind
		webauthn_ceremonies.challenge webauthn_ceremonies.account_id webauthn_ceremonies.session_id
		webauthn_ceremonies.new_account_id webauthn_ceremonies.new_account_name`,
	"of a pool, which has many workspaces": `broker_pools.join_token_id broker_pools.secret_hash broker_pools.trust_bundle_hash
		broker_pools.status broker_pools.id broker_pools.identity_pub broker_pools.sealing_pub broker_pools.sas broker_pools.version
		broker_pools.registered_from broker_pools.run`,
	"in the record of a pool's store, which stays": `pool_stores.pool_id pool_stores.app_id pool_stores.state
		pool_stores.broker_id pool_stores.sealing_pub pool_stores.follows
		former_pool_stores.pool_id former_pool_stores.app_id former_pool_stores.state former_pool_stores.broker_id`,
	"in the record of the deletion, which stays": `workspace_removals.state workspace_removals.asked_by
		workspace_removals.log_checkpoint workspace_removals.log_keys workspace_removals.credentials
		workspace_removals.scheduled_items workspace_removals.unsigned_by workspace_removals.unsigned_why`,
	"a key's role, which stays for good and names no workspace; a host's id names nothing once its workspace is gone": `key_roles.key_id
		key_roles.role key_roles.record_id`,
	"of the install": `instance.rp_id instance.origin gateway_leases.instance`,
	"of a managing app, which has many workspaces and names none here": `managing_apps.id managing_apps.name managing_apps.status
		managing_apps.automation managing_apps.mint_taint_floor managing_apps.steering managing_apps.scopes managing_apps.connectors
		managing_apps.operations managing_apps.loosest_read managing_apps.loosest_write managing_apps.loosest_outward
		managing_apps.loosest_high_risk managing_app_keys.app_id managing_app_keys.kid managing_app_keys.key_set
		managing_app_keys.jwk managing_app_keys.thumbprint managing_app_jtis.app_id managing_app_jtis.kind managing_app_jtis.jti_hash
		managing_app_counts.app_id managing_app_counts.limited managing_app_counts.counted managing_app_connect.app_id`,
}

// references are the foreign keys that the general rule in TestEveryReferenceHasItsRemoval doesn't cover, with what a
// deletion does about them: the row goes with the workspace, or it stays and the reference is cleared, or neither end is
// ever a workspace's.
var references = map[string]string{
	"account_emails(account_id) -> accounts(id)":           "neither is a workspace's",
	"account_passkeys(account_id) -> accounts(id)":         "the account stays",
	"account_sessions(account_id) -> accounts(id)":         "neither is a workspace's",
	"account_sessions(passkey_id) -> account_passkeys(id)": "cleared for a passkey that goes; the session stays, ended",
	"managed_workspaces(app_id) -> managing_apps(id)":      "both stay",
	"managing_app_counts(app_id) -> managing_apps(id)":     "neither is a workspace's",
	"managing_app_jtis(app_id) -> managing_apps(id)":       "neither is a workspace's",
	"managing_app_connect(app_id) -> managing_apps(id)":    "neither is a workspace's",
	"managing_app_keys(app_id) -> managing_apps(id)":       "neither is a workspace's",
	"pool_stores(pool_id) -> broker_pools(id)":             "both stay",
	"former_pool_stores(pool_id) -> broker_pools(id)":      "both stay",
	"memberships(account_id) -> accounts(id)":              "the membership goes; the account stays",
	"session_grants(session_id) -> account_sessions(id)":   "the grant goes; the session stays",
	"unreachable_accounts(account_id) -> accounts(id)":     "neither is a workspace's",
	"webauthn_ceremonies(account_id) -> accounts(id)":      "the account stays",
}

// A new table must not be forgotten when a workspace is deleted: its rows would stay for good, and nothing would show it.
func TestEveryTableHasItsRemoval(t *testing.T) {
	db, _ := open(t, 1)
	const how = "%s: nothing says what becomes of it when a workspace is deleted; decide it in removal_test.go"

	main := removalStrings(t, db, `SELECT relname::text FROM pg_class
		WHERE relnamespace = to_regnamespace($1) AND relkind IN ('r', 'p') AND NOT relispartition`, db.Schema)
	if len(main) < 80 {
		t.Fatalf("only %d tables found", len(main))
	}
	listed := slices.Concat(rowsOnly, slices.Collect(maps.Keys(rowsAfter)), slices.Collect(maps.Keys(staysThere)))
	compareRemoval(t, main, listed, how)

	identity := removalStrings(t, db, `SELECT relname::text FROM pg_class
		WHERE relnamespace = to_regnamespace($1) AND relkind IN ('r', 'p') AND NOT relispartition`, db.IdentitySchema)
	compareRemoval(t, identity, slices.Collect(maps.Keys(identityRemoval)), how)

	// They hold copies of rows, or rows of elsewhere, which no deletion here reaches.
	for _, sch := range []string{db.Schema, db.IdentitySchema} {
		for _, tb := range removalStrings(t, db, `SELECT relname::text FROM pg_class
			WHERE relnamespace = to_regnamespace($1) AND relkind IN ('m', 'f')`, sch) {
			t.Errorf("%s is a materialized view or a foreign table: decide first what a deletion does about it", tb)
		}
	}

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
	compareRemoval(t, loose, slices.Concat(untied, slices.Collect(maps.Keys(staysThere))), "%s: no foreign key leads from it to workspaces, so nothing notices rows that a deletion "+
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

	// The names are only a reminder, so every column that can hold a name is listed, one way or the other.
	all := removalStrings(t, db, `SELECT c.relname || '.' || a.attname
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_type y ON y.oid = a.atttypid
		WHERE c.relnamespace = to_regnamespace($1) AND c.relkind IN ('r', 'p') AND NOT c.relispartition
			AND a.attnum > 0 AND NOT a.attisdropped AND y.typcategory NOT IN ('B', 'D', 'N', 'T')`, db.IdentitySchema)
	listed := slices.Clone(identityNames)
	for _, columns := range identityOthers {
		listed = append(listed, strings.Fields(columns)...)
	}
	compareRemoval(t, all, listed, "%s could name a workspace: add it to identityNames, or to identityOthers with the reason why it doesn't")
}

// A foreign key from a row that stays to one that goes would stop a deletion, or have to be cleared first. So each has a
// decision, by its columns and its target, whatever they are called.
//
// One rule covers almost all: both rows are in the workspace schema and the key pairs their workspace_id, so they are of
// one workspace and go together. A reference from a row of one workspace to another workspace can't be of that form, and
// isn't allowed.
func TestEveryReferenceHasItsRemoval(t *testing.T) {
	db, _ := open(t, 1)
	compareRemoval(t, otherReferences(t, db), slices.Collect(maps.Keys(references)), notDecided)
}

const notDecided = "the foreign key %s: nothing says what becomes of it when a workspace is deleted. Pair the workspace_id of both " +
	"rows, or decide it in references; a reference to another workspace isn't allowed"

// otherReferences are the foreign keys from or to a table of either schema that the general rule doesn't cover. A table
// outside the workspace schema is named with where it is, unless both are on the identity side.
func otherReferences(t *testing.T, db *testkit.DB) []string {
	t.Helper()
	rows, err := db.Admin.Query(context.Background(), `
		WITH k AS (
			SELECT f.oid, f.conrelid, f.confrelid, c.relnamespace AS fromns, p.relnamespace AS tons, c.relname AS fromt, p.relname AS tot,
				string_agg(a.attname, ', ' ORDER BY x.n) AS fromc, string_agg(b.attname, ', ' ORDER BY x.n) AS toc,
				bool_or(a.attname = 'workspace_id' AND b.attname = 'workspace_id') AS paired
			FROM pg_constraint f JOIN pg_class c ON c.oid = f.conrelid JOIN pg_class p ON p.oid = f.confrelid
				CROSS JOIN LATERAL unnest(f.conkey, f.confkey) WITH ORDINALITY x (ca, pa, n)
				JOIN pg_attribute a ON a.attrelid = f.conrelid AND a.attnum = x.ca
				JOIN pg_attribute b ON b.attrelid = f.confrelid AND b.attnum = x.pa
			WHERE f.contype = 'f' AND NOT c.relispartition
			GROUP BY f.oid, f.conrelid, f.confrelid, c.relnamespace, p.relnamespace, c.relname, p.relname)
		SELECT CASE WHEN fromns = tons THEN '' ELSE fromns::regnamespace || '.' END || fromt || '(' || fromc || ') -> ' ||
			CASE WHEN fromns = tons THEN '' ELSE tons::regnamespace || '.' END || tot || '(' || toc || ')'
		FROM k
		WHERE (fromns IN (to_regnamespace($1), to_regnamespace($2)) OR tons IN (to_regnamespace($1), to_regnamespace($2)))
			AND NOT (paired AND fromns = to_regnamespace($1) AND tons = to_regnamespace($1))`, db.Schema, db.IdentitySchema)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// References that a table already in the lists gets later: one from a person's session to a workspace, one from a
// workspace's connection to a workspace that may be another.
func TestNewReferencesAreNoticed(t *testing.T) {
	for name, sql := range map[string]string{
		"from the identity side": `ALTER TABLE %[2]s.account_sessions ADD COLUMN context_ref text REFERENCES %[1]s.workspaces (workspace_id)`,
		"to another workspace":   `ALTER TABLE %[1]s.connections ADD COLUMN context_ref text REFERENCES %[1]s.workspaces (workspace_id)`,
	} {
		t.Run(name, func(t *testing.T) {
			db, _ := open(t, 1)
			if _, err := db.Admin.Exec(context.Background(), fmt.Sprintf(sql, pgx.Identifier{db.Schema}.Sanitize(),
				pgx.Identifier{db.IdentitySchema}.Sanitize())); err != nil {
				t.Fatal(err)
			}
			found := slices.DeleteFunc(otherReferences(t, db), func(r string) bool { return references[r] != "" })
			if len(found) != 1 || !strings.Contains(found[0], "context_ref") {
				t.Fatalf("not covered by a decision: %q, want the new reference", found)
			}
		})
	}
}

// selfReferences are the references of a table to itself, with the reason why no two rows can name each other, directly or
// around a circle. Such rows could never go: kelso_remove_rows takes a row only after those that name it.
var selfReferences = map[string]string{
	"connections(workspace_id, browser_provider_id)": "only one level deep: a provider has a broker group, a browser profile has none, and a trigger lets only the former be named",
	"token_families(workspace_id, parent_family_id)": "the parent is written when the family is made and never changed, so it is always the older one",
	"work_sessions(workspace_id, continued_by)":      "written once, and only with a session made in the same transaction, so it is always the newer one",
}

// The removal relies on more than a table's place in the order. What a later migration must not add is noticed here.
func TestTheSchemaCanBeRemoved(t *testing.T) {
	db, _ := open(t, 1)
	for _, f := range unremovable(t, db) {
		t.Error(f)
	}
	compareRemoval(t, selfReferencesIn(t, db), slices.Collect(maps.Keys(selfReferences)), "%s refers to its own table: say in selfReferences "+
		"why no rows can name each other in a circle, or let its migration bring its own way to resolve one")
}

func selfReferencesIn(t *testing.T, db *testkit.DB) []string {
	t.Helper()
	return removalStrings(t, db, `SELECT c.relname || '(' || (SELECT string_agg(a.attname, ', ' ORDER BY x.n)
			FROM unnest(k.conkey) WITH ORDINALITY x (ca, n) JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = x.ca) || ')'
		FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid
		WHERE c.relnamespace = to_regnamespace($1) AND k.contype = 'f' AND k.conrelid = k.confrelid`, db.Schema)
}

// unremovable says what in the workspace schema kelso_remove_rows can't cope with.
func unremovable(t *testing.T, db *testkit.DB) (out []string) {
	t.Helper()
	for _, tb := range removalStrings(t, db, `SELECT c.relname::text FROM pg_class c WHERE c.relnamespace = to_regnamespace($1)
		AND (c.relkind = 'p' OR c.relkind = 'r' AND EXISTS (SELECT 1 FROM pg_inherits h WHERE c.oid IN (h.inhrelid, h.inhparent)))`, db.Schema) {
		out = append(out, tb+" is partitioned or inherits: kelso_remove_rows refuses it")
	}
	for _, tb := range removalStrings(t, db, `WITH RECURSIVE k AS (
			SELECT f.conrelid AS a, f.confrelid AS b FROM pg_constraint f JOIN pg_class c ON c.oid = f.conrelid
			WHERE c.relnamespace = to_regnamespace($1) AND f.contype = 'f' AND f.conrelid <> f.confrelid),
		reach AS (SELECT a, b FROM k UNION SELECT r.a, k.b FROM reach r JOIN k ON k.a = r.b)
		SELECT c.relname::text FROM reach r JOIN pg_class c ON c.oid = r.a WHERE r.a = r.b ORDER BY 1`, db.Schema) {
		out = append(out, tb+" is in a circle of foreign keys over several tables, so none of them can go first: "+
			"its migration must bring its own way to resolve it")
	}
	// Through such a reference the rows would go with the other table's, or stop its removal.
	marked := func(mark string) []string {
		return removalStrings(t, db, `SELECT c.relname::text FROM pg_class c JOIN pg_trigger g ON g.tgrelid = c.oid AND g.tgname = 'kelso_fence'
			WHERE c.relnamespace = to_regnamespace($1) AND obj_description(g.oid, 'pg_trigger') LIKE '`+mark+`:%'`, db.Schema)
	}
	stay := slices.Concat(marked("stays"), slices.Collect(maps.Keys(staysThere)))
	wait := slices.Concat(marked("waits for the log"), store.LogRemovalOrder)
	for _, k := range removalStrings(t, db, `SELECT DISTINCT c.relname || ' ' || p.relname FROM pg_constraint f
		JOIN pg_class c ON c.oid = f.conrelid JOIN pg_class p ON p.oid = f.confrelid
		WHERE c.relnamespace = to_regnamespace($1) AND f.contype = 'f' AND f.conrelid <> f.confrelid`, db.Schema) {
		from, to, _ := strings.Cut(k, " ")
		if slices.Contains(stay, from) && !slices.Contains(stay, to) {
			out = append(out, from+" stays, but refers to "+to+", which goes")
		}
		if slices.Contains(wait, from) && !slices.Contains(wait, to) && !slices.Contains(stay, to) {
			out = append(out, from+" waits for the log, but refers to "+to+", which goes before it")
		}
	}
	return out
}

func TestWhatCannotBeRemovedIsNoticed(t *testing.T) {
	db, _ := open(t, 1)
	const table = `(workspace_id text NOT NULL, id int NOT NULL, other int, PRIMARY KEY (workspace_id, id)`
	const other = `, FOREIGN KEY (workspace_id, other) REFERENCES `
	exec(t, db.Admin, `CREATE TABLE parts `+table+`) PARTITION BY LIST (workspace_id)`)
	exec(t, db.Admin, `CREATE TABLE heir () INHERITS (write_marks)`)
	exec(t, db.Admin, `CREATE TABLE ring_a `+table+`)`)
	exec(t, db.Admin, `CREATE TABLE ring_b `+table+other+`ring_a)`)
	exec(t, db.Admin, `CREATE TABLE ring_c `+table+other+`ring_b)`)
	exec(t, db.Admin, `ALTER TABLE ring_a ADD FOREIGN KEY (workspace_id, other) REFERENCES ring_c`)
	exec(t, db.Admin, `CREATE TABLE own `+table+other+`own)`)
	for tb, mark := range map[string]string{"stayer": "stays", "waiter": "waits for the log"} {
		exec(t, db.Admin, `CREATE TABLE `+tb+` `+table+other+`own ON DELETE CASCADE)`)
		exec(t, db.Admin, `SELECT kelso_workspace_table('`+tb+`')`)
		exec(t, db.Admin, `COMMENT ON TRIGGER kelso_fence ON `+tb+` IS '`+mark+`: the test says so'`)
	}
	found := strings.Join(unremovable(t, db), "\n")
	for _, want := range []string{"parts is partitioned", "heir is partitioned or inherits", "write_marks is partitioned or inherits",
		"ring_a is in a circle", "ring_b is in a circle", "ring_c is in a circle", "stayer stays, but refers to own",
		"waiter waits for the log, but refers to own"} {
		if !strings.Contains(found, want) {
			t.Errorf("not noticed: %s", want)
		}
	}
	if strings.Contains(found, "own is in a circle") {
		t.Error("a reference of a table to itself counts as a circle over several tables")
	}
	if !slices.Contains(selfReferencesIn(t, db), "own(workspace_id, other)") {
		t.Error("the new reference of a table to itself isn't noticed")
	}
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
