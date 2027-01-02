package store_test

import (
	"context"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// A time a column of these names holds has passed when it is written: nothing falls due by it.
var pastTimes = strings.Fields(`created_at updated_at accepted_at active_at active_since added_at destructions_alerted_at users_alerted_at adopted_at alive_at approved_at changed_at closed_at confirmed_at connected_at
	consented_at consumed_at covering_since dead_at decided_at delivered_at denied_at disconnected_at done_at ended_at ending_since erased_at executed_at
	finished_at first_seen_at gone_at granted_at handoff_at health_checked_at heartbeat_at held_at last_active_at last_at last_auth_at
	last_batch_at last_checked_at last_error_at last_gap_at last_ok_at last_polled_at last_seen last_seen_at last_sent_at
	last_sign_in last_test_at last_used_at left_at missing_at notified_at opened_at passkey_at person_since pruned_at queued_at released_at removed_at renewed_at replaced_at
	retired_at revoked_at rewrapped_at searched_at seen_at sent_at sequenced_at settled_at shredded_at signed_in_at signin_required_at started_at turn_at uncertain_since unsettled_since
	upstream_ok_at used_at verified_at without_agent_at at auth_time iat
	credentials_destroyed_at destroyed_at final_at outside_at log_kept_at sealed_at keys_destroyed_at unsigned_at rows_removed_at log_removed_at withdrawn_at`)

// notDue are the columns with a time to come that make no background job due, with the reason. Whoever adds one says here
// where it is refused when its time is over: no sweep may be what ends it.
var notDue = map[string]string{
	"service_questions.deadline":                "the approval has the same expiry; answer preparation and dispatch both refuse late responses",
	"service_questions.drop_at":                 "private rows are swept with service_question_calls.drop_at in foreign-key order",
	"service_question_answers.drop_at":          "private rows are swept with service_question_calls.drop_at in foreign-key order",
	"account_sessions.absolute_expires_at":      "identity side, of no workspace; authn refuses it",
	"account_sessions.idle_expires_at":          "identity side, of no workspace; authn refuses it",
	"agent_actor_jtis.expires_at":               "a used token's id; the token's own exp refuses it later; pruned with the next one",
	"agent_ends_told.told_end":                  "as token_families.told_end, for each owner and admin",
	"agent_key_codes.expires_at":                "refused when redeemed; the next one takes its place",
	"agent_offers.expires_at":                   "refused when accepted; the next one takes its place",
	"approval_statements.exp":                   "refused when a grant is used",
	"authorization_codes.expires_at":            "refused when redeemed",
	"broker_cas.not_after":                      "the TLS handshake refuses it; a new CA is made when a broker needs one",
	"broker_join_tokens.expires_at":             "refused when a broker joins",
	"broker_pools.cert_not_after":               "identity side; the TLS handshake refuses it, and the pool's connection ends; the pool renews it itself",
	"broker_pools.expires_at":                   "identity side; refused when a pool joins",
	"brokers.cert_not_after":                    "the TLS handshake refuses it; the broker renews it itself",
	"browser_hosts.profiles_deleted_at":         "when it happened",
	"browser_hosts.cert_not_after":              "the TLS handshake refuses it; the browser host renews it itself",
	"browser_profiles.deletion_requested_at":    "when access was removed and worker deletion was requested; not a deadline",
	"browser_profiles.deleted_at":               "when the worker confirmed profile data deletion; not a deadline",
	"browser_profiles.dismissed_at":             "when its manager put the removed record away; not a deadline",
	"browser_person_sessions.saved_at":          "when the worker confirmed the profile write; not a deadline",
	"browser_viewers.login_ends_at":             "the issuing token expiry bounds admission, stream timer and periodic rechecks; the person session remains",
	"browser_viewers.expires_at":                "refused at one-time first-message admission; a new viewer replaces it",
	"browser_runs.next_try":                     "nothing starts a browser at a provider yet; whoever does adds the job",
	"change_sets.expires_at":                    "refused when decided; marked at the next read of the list",
	"confirm_challenges.upstream_exp":           "refused when confirmed; the row goes by its expires_at",
	"connect_sessions.deadline":                 "ConnectSessions.Next selects deadlines together with retry leases and retention",
	"connect_sessions.lease_until":              "ConnectSessions.Next combines retry and lease deadlines",
	"connect_sessions.retry_at":                 "ConnectSessions.Next selects retry work for the connect-session job",
	"connection_activity.credential_expires_at": "only shown; the service refuses it",
	"credential_locators.expires_at":            "identity side; not found once over, removed by the gateway's own loop",
	"device_authorizations.expires_at":          "refused when approved or polled; purged with the next one",
	"enrol_codes.expires_at":                    "refused when used",
	"gateway_leases.until":                      "identity side, of no workspace; other gateways search for what its holder left",
	"invites.expires_at":                        "refused when accepted",
	"kept_items.acts_at":                        "the service acts then; next_try comes before it and stays due while the item waits",
	"kept_items.renew_at":                       "next_try follows it",
	"managed_workspaces.restorable_until":       "identity side; only shown so far; whoever lets a deletion end adds its job",
	"managed_workspaces.job_waits_since":        "identity side; the time a wait began, no time to come",
	"managed_workspaces.next_settle":            "identity side; the job managed workspaces asks for it",
	"managed_work_users.unknown_until":          "an unknown work key begins at the taint high while it is set; the hourly round clears it once over",
	"managing_app_jtis.expires_at":              "a used signature's id; its own exp refuses it later; pruned with the next one",
	"notify_settings.ends_sent_at":              "a day later the next message about ends may go; the dispatch says so, and runs each hour",
	"notify_settings.ends_retry_at":             "as ends_sent_at",
	"notify_staged.expires_at":                  "not found once over; removed with the next one",
	"oauth_client_jtis.expires_at":              "a used assertion's id; its own exp refuses it later; pruned with the next one",
	"owner_offers.expires_at":                   "refused when accepted",
	"passkey_enrolments.expires_at":             "refused when used",
	"pats.expires_at":                           "refused when used",
	"scheduled_left.acts_at":                    "the service acts then, and kelso does nothing more about it",
	"session_grants.expires_at":                 "identity side; authn refuses it",
	"setup_modes.expires_at":                    "counts as closed when read",
	"token_families.not_after":                  "part of kelso_family_end, by which token_families.end is due",
	"token_families.not_before":                 "part of kelso_family_end, by which token_families.end is due",
	"token_families.told_end":                   "the end that its person was told of, not one itself",
	"token_families.held_since":                 "when a limit was set, long past; nothing is due then",
	"token_families.end_seen_at":                "when its person saw that it ended; nothing is due then",
	"unreachable_accounts.due_since":            "when it was due first; next_try says when it is due again",
	"unreachable_accounts.next_try":             "identity side; the job asks for it, and says itself when to run again",
	"unreachable_accounts.since":                "never to come, unless a clock was ahead; the job looks every half hour",
	"upstream_consumed_tokens.expires_at":       "a used token's id; the token's own exp refuses it later; pruned with the next one",
	"upstream_events.expires_at":                "a used event's id; pruned with the next one",
	"upstream_requests.expires_at":              "refused when spent; removed with the next one",
	"upstream_sessions.expires_at":              "only finds sessions to end; removed with the next one",
	"webauthn_ceremonies.expires_at":            "identity side; refused when finished",
	"work_sessions.expires_at":                  "refused when used",
	"workspace_fences.log_after":                "checked when the log is removed; the deletion's own job asks for it",
	"workspace_fences.rows_after":               "checked when the workspace is sealed; the deletion's own job asks for it",
	"workspace_removals.log_after":              "identity side; as workspace_fences.log_after",
	"workspace_removals.rows_after":             "identity side; as workspace_fences.rows_after",
	"workspace_keys.not_before":                 "a signing key is rotated months after it; the hourly round is soon enough",
}

// Every time in the schema that is still to come is either one a background job is woken by, or listed above with what
// happens instead. Without this a new kind of row that ends would wait for the hourly round, or for ever, unnoticed.
func TestEveryEndIsKnown(t *testing.T) {
	db, _ := open(t, 1)
	rows, err := db.Admin.Query(context.Background(), `SELECT c.relname::text || '.' || a.attname::text
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relnamespace IN (to_regnamespace($1), to_regnamespace($2)) AND c.relkind IN ('r', 'p') AND NOT c.relispartition
			AND a.attnum > 0 AND NOT a.attisdropped
			AND a.atttypid IN ('timestamptz'::regtype, 'timestamp'::regtype, 'date'::regtype)`, db.Schema, db.IdentitySchema)
	if err != nil {
		t.Fatal(err)
	}
	columns, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if len(columns) < 200 {
		t.Fatalf("only %d columns found", len(columns))
	}
	names := func(file, re string) (out []string) {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(string(b), -1) {
			out = append(out, m[1])
		}
		return out
	}
	due := names("queries/due.sql", `SELECT '(\w+\.\w+)' AS name`)
	for _, c := range columns {
		_, name, _ := strings.Cut(c, ".")
		_, listed := notDue[c]
		switch isDue := slices.Contains(due, c); {
		case isDue && listed:
			t.Errorf("%s makes a job due, and notDue says it doesn't", c)
		case !isDue && !listed && !slices.Contains(pastTimes, name):
			t.Errorf("%s: nothing says what happens when this time comes. If a background job has to do something then, add it to "+
				"queries/due.sql and to the job in cmd/kelso-gateway/jobs.go; else say in notDue why not", c)
		}
	}
	for c := range notDue {
		if !slices.Contains(columns, c) {
			t.Errorf("notDue lists %s, which doesn't exist", c)
		}
	}
	// A name the query doesn't know returns nothing, so the job would never be due.
	used := names("../../cmd/kelso-gateway/jobs.go", `"(\w+\.\w+)": `)
	for _, c := range used {
		if !slices.Contains(due, c) {
			t.Errorf("a job is due by %s, which queries/due.sql doesn't know", c)
		}
	}
	for _, c := range due {
		if !slices.Contains(used, c) {
			t.Errorf("queries/due.sql knows %s, by which no job is due", c)
		}
	}
}
