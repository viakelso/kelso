package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/notify"
	"viakelso.com/kelso/gateway/internal/notify/notifytest"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
)

// workSeed is what every workspace of the test has: a connection in use, a removed one, and a subscription.
const workSeed = `
INSERT INTO broker_groups (workspace_id, id, name) VALUES ('@w', 'bgr_a', 'a');
INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin, app_state, end_stop)
VALUES ('@w', 'con_live', 'live', 'github', 1, 'bgr_a', 'active', 'tunnel', 'ok', NULL), ('@w', 'con_gone', 'gone', 'github', 1, 'bgr_a', 'removed', 'tunnel', 'removed', 0);
INSERT INTO subscriptions (workspace_id, id, root_principal_id, client, key_wdek, key_kref) VALUES ('@w', 'sub_a', '@u', 'c', '\x00', 'k');
INSERT INTO sources (workspace_id, id, connection_id, kind, args, args_hash, root_principal_id, cap_s, min_s, max_s, exp, status, sync)
VALUES ('@w', 'src_gone', 'con_gone', 'k', '\x00', '\x00', '@u', 60, 60, 60, now(), 'active', 'none');
`

// work is something a job has to do in a workspace.
type work struct {
	job  string
	seed string // @w is the workspace, @u its owner, @end when it is due
	left string // counts what is still to be done
	due  string // the table.column with the end; "": it is to be done at once
	rule time.Duration
	use  bool // done only in a workspace that may be used
}

var allWork = []work{
	{job: connectJob, seed: `INSERT INTO connect_sessions (workspace_id, id, app_id, user_id, external_user, connector, binding, state, deadline, created_at, ended_at, epoch, narrowings, link_hash, private_enc, private_wdek, private_kref)
 VALUES ('@w', 'cns_a', 'app_product', '@u', 'u1', 'github', '{}', 'completed', '@end', now(), '@end', 0, 0, '\x00', '\x00', '\x00', 'k')`,
		left: `SELECT count(*) FROM connect_sessions WHERE workspace_id = $1`, due: "connect_sessions.ended_at", rule: 7 * 24 * time.Hour},
	{job: "watches", seed: `INSERT INTO watches (workspace_id, id, connection_id, kind, args, events, subscription_id, source_id, cap_s, owner_principal_id,
			chain, root_principal_id, client) VALUES ('@w', 'wat_a', 'con_gone', 'k', '{}', '{e}', 'sub_a', 'src_gone', 60, '@u', '{@u}', '@u', 'c')`,
		left: `SELECT count(*) FROM watches WHERE workspace_id = $1 AND status = 'active'`},
	{job: "sources", seed: `INSERT INTO sources (workspace_id, id, connection_id, kind, args, args_hash, root_principal_id, cap_s, min_s, max_s, exp, status, sync)
			VALUES ('@w', 'src_a', 'con_live', 'k', '\x00', '\x01', '@u', 60, 60, 60, now(), 'active', 'remove')`,
		left: `SELECT count(*) FROM sources WHERE workspace_id = $1 AND id = 'src_a' AND status <> 'removed'`},
	{job: "sources", seed: `INSERT INTO sources (workspace_id, id, connection_id, kind, args, args_hash, root_principal_id, cap_s, min_s, max_s, exp, status, sync,
			updated_at) VALUES ('@w', 'src_b', 'con_live', 'k', '\x00', '\x02', '@u', 60, 60, 60, now(), 'failing', 'none', now() - interval '1 day')`,
		left: `SELECT count(*) FROM sources WHERE workspace_id = $1 AND id = 'src_b' AND sync = 'none'`, use: true},
	{job: "approvals", seed: `INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, connection_id, op, tier, dh,
			summary, policy_version, approvers, expires_at) VALUES ('@w', 'apr_a', 'call_a', '@u', '@u', '{@u}', '\x00', 'fam_a', 'con_live', 'x.y@1', 'op', '\x00', 's', '\x00', '{}', '@end')`,
		left: `SELECT count(*) FROM approvals WHERE workspace_id = $1 AND status = 'pending'`, due: "approvals.expires_at"},
	{job: leftJob, seed: `INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, connection_id, op, tier, dh,
			summary, policy_version, approvers, expires_at, status) VALUES ('@w', '` + ids.New(ids.PrefixApproval) + `', 'call_a', '@u', '@u', '{@u}', '\x00', 'fam_a', 'con_live', 'x.y@1', 'op', '\x00',
			's', '\x00', '{}', '@end', 'executing')`,
		left: `SELECT count(*) FROM approvals WHERE workspace_id = $1 AND status = 'executing'`},
	{job: leftJob, seed: `INSERT INTO call_starts (workspace_id, id, executor, kind, call_id, connection_id, connector, broker_id, chain, op, tier, outcome,
			rules, grants, started_at) VALUES ('@w', '` + ids.New(ids.PrefixAuditEntry) + `', 'gone', 'call', 'call_a', 'con_live', 'x', 'brk_a', '{@u}', 'x.y@1',
			'op', 'allow', '{}', '{"\\x00"}', now())`,
		left: `SELECT count(*) FROM call_starts WHERE workspace_id = $1`},
	{job: leftJob, seed: `INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, connection_id, op, tier, dh,
			summary, policy_version, approvers, expires_at, status) VALUES ('@w', 'apr_service', 'call_service', '@u', '@u', '{@u}', '\x00', 'fam_a', 'con_live', 'x.y@1', 'op', '\x00',
			's', '\x00', '{}', now() - interval '2 days', 'expired');
		INSERT INTO service_question_calls (workspace_id, call_id, connection_id, requester_leaf, active_approval, status, payload_enc, payload_wdek, payload_kref, created_at, ended_at, drop_at)
			VALUES ('@w', 'call_service', 'con_live', '@u', 'apr_service', 'unknown', '\x00', '\x00', 'k', now() - interval '3 days', now() - interval '2 days', now() - interval '1 day');
		INSERT INTO service_questions (workspace_id, approval_id, call_id, broker_id, connection_id, continuation, question_digest, question_enc, question_wdek, question_kref, deadline, drop_at)
			VALUES ('@w', 'apr_service', 'call_service', 'brk_a', 'con_live', 'closed', decode(repeat('00', 32), 'hex'), '\x00', '\x00', 'k', now() - interval '2 days', now() - interval '1 day');
		INSERT INTO approval_statements (workspace_id, approval_id, nonce, statement, broker_id, iat, exp, n)
			VALUES ('@w', 'apr_service', '\x01', '\x00', 'brk_a', now() - interval '3 days', now() - interval '2 days', 1);
		INSERT INTO service_question_answers (workspace_id, approval_id, nonce, answer_digest, answer_enc, answer_wdek, answer_kref, created_at, drop_at)
			VALUES ('@w', 'apr_service', '\x01', decode(repeat('00', 32), 'hex'), '\x00', '\x00', 'k', now() - interval '2 days', now() - interval '1 day')`,
		left: `SELECT (SELECT count(*) FROM service_question_calls WHERE workspace_id = $1 AND call_id = 'call_service') +
			(SELECT count(*) FROM service_questions WHERE workspace_id = $1 AND approval_id = 'apr_service') +
			(SELECT count(*) FROM service_question_answers WHERE workspace_id = $1 AND approval_id = 'apr_service')`},
	{job: eventsJob, seed: `INSERT INTO event_dead_letters (workspace_id, subscription_id, event_id, type, deliveries, expires_at)
			VALUES ('@w', 'sub_a', 'evt_a', 't', 1, '@end')`,
		left: `SELECT count(*) FROM event_dead_letters WHERE workspace_id = $1`, due: "event_dead_letters.expires_at"},
	{job: "idempotency keys", seed: `INSERT INTO idempotency_keys (workspace_id, principal_id, key, request_hash, response_status, expires_at)
			VALUES ('@w', '@u', 'k', '\x00', 200, '@end')`,
		left: `SELECT count(*) FROM idempotency_keys WHERE workspace_id = $1`, due: "idempotency_keys.expires_at"},
	{job: "withheld values", seed: `INSERT INTO withheld_items (workspace_id, id, path, reason, value_enc, value_wdek, value_kref, expires_at, connection_id, subscription_id,
			event_id) VALUES ('@w', 'w_a', 'p', 'r', '\x00', '\x00', 'k', '@end', 'con_live', 'sub_a', 'evt_a')`,
		left: `SELECT count(*) FROM withheld_items WHERE workspace_id = $1 AND shredded_at IS NULL`, due: "withheld_items.expires_at"},
	{job: "files", seed: `INSERT INTO file_handles (workspace_id, id, call_id, chain_hash, input_sealed, fingerprint, policy_version, expires_at)
			VALUES ('@w', 'fh_a', 'call_a', '\x00', '\x00', '{}', 1, '@end')`,
		left: `SELECT count(*) FROM file_handles WHERE workspace_id = $1`, due: "file_handles.expires_at"},
	{job: "signed-out devices", seed: `INSERT INTO devices (workspace_id, id, user_id) VALUES ('@w', 'dev_a', '@u');
			INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level, not_after) VALUES ('@w', 'fam_a', 'dev_a', '@u', 'standard', '@end')`,
		left: `SELECT count(*) FROM devices WHERE workspace_id = $1 AND id = 'dev_a' AND status = 'active'`, due: "token_families.end"},
	{job: "kept items", seed: `INSERT INTO kept_items (workspace_id, connection_id, op, item, input, renew_at, next_try, call_id, chain, created_at)
			VALUES ('@w', 'con_gone', 'o', 'gone', '{}', now(), now(), 'call_a', '{@u}', now())`,
		left: `SELECT count(*) FROM kept_items WHERE workspace_id = $1 AND item = 'gone' AND left_code IS NULL`}, // no broker can end it: it is given up
	{job: "kept items", seed: `INSERT INTO kept_items (workspace_id, connection_id, op, item, input, renew_at, next_try, call_id, chain, created_at, ending_since, left_code)
			VALUES ('@w', 'con_gone', 'o', 'left', '{}', now(), now(), 'call_a', '{@u}', now(), now(), 'broker_revoked')`,
		left: `SELECT count(*) FROM kept_items WHERE workspace_id = $1 AND item = 'left'`, use: true}, // somebody is told of it
	{job: "kept items", seed: `INSERT INTO kept_items (workspace_id, connection_id, op, item, input, renew_at, next_try, call_id, chain, created_at)
			VALUES ('@w', 'con_live', 'github.issue.get', 'due', '{}', now(), now(), 'call_a', '{@u}', now())`,
		left: `SELECT count(*) FROM kept_items WHERE workspace_id = $1 AND item = 'due' AND attempts = 0`}, // tried, and it fails for want of a broker: a draft that isn't moved on posts by itself
	{job: "OAuth flows", seed: `INSERT INTO oauth_flows (workspace_id, flow_id, principal_id, connection_id, state_hash, expires_at, created_at)
			VALUES ('@w', 'oaf_a', '@u', 'con_live', '\x00', '@end', now())`,
		left: `SELECT count(*) FROM oauth_flows WHERE workspace_id = $1`, due: "oauth_flows.expires_at", rule: admin.OAuthStateTTL},
	{job: "OAuth flows", seed: `INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
			VALUES ('@w', 'brk_s', 'bgr_a', '\x01', '\x02', '\x03', 'active', 's', 'enr_a');
			INSERT INTO store_standings (workspace_id, broker_id, ordinary) VALUES ('@w', 'brk_s', false);
			INSERT INTO sign_in_places (workspace_id, connection_id, slot) VALUES ('@w', 'con_live', 'default');
			INSERT INTO sign_ins_under_way (workspace_id, id, connection_id, slot, ordered, begun_at) VALUES ('@w', 'a', 'con_live', 'default', 0, '@end')`,
		left: `SELECT count(*) FROM sign_ins_under_way WHERE workspace_id = $1`, due: "sign_ins_under_way.begun_at", rule: tunnelhub.SignInTime},
	{job: statesJob, // the broker of the connection is not there
		left: `SELECT count(*) FROM connections WHERE workspace_id = $1 AND id = 'con_live' AND app_state = 'ok'`},
	{job: "keys", seed: `INSERT INTO workspace_keys (workspace_id, id, purpose, key_ref, version, status, public_key, retire_after)
			SELECT workspace_id, 'key_a', purpose, replace(key_ref, '"version":' || version, '"version":99'), 99, 'retiring', public_key, '@end' FROM workspace_keys WHERE workspace_id = '@w' AND purpose = 'token-sign'`,
		left: `SELECT count(*) FROM workspace_keys WHERE workspace_id = $1 AND id = 'key_a' AND status = 'retiring'`, due: "workspace_keys.retire_after"},
	{job: "read taints", seed: `INSERT INTO read_taints (workspace_id, chain_hash, ref, taint, expires_at) VALUES ('@w', '\x00', 'evt_a', 'high', '@end')`,
		left: `SELECT count(*) FROM read_taints WHERE workspace_id = $1`, due: "read_taints.expires_at"},
	{job: "watch batches", seed: `INSERT INTO write_marks (workspace_id, connection_id, subject_key, call_id, root_principal_id, client, via_kind, executed_at, expires_at)
			VALUES ('@w', 'con_live', '\x00', 'call_a', '@u', 'c', 'agent', now(), '@end')`,
		left: `SELECT count(*) FROM write_marks WHERE workspace_id = $1`, due: "write_marks.expires_at"},
	{job: "audit retention", seed: `INSERT INTO audit_entries (workspace_id, id, kind, seq, prev_hash, sequenced_at, body, entry, salt, commit_hash, leaf_hash, created_at)
			VALUES ('@w', 'aud_old', 'call', 1000000, '\x00', now(), '{}', '{}', '\x00', '\x00', '\x00', now() - interval '402 days'),
				('@w', 'aud_young', 'call', 1000001, '\x00', now(), '{}', '{}', '\x00', '\x00', '\x00', now() - interval '399 days');
			INSERT INTO audit_checkpoints (workspace_id, id, tree_size, root_hash, signed_note) VALUES ('@w', 'ckp_a', 1000001, '\x00', '')`,
		left: `SELECT 2 - count(*) FROM audit_entries WHERE workspace_id = $1 AND (id = 'aud_old' AND salt IS NULL OR id = 'aud_young' AND salt IS NOT NULL)`},
	{job: "delivery markers", seed: `INSERT INTO audit_outbox_delivered (workspace_id, outbox_id, delivered_at) VALUES ('@w', -1, now() - interval '1 year')`,
		left: `SELECT count(*) FROM audit_outbox_delivered WHERE workspace_id = $1 AND outbox_id = -1`},
	{job: "MCP usage", seed: `INSERT INTO mcp_usage (workspace_id, connection_id, server, day, consumer, used) SELECT '@w', con, '', to_char(now() - n * interval '1 day', 'YYYY-MM-DD'), '', 1
			FROM unnest('{con_live,con_gone}'::text[]) con, unnest('{34,37}'::int[]) n`, // no call is made any more, and one connection is gone
		left: `SELECT count(*) - 2 FROM mcp_usage WHERE workspace_id = $1`},
}

// Every job does its work in a second workspace, there only, and says when the rest is due. A workspace that may not be used
// is tidied up all the same, and its scheduled drafts are moved on; nothing else that needs the service or a broker is begun.
func TestEveryJobServesEveryWorkspace(t *testing.T) {
	for name, usable := range map[string]bool{"in use": true, "suspended": false} {
		t.Run(name, func(t *testing.T) {
			home, other, _ := newSides(t)
			ctx, fix := t.Context(), team.New(t, home.db)
			home.inUse = func(context.Context, core.WorkspaceID) (core.Begun, bool, error) { return core.Begun{}, usable, nil }
			end := time.Now().Add(30 * time.Minute).Truncate(time.Second) // as the database keeps it
			exec := func(s *side, sql string) {
				t.Helper()
				r := strings.NewReplacer("@w", string(s.cfg.Workspace), "@u", string(s.ownerID), "@end", end.Format(time.RFC3339Nano))
				for _, stmt := range strings.Split(r.Replace(sql), ";\n") {
					if strings.TrimSpace(stmt) != "" {
						fix.Exec(stmt)
					}
				}
			}
			for _, s := range []*side{home, other} {
				exec(s, workSeed)
				s.missing = fix.WorkspaceOnly(string(s.cfg.Workspace), fix.Account("m"+s.owner), "m"+s.owner, store.RoleMember)
			}
			todo := append(slices.Clone(allWork), work{job: "memberships", left: `SELECT 1 - count(*) FROM ` + fix.Ident("memberships") +
				` WHERE workspace_id = $1 AND user_id = '@missing'`})
			left := func(s *side, w work) bool {
				return fix.Count(strings.ReplaceAll(w.left, "@missing", s.missing), string(s.cfg.Workspace)) != 0
			}
			run := func(s *side, j jobs.Job) time.Duration {
				t.Helper()
				next, err := j.Run(ctx, s.cfg.Workspace)
				if err != nil {
					t.Fatalf("%s: %v", j.Name, err)
				}
				return next
			}
			all := home.backgroundJobs(home.audit)
			for _, j := range all {
				if !slices.Contains([]string{logJob, notifyJob, ordersJob, deletionJob, accountsJob, managedJob, browsersJob, workJob}, j.Name) && !slices.ContainsFunc(todo, func(w work) bool { return w.job == j.Name }) {
					t.Errorf("nothing is tried of the job %q", j.Name) // those have tests of their own
				}
			}
			for _, w := range todo {
				i := slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == w.job })
				if i < 0 {
					t.Fatalf("no job %q", w.job)
				}
				exec(home, w.seed) // only now: the round of an earlier case may be of the same job
				exec(other, w.seed)
				if !left(home, w) || !left(other, w) {
					t.Fatalf("%s: nothing to do: %s", w.job, w.left)
				}
				if w.due != "" {
					next := run(other, all[i])
					if !left(other, w) {
						t.Errorf("%s: done before its time: %s", w.job, w.left)
					}
					if most := time.Until(end) + w.rule + time.Second; next <= most-time.Minute || next > most {
						t.Errorf("%s: next round in %s, want %s", w.job, next, most)
					}
					table, column, _ := strings.Cut(w.due, ".")
					if column == "end" { // worked out (kelso_family_end); the seed has a chosen one
						column = "not_after"
					}
					fix.Exec(fmt.Sprintf(`UPDATE %s SET %s = now() - interval '30 days' WHERE %[2]s = $1`, table, column), end)
				}
				run(other, all[i])
				if want := w.use && !usable; left(other, w) != want {
					t.Errorf("%s: left to do: %t, want %t: %s", w.job, !want, want, w.left)
				}
				if !left(home, w) {
					t.Errorf("%s: a round for one workspace served the other: %s", w.job, w.left)
				}
			}
		})
	}
}

// The operator's "keep" prunes nothing, however old it is.
func TestAuditRetentionKeep(t *testing.T) {
	home, _, _ := newSides(t, func(f *serveFlags) { f.auditRetentionDays = 0 })
	fix, wsp := team.New(t, home.db), string(home.cfg.Workspace)
	w := allWork[slices.IndexFunc(allWork, func(w work) bool { return w.job == "audit retention" })]
	for _, stmt := range strings.Split(strings.ReplaceAll(w.seed, "@w", wsp), ";\n") {
		fix.Exec(stmt)
	}
	all := home.backgroundJobs(home.audit)
	if _, err := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == w.job })].Run(t.Context(), home.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
	if n := fix.Count(`SELECT count(*) FROM audit_entries WHERE workspace_id = $1 AND pruned_at IS NOT NULL`, wsp); n != 0 {
		t.Errorf("%d entries pruned", n)
	}
}

// Whoever adds a background job says whether its rounds count as use of an access: one that did by mistake would keep every
// access alive.
func TestEveryJobSaysWhetherItIsUse(t *testing.T) {
	home, _, _ := newSides(t)
	var names []string
	for _, j := range home.backgroundJobs(home.audit) {
		names = append(names, j.Name)
		if accessuse.Jobs[j.Name] == 0 {
			t.Errorf("%q isn't in accessuse.Jobs", j.Name)
		}
	}
	for name := range accessuse.Jobs {
		if !slices.Contains(names, name) {
			t.Errorf("%q is in accessuse.Jobs and is no job", name)
		}
	}
}

// An order to destroy a credential makes its job due again until the store has confirmed it, also when the store is away. Else
// nothing would send it once the store is back.
func TestAnOpenOrderIsDue(t *testing.T) {
	home, other, _ := newSides(t)
	fix, wsp := team.New(t, home.db), string(other.cfg.Workspace)
	all := home.backgroundJobs(home.audit)
	orders := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == ordersJob })]
	due := func(what string, want time.Duration) {
		t.Helper()
		if next, err := orders.Run(t.Context(), other.cfg.Workspace); err != nil || next != want {
			t.Errorf("%s: next round in %s, %v, want %s", what, next, err, want)
		}
	}
	due("no store", 0)
	fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_a', 'a')`, wsp)
	fix.Exec(`INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
		VALUES ($1, 'brk_a', 'bgr_a', '\x01', '\x02', '\x03', 'active', 's', 'enr_a')`, wsp)
	fix.Exec(`INSERT INTO store_standings (workspace_id, broker_id, ordinary) VALUES ($1, 'brk_a', false)`, wsp)
	due("no order", 0)
	fix.Exec(`INSERT INTO credential_orders (workspace_id, connection_id, slot, up_to, changed_at) VALUES ($1, 'con_a', 'default', 3, now())`, wsp)
	due("an open order", time.Minute)
}

// A lease that runs out ends the access to a browser with nobody asking, and so does an hour in the queue. Nothing else happens
// in the workspace then. What is over already makes nothing due, or the job would run for as long as a worker is away.
func TestABrowsersLeaseIsDue(t *testing.T) {
	home, _, _ := newSides(t)
	fix, wsp := team.New(t, home.db), string(home.cfg.Workspace)
	all := home.backgroundJobs(home.audit)
	job := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == browsersJob })]
	due := func(what string, from, to time.Duration) {
		t.Helper()
		if next, err := job.Run(t.Context(), home.cfg.Workspace); err != nil || next < from || next > to {
			t.Errorf("%s: next round in %s, %v, want %s to %s", what, next, err, from, to)
		}
	}
	due("no browser", 0, 0)
	fix.Exec(`INSERT INTO browser_hosts (workspace_id, id, name) VALUES ($1, 'brh_a', 'den')`, wsp)
	fix.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, browser_host_id, status, origin)
		VALUES ($1, 'con_b', 'shop', 'browser', 1, 'brh_a', 'active', 'tunnel')`, wsp)
	fix.Exec(`INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level) VALUES ($1, 'fam_b', $2, $2, 'standard')`, wsp, string(home.ownerID))
	session := `INSERT INTO browser_sessions (workspace_id, id, connection_id, family_id, work_session_id, purpose, start_url, length_s, state, created_at, queued_at, turn_at)
		VALUES ($1, $2, 'con_b', 'fam_b', 'ws_b', 'p', '', 60, $3, now(), now(), `
	fix.Exec(session+`now())`, wsp, "brs_a", "ready")
	fix.Exec(`INSERT INTO browser_profiles (workspace_id, connection_id, hosts, max_file_bytes, session_id, lease_end)
		VALUES ($1, 'con_b', '{a.example}', 0, 'brs_a', now() + interval '2 minutes')`, wsp)
	due("a lease", time.Minute, 2*time.Minute)
	if !job.Home {
		t.Error("workspaces without browsers have rounds of it")
	}
	fix.Exec(`UPDATE browser_profiles SET lease_end = now() - interval '1 second' WHERE workspace_id = $1`, wsp)
	due("the lease ran out", 0, 0)
	if n := fix.Count(`SELECT count(*) FROM browser_sessions WHERE workspace_id = $1 AND state = 'ending' AND end_reason = 'lease_ended'`, wsp); n != 1 {
		t.Error("the session goes on")
	}
	fix.Exec(session+`NULL)`, wsp, "brs_b", "waiting")
	due("one waits", 50*time.Minute, time.Hour)
	fix.Exec(`UPDATE browser_sessions SET queued_at = now() - interval '2 hours' WHERE workspace_id = $1 AND id = 'brs_b'`, wsp)
	due("it has waited too long", 0, 0)
	if n := fix.Count(`SELECT count(*) FROM browser_sessions WHERE workspace_id = $1 AND id = 'brs_b' AND end_reason = 'waited_too_long'`, wsp); n != 1 {
		t.Error("it still waits")
	}

	// One that can't be ended is told of, and the job can still be woken for the others.
	fix.Exec(session+`now())`, wsp, "brs_c", "ready")
	for _, sql := range []string{
		`UPDATE browser_profiles SET session_id = 'brs_c', lease_end = now() - interval '1 second', uncertain_since = NULL WHERE connection_id = 'con_b'`,
		`CREATE FUNCTION stays() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'it stays'; END $$`,
		`CREATE TRIGGER stays BEFORE UPDATE ON browser_sessions FOR EACH ROW EXECUTE FUNCTION stays()`,
	} {
		fix.Exec(sql)
	}
	var p *jobs.Partly
	if _, err := job.Run(t.Context(), home.cfg.Workspace); !errors.As(err, &p) || p.Next >= 0 || !strings.Contains(err.Error(), "con_b") {
		t.Errorf("a profile that fails: %v", err)
	}
}

// A stop that a broker hasn't confirmed makes the job due by itself: a minute after the stop, and again and again until it
// is confirmed. Nothing else happens in the workspace then, so without this the broker would hear of it hours later.
func TestAnUnconfirmedStopIsDue(t *testing.T) {
	home, other, _ := newSides(t)
	fix, wsp := team.New(t, home.db), string(other.cfg.Workspace)
	all := home.backgroundJobs(home.audit)
	kept := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == keptJob })]
	fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_a', 'a')`, wsp)
	fix.Exec(`INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
		VALUES ($1, 'brk_a', 'bgr_a', '\x01', '\x02', '\x03', 'active', 's', 'j')`, wsp)
	fix.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, broker_id, status, origin, stops, stops_confirmed, end_stop, updated_at)
		VALUES ($1, 'con_a', 'a', 'github', 1, 'bgr_a', 'brk_a', 'removed', 'tunnel', 1, 0, 1, now())`, wsp)
	due := func(what, change string, ok func(next time.Duration) bool) {
		t.Helper()
		if change != "" {
			fix.Exec(change, wsp)
		}
		next, err := kept.Run(t.Context(), other.cfg.Workspace)
		if err != nil || !ok(next) {
			t.Errorf("%s: next round in %s, %v", what, next, err)
		}
	}
	due("just stopped", "", func(next time.Duration) bool { return next > 0 && next <= time.Minute })
	due("a minute ago", `UPDATE connections SET updated_at = now() - interval '2 minutes' WHERE workspace_id = $1`,
		func(next time.Duration) bool { return next < 0 })
	due("held back for a draft that is tried later", `INSERT INTO kept_items (workspace_id, connection_id, op, item, input, renew_at, next_try, acts_at, call_id, chain,
		created_at, ending_since) VALUES ($1, 'con_a', 'o', 'Q1', '{}', now(), now() + interval '30 minutes', now() + interval '30 days', 'call_a', '{usr_a}', now(), now())`,
		func(next time.Duration) bool { return next > 20*time.Minute })
	fix.Exec(`DELETE FROM kept_items WHERE workspace_id = $1`, wsp)
	browser := `INSERT INTO browser_runs (workspace_id, id, provider_id, root, state, holds, sent_at, freed_by, over_at)
		VALUES ($1, '%s', 'con_a', 'usr_a', 'freed', false, now(), 'usr_a', now() + interval '%s')`
	due("held back for a browser that may still come", fmt.Sprintf(browser, "brr_a", "30 minutes"),
		func(next time.Duration) bool { return next > 20*time.Minute })
	fix.Exec(`DELETE FROM browser_runs WHERE workspace_id = $1`, wsp)
	due("that browser can't come any more", fmt.Sprintf(browser, "brr_b", "-1 minute"), func(next time.Duration) bool { return next < 0 })
	due("deleted at the broker", `WITH d AS (DELETE FROM kept_items WHERE workspace_id = $1) UPDATE connections SET record_run = 1, record_revision = 5,
		absent_run = 1, absent_revision = 5 WHERE workspace_id = $1`, func(next time.Duration) bool { return next == 0 })
	due("there again", `UPDATE connections SET record_run = 2, record_revision = 1 WHERE workspace_id = $1`,
		func(next time.Duration) bool { return next < 0 })
	due("confirmed", `UPDATE connections SET stops_confirmed = stops WHERE workspace_id = $1`,
		func(next time.Duration) bool { return next == 0 })
}

// asking sets up notifications for the side's owner, and returns what makes a request on g that waits for them.
func (s *side) asking() (hold func(g *gateway, n int)) {
	t, wsp, owner := s.t, s.cfg.Workspace, core.PrincipalID(s.ownerID)
	t.Helper()
	con := ids.New(ids.PrefixConnection)
	fix := team.New(t, s.db)
	fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_a', 'a')`, string(wsp))
	fix.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
		VALUES ($1, $2, 'github', 'github', 1, 'bgr_a', 'active', 'tunnel')`, string(wsp), con)
	if _, _, err := s.notify.Put(t.Context(), wsp, s.ownerID, owner, notify.Update{Dest: &notify.Destination{Kind: notify.ChannelTelegram,
		Telegram: &notify.Telegram{BotToken: canary.TelegramBot("asking"), ChatID: "5550001"}}}); err != nil {
		t.Fatal(err)
	}
	agent := core.PrincipalID(ids.New(ids.PrefixAgent))
	p := core.Principal{Workspace: wsp, ID: agent, Kind: ids.KindAgent, Level: core.LevelStandard,
		Chain: core.Chain{IDs: []core.PrincipalID{owner, agent}}, Family: core.FamilyID(ids.New(ids.PrefixFamily))}
	return func(g *gateway, n int) {
		t.Helper()
		input, err := json.Marshal(map[string]any{"owner": "acme", "repo": "api", "number": n, "body": "x"})
		if err != nil {
			t.Fatal(err)
		}
		dh, err := grant.DescriptorHash(string(wsp), con, "github.issue.comment.create@1", input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := g.approve.Hold(t.Context(), core.HoldRequest{Origin: core.CameBy(core.ConnectionID(con), p.Consumer()), Call: core.CallID(ids.New(ids.PrefixCall)), DH: [32]byte(dh),
			Descriptor: core.Descriptor{Workspace: wsp, Tier: core.TierOp, Action: core.ActionCall, Principal: p, Now: time.Now(),
				Connection: core.ConnectionRef{ID: core.ConnectionID(con), Label: "github", Connector: "github", Scope: "shared"},
				Op:         &core.OpRef{ID: "github.issue.comment.create", Version: 1, Kind: "write", Risk: 3}},
			Decision: core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes"}}, N: 1, Summary: "Comment", Input: input}); err != nil {
			t.Fatal(err)
		}
	}
}

// survivor runs one of g's jobs as serve does, in every workspace, but looks for work more often than it documents (16
// Background work). It returns once the first rounds are over: from then on only the search can find anything.
func (s *side) survivor(name string, wsp core.WorkspaceID) *jobs.Runner {
	t := s.t
	t.Helper()
	all := s.backgroundJobs(s.audit)
	j := all[slices.IndexFunc(all, func(j jobs.Job) bool { return j.Name == name })]
	if j.Find == nil || j.FindEvery > 15*time.Second {
		t.Fatalf("%s: looks for work every %s", name, j.FindEvery)
	}
	j.FindEvery = 50 * time.Millisecond
	r, err := jobs.New(jobs.Config{Home: s.cfg.Workspace, Directory: s.idn, Exists: s.st.WorkspaceExists}, j)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	until(t, "the first rounds", func() bool { return r.Ready(wsp) == nil })
	return r
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited too long for %s", what)
		}
	}
}

// Calls that take all the time they get leave the approvals of the same round enough of it.
func TestRecoveredApprovalsHaveTimeOfTheirOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute) // a round of the job
		defer cancel()
		ran := false
		err := recoverBoth(ctx, func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}, func(ctx context.Context) error {
			ran = true
			if end, _ := ctx.Deadline(); time.Until(end) < 20*time.Second {
				t.Errorf("the approvals have %s", time.Until(end))
			}
			return nil
		})
		if err == nil || !ran {
			t.Errorf("the approvals' turn came: %t, %v", ran, err)
		}
	})
}

// Two gateways on one database: the one that goes on ends what the other left executing, but only once that one is gone,
// and without a restart when it doesn't succeed at once.
func TestExecutionsOfAnotherGateway(t *testing.T) {
	survivor, gone, _ := newSides(t)
	ctx, wsp, fix := t.Context(), gone.cfg.Workspace, team.New(t, survivor.db)
	executing := func(id string) {
		t.Helper()
		holder, err := gone.lease.Hold(ctx)
		if err != nil {
			t.Fatal(err)
		}
		fix.Exec(`INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, op, tier, dh, summary,
			policy_version, approvers, expires_at, status, executor) VALUES ($1, $2, 'call_a', $3, $3, ARRAY[$3], '\x00', 'fam_a', 'kelso.settings.team@1', 'op',
			'\x00', 's', '\x00', '{}', now() + interval '1 hour', 'executing', $4)`, string(wsp), id, string(gone.ownerID), holder)
	}
	status := func(id string) string {
		return fix.Scalar(`SELECT status FROM approvals WHERE workspace_id = $1 AND id = $2`, string(wsp), id).(string)
	}
	finish := func(id string) error {
		return gone.approve.Finish(ctx, wsp, core.ApprovalID(id), core.ExecutionResult{Status: core.ApprovalExecuted})
	}
	if !survivor.calls.Records() {
		t.Error("the gateway doesn't record its calls")
	}
	live, dead, stuck := ids.New(ids.PrefixApproval), ids.New(ids.PrefixApproval), ids.New(ids.PrefixApproval)
	executing(live)
	r := survivor.survivor(leftJob, wsp) // it starts while the other one executes
	time.Sleep(300 * time.Millisecond)   // several searches
	if err := finish(live); err != nil || status(live) != string(core.ApprovalExecuted) {
		t.Fatalf("the live one is %s: %v", status(live), err)
	}

	leases := fix.Ident("gateway_leases")
	executing(dead)
	fix.Exec(`UPDATE ` + leases + ` SET until = clock_timestamp()`)
	until(t, "the end of the dead one", func() bool { return status(dead) == string(core.ApprovalUnknown) })
	if err := finish(dead); kelso.CodeOf(err) != problem.ApprovalClosed || status(dead) != string(core.ApprovalUnknown) {
		t.Fatalf("a late result: %v, now %s", err, status(dead))
	}
	fix.Exec(`INSERT INTO call_starts (workspace_id, id, executor, kind, call_id, connection_id, connector, broker_id, chain, op, tier, outcome, rules, grants, started_at)
		VALUES ($1, $2, 'gone', 'call', 'call_b', 'con_a', 'x', 'brk_a', ARRAY[$3], 'x.y@1', 'op', 'allow', '{}', '{x}', now())`,
		string(wsp), ids.New(ids.PrefixAuditEntry), string(gone.ownerID))
	until(t, "the end of a call without an approval", func() bool { return fix.Count(`SELECT count(*) FROM call_starts`) == 0 })

	fix.Exec(`REVOKE UPDATE ON approvals FROM kelso_app`)
	executing(stuck)
	fix.Exec(`UPDATE ` + leases + ` SET until = clock_timestamp()`)
	until(t, "a failure", func() bool {
		return slices.ContainsFunc(r.Failing(), func(f jobs.Failure) bool { return f.Workspace == wsp })
	})
	fix.Exec(`GRANT UPDATE ON approvals TO kelso_app`)
	until(t, "the end of the one that failed", func() bool { return status(stuck) == string(core.ApprovalUnknown) })
}

// A gateway that ended right after it committed a request told nobody. The one that goes on finds the request and sends one
// message.
func TestNotificationOfAnotherGateway(t *testing.T) {
	tg := notifytest.Telegram(t)
	clock := testkit.NewClock(time.Now())
	survivor, gone, _ := newSides(t, func(f *serveFlags) {
		f.notifyTune = notifyTuning{client: tg.Client(), telegramAPI: tg.URL, clock: clock}
	})
	hold := gone.asking()
	survivor.survivor(notifyJob, gone.cfg.Workspace)
	hold(gone.gateway, 1)
	clock.Advance(notify.DefaultCoalesce + time.Minute) // it is behind the approvals' clock
	until(t, "the message", func() bool { return len(tg.Requests()) > 0 })
	time.Sleep(300 * time.Millisecond) // several searches
	if n := len(tg.Requests()); n != 1 {
		t.Fatalf("%d messages", n)
	}
}

// While a workspace may not be used its notifications wait, and afterwards one message tells of all that is still open: no
// burst of old ones. The gateway serves the workspace beside its own.
func TestNotificationsOfASuspendedWorkspace(t *testing.T) {
	tg := notifytest.Telegram(t)
	clock := testkit.NewClock(time.Now())
	home, other, _ := newSides(t, func(f *serveFlags) {
		f.notifyTune = notifyTuning{client: tg.Client(), telegramAPI: tg.URL, clock: clock}
	})
	ctx, wsp := t.Context(), other.cfg.Workspace
	hold := other.asking()
	round := func(may bool, broken error, want int) {
		t.Helper()
		clock.Advance(notify.DefaultCoalesce + time.Minute)
		home.inUse = func(context.Context, core.WorkspaceID) (core.Begun, bool, error) { return core.Begun{}, may, broken }
		if _, err := home.notifyRound(ctx, wsp); (err != nil) != (broken != nil) {
			t.Fatalf("a round: %v", err)
		}
		if n := len(tg.Requests()); n != want {
			t.Fatalf("%d messages, want %d", n, want)
		}
	}
	for n := range 3 {
		hold(home.gateway, n)
		round(false, nil, 0)
	}
	round(true, context.DeadlineExceeded, 0) // nobody can say: it may not
	round(true, nil, 1)
	if text := fmt.Sprint(tg.Requests()[0].JSON()["text"]); !strings.Contains(text, "3 requests wait for you") {
		t.Fatalf("message %q", text)
	}
	round(true, nil, 1)
}

// One object of each kind in each of two workspaces that are alike in everything but the workspace, down to the caller's own
// ids: only the workspace can be what keeps the caller of one from the object of the other. Each is asked for with the
// token of the second workspace, which gets its own and not_found for the other.
func TestObjectsOfAnotherWorkspaceAreNotFound(t *testing.T) {
	home, other, _ := newSides(t)
	ctx, pk, fix := t.Context(), newProofKey(t), team.New(t, home.db)
	h, o, bob := string(home.cfg.Workspace), string(other.cfg.Workspace), string(other.ownerID)
	tr, err := redeemCode(t, other.gateway, pk, cliCode(t, other.gateway, pk, other.owner, "/v1"))
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path string, body any) answer {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		nonce, err := other.tokens.DPoPNonce(ctx, other.cfg.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequestWithContext(ctx, method, gwOrigin+path, strings.NewReader(string(b)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Kelso-Client", "test")
		r.Header.Set("Authorization", "DPoP "+tr.AccessToken)
		r.Header.Set("DPoP", pk.proof(t, method, gwOrigin+path, nonce, tr.AccessToken))
		return other.serve(r)
	}
	made := func(path string, body any) string {
		t.Helper()
		a := send(http.MethodPost, path, body)
		var v struct{ ID string }
		if err := json.Unmarshal(a.body, &v); err != nil || a.code != http.StatusCreated || v.ID == "" {
			t.Fatalf("%s: %d %s", path, a.code, a.body)
		}
		return v.ID
	}
	sub, agent := made("/v1/subscriptions", map[string]any{"name": "s"}), made("/v1/agents", map[string]any{"name": "helper", "jkt": newProofKey(t).jkt()})
	fix.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_a', 'a')`, o)
	con, src := ids.New(ids.PrefixConnection), ids.New(ids.PrefixSource)
	fix.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
		VALUES ($1, $2, 'c', 'github', 1, 'bgr_a', 'active', 'tunnel')`, o, con)
	fix.Exec(`INSERT INTO sources (workspace_id, id, connection_id, kind, args, args_hash, root_principal_id, cap_s, min_s, max_s, exp)
		VALUES ($1, $2, $3, 'k', '\x00', '\x00', $4, 60, 60, 60, now() + interval '1 day')`, o, src, con, bob)
	watch, approval, session, family := ids.New(ids.PrefixWatch), ids.New(ids.PrefixApproval), ids.New(ids.PrefixSession), ids.New(ids.PrefixFamily)
	fix.Exec(`INSERT INTO watches (workspace_id, id, connection_id, kind, args, events, subscription_id, source_id, cap_s, owner_principal_id, chain,
		root_principal_id, client) SELECT workspace_id, $2, $3, 'k', '{}', '{e}', id, $4, 60, root_principal_id, ARRAY[root_principal_id], root_principal_id, client
		FROM subscriptions WHERE workspace_id = $1 AND id = $5`, o, watch, con, src, sub)
	fix.Exec(`INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, connection_id, op, tier, dh, summary,
		policy_version, approvers, expires_at) VALUES ($1, $2, $3, $4, $4, ARRAY[$4], '\x00', 'fam_a', $5, 'x.y@1', 'op', '\x00', 's', '\x00', '{}', now() + interval '1 hour')`,
		o, approval, ids.New(ids.PrefixCall), bob, con)
	own := fix.Scalar(`SELECT id FROM token_families WHERE workspace_id = $1 AND root_principal_id = $2 ORDER BY created_at DESC LIMIT 1`, o, bob).(string)
	fix.Exec(`INSERT INTO work_sessions (workspace_id, id, root_principal_id, creator_principal_id, creator_family_id, expires_at)
		VALUES ($1, $2, $3, $3, $4, now() + interval '1 hour')`, o, session, bob, own)

	// twin copies a row to the first workspace, all of it but the workspace and the id.
	twin := func(table, id, as string) string {
		t.Helper()
		fix.Exec(`INSERT INTO `+table+` SELECT (jsonb_populate_record(x, jsonb_build_object('workspace_id', $1::text, 'id', $2::text))).*
			FROM `+table+` x WHERE x.workspace_id = $3 AND x.id = $4`, h, as, o, id)
		return as
	}
	twin("users", bob, bob)
	for _, id := range []string{"wsid", "id"} { // the caller's own session and family, which the others hang on
		if id == "wsid" {
			fix.Exec(`INSERT INTO work_sessions SELECT (jsonb_populate_record(x, jsonb_build_object('workspace_id', $1::text))).* FROM work_sessions x
				WHERE x.workspace_id = $2 AND x.id IN (SELECT wsid FROM token_families WHERE workspace_id = $2 AND id = $3)`, h, o, own)
			continue
		}
		twin("token_families", own, own)
	}
	fix.Exec(`INSERT INTO token_families SELECT (jsonb_populate_record(x, jsonb_build_object('id', $1::text, 'parent_family_id', $2::text, 'depth', 1))).*
		FROM token_families x WHERE x.workspace_id = $3 AND x.id = $2`, family, own, o)
	twin("broker_groups", "bgr_a", "bgr_a")
	twin("connections", con, con)
	twin("sources", src, src)
	twin("subscriptions", sub, sub)

	chain := core.Chain{IDs: []core.PrincipalID{core.PrincipalID(bob)}}
	handle := func(s *side) (id core.FileHandleID) {
		t.Helper()
		if err := s.st.WithWorkspace(ctx, s.cfg.Workspace, func(q *store.Queries) error {
			fh, err := s.files.Handles.Create(ctx, q, s.cfg.Workspace, core.FileHandleSpec{Call: core.CallID(ids.New(ids.PrefixCall)), Chain: chain,
				InputSealed: []byte("x"), PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Minute)})
			id = fh.ID
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	stage := func(s *side) core.StageID {
		t.Helper()
		f, err := s.files.Stages.Create(ctx, s.cfg.Workspace, core.StageSpec{Chain: chain, Name: "a.txt", Declared: "text/plain"}, strings.NewReader("hello"))
		if err != nil {
			t.Fatal(err)
		}
		return f.ID
	}
	call := func(method, path string) func(id string) string {
		return func(id string) string {
			a := send(method, strings.ReplaceAll(path, "@", id), nil)
			if a.code < 300 {
				return ""
			}
			return a.problem()
		}
	}
	code := func(err error) string {
		if err == nil {
			return ""
		}
		return string(kelso.CodeOf(err))
	}
	for _, c := range []struct {
		what         string
		ask          func(id string) string
		mine, theirs string
	}{
		{"watch", call(http.MethodGet, "/v1/watches/@"), watch, twin("watches", watch, ids.New(ids.PrefixWatch))},
		{"approval", call(http.MethodGet, "/v1/approvals/@"), approval, twin("approvals", approval, ids.New(ids.PrefixApproval))},
		{"work session", call(http.MethodGet, "/v1/sessions/@"), session, twin("work_sessions", session, ids.New(ids.PrefixSession))},
		{"token family", call(http.MethodPost, "/v1/tokens/@/revoke"), family, twin("token_families", family, ids.New(ids.PrefixFamily))},
		{"agent", call(http.MethodDelete, "/v1/agents/@"), agent, twin("agents", agent, ids.New(ids.PrefixAgent))},
		{"file", func(id string) string {
			_, err := home.files.Handles.Claim(ctx, core.Principal{Workspace: other.cfg.Workspace, Chain: chain}, core.FileHandleID(id), "")
			return code(err)
		}, string(handle(other)), string(handle(home))},
		{"stage", func(id string) string {
			_, err := home.files.Stages.Facts(ctx, other.cfg.Workspace, core.StageID(id), chain, "", "")
			return code(err)
		}, string(stage(other)), string(stage(home))},
	} {
		if got := c.ask(c.theirs); got != string(problem.NotFound) {
			t.Errorf("the other workspace's %s: %q", c.what, got)
		}
		if got := c.ask(c.mine); got != "" {
			t.Errorf("the caller's own %s: %q", c.what, got)
		}
	}

	// The same key by the same caller in both: neither sees the other's outcome, nor a conflict with its request.
	for i, s := range []*side{home, other} {
		req := [32]byte{byte(i)}
		if out, err := home.idem.Begin(ctx, s.cfg.Workspace, bob, "the-same-key", req); out != nil || err != nil {
			t.Fatalf("the first call of %s: %+v %v", s.owner, out, err)
		}
		if err := home.idem.Finish(ctx, s.cfg.Workspace, bob, "the-same-key", req, idempotency.Outcome{Status: 200 + i}); err != nil {
			t.Fatal(err)
		}
	}
	for i, s := range []*side{home, other} {
		if out, err := home.idem.Begin(ctx, s.cfg.Workspace, bob, "the-same-key", [32]byte{byte(i)}); err != nil || out == nil || out.Status != 200+i {
			t.Fatalf("%s's retry: %+v %v", s.owner, out, err)
		}
	}
}

// The beginning of a deletion with the gateway's own parts: what waits in the workspace ends, and of the other one nothing
// does. Its connections and drafts stay as they are, or a restore couldn't give them back.
func TestADeletionBeginsInTheGateway(t *testing.T) {
	home, other, _ := newSides(t)
	ctx, fix := t.Context(), team.New(t, home.db)
	seed := workSeed + `;
INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, connection_id, op, tier, dh,
	summary, policy_version, approvers, expires_at) VALUES ('@w', '@a', 'call_a', '@u', '@u', '{@u}', '\x00', 'fam_a', 'con_live', 'x.y@1', 'op', '\x00', 's', '\x00', '{}', now() + interval '1 h');
INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level) VALUES ('@w', 'fam_a', '@u', '@u', 'standard');
INSERT INTO watches (workspace_id, id, connection_id, kind, args, events, subscription_id, source_id, cap_s, owner_principal_id,
	chain, root_principal_id, client, principal) VALUES ('@w', 'wat_a', 'con_live', 'k', '{}', '{e}', 'sub_a', 'src_gone', 60, '@u', '{@u}', '@u', 'c', '{"family": "fam_a"}'),
	('@w', 'wat_b', 'con_live', 'k', '{"n": 2}', '{e}', 'sub_a', 'src_gone', 60, '@u', '{@u}', '@u', 'c', '{}');
INSERT INTO kept_items (workspace_id, connection_id, op, item, input, renew_at, next_try, call_id, chain, created_at)
	VALUES ('@w', 'con_live', 'o', 'Q1', '{}', now() + interval '90 days', now() + interval '90 days', 'call_a', '{@u}', now())`
	for _, s := range []*side{home, other} {
		for _, stmt := range strings.Split(strings.NewReplacer("@w", string(s.cfg.Workspace), "@u", string(s.ownerID), "@a", ids.New(ids.PrefixApproval)).Replace(seed), ";\n") {
			if strings.TrimSpace(stmt) != "" {
				fix.Exec(stmt)
			}
		}
	}
	// What waits or works, and what a restore has to find again.
	left := func(wsp core.WorkspaceID) (n [2]int) {
		for i, qs := range [2][]string{
			{`approvals WHERE status = 'pending' AND`, `token_families WHERE revoked_at IS NULL AND`, `watches WHERE status = 'active' AND`},
			{`connections WHERE status = 'active' AND`, `kept_items WHERE left_code IS NULL AND`},
		} {
			for _, q := range qs {
				n[i] += fix.Count(`SELECT count(*) FROM `+q+` workspace_id = $1`, string(wsp))
			}
		}
		return n
	}
	all := [2]int{4, 2}
	if left(home.cfg.Workspace) != all || left(other.cfg.Workspace) != all {
		t.Fatalf("seeded: %d, %d", left(home.cfg.Workspace), left(other.cfg.Workspace))
	}
	if err := home.removal.Begin(ctx, removal.Order{Workspace: other.cfg.Workspace, By: string(other.ownerID)}); err != nil {
		t.Fatal(err)
	}
	for _, j := range home.backgroundJobs(home.audit) { // a command in another process may have ordered it
		if j.Name == deletionJob {
			if found, err := j.Find(ctx, nil); err != nil || !slices.Equal(found, []core.WorkspaceID{home.cfg.Workspace}) {
				t.Errorf("the job's search finds %v %v", found, err)
			}
		}
	}
	if next, err := home.removal.Round(ctx); err != nil || next < 59*time.Minute || next > time.Hour {
		t.Errorf("the round after it goes on in %v, %v", next, err)
	}
	for _, j := range home.backgroundJobs(home.audit) {
		if j.Name == "watches" {
			if _, err := j.Run(ctx, other.cfg.Workspace); err != nil {
				t.Error(err)
			}
		}
	}
	if n := left(other.cfg.Workspace); n != [2]int{0, 2} {
		t.Errorf("in the workspace that is being deleted %d things still wait or work, and %d of 2 are kept for a restore", n[0], n[1])
	}
	if n := left(home.cfg.Workspace); n != all {
		t.Errorf("in the other one %d of %d are left", n, all)
	}
	if err := home.removal.Restore(ctx, other.cfg.Workspace, string(other.ownerID), ""); err != nil {
		t.Fatal(err)
	}
	if may, err := home.live.MayUse(ctx, other.cfg.Workspace); !may || err != nil {
		t.Errorf("restored, it may be used: %v %v", may, err)
	}
	if n := left(other.cfg.Workspace); n[1] != 2 {
		t.Errorf("the restore gives back %d of 2 connections and drafts", n[1])
	}
}

// A gateway learns only within a minute that a workspace is sealed for its deletion. Until then its jobs go on there, and the
// database refuses what they write; were that a failure, each deletion would make the gateway unready.
func TestJobsInASealedWorkspace(t *testing.T) {
	home, other, _ := newSides(t)
	ctx, fix, wsp := t.Context(), team.New(t, home.db), other.cfg.Workspace
	for _, stmt := range strings.Split(strings.NewReplacer("@w", string(wsp), "@u", string(other.ownerID)).Replace(workSeed), ";\n") {
		if strings.TrimSpace(stmt) != "" {
			fix.Exec(stmt)
		}
	}
	served := func() bool {
		t.Helper()
		listed, err := home.idn.Workspaces(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(listed, wsp)
	}
	if !served() {
		t.Fatal("the runner doesn't serve the workspace")
	}
	for _, step := range []func() error{
		func() error { return home.st.CloseWorkspace(ctx, wsp, 1, 0, 0) },
		func() error { return home.idn.BeginRemoval(ctx, wsp, 1, 0, 0, "test", nil, store.HomeEntry{}) },
		func() error { return home.st.OutsideRemoved(ctx, wsp, 1, "test") },
		func() error { return home.idn.NoteRemoval(ctx, wsp, 1, store.RemovalNote{Step: store.StepFinal}) },
		func() error {
			return home.idn.NoteOutside(ctx, wsp, 1, true, nil, nil, func(string, json.RawMessage) (store.HomeEntry, error) { return store.HomeEntry{}, nil })
		},
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	// The identity side is sealed first. Without rounds nobody would end the calls that the other side's seal waits for.
	fix.Exec(`UPDATE `+fix.Ident("workspace_removals")+` SET state = 'sealed', sealed_at = now() WHERE workspace_id = $1`, string(wsp))
	if !served() {
		t.Error("the workspace gets no more rounds before both sides are sealed")
	}
	fix.Exec(`UPDATE workspace_fences SET state = 'sealed', sealed_at = now() WHERE workspace_id = $1`, string(wsp))
	for _, j := range home.backgroundJobs(home.audit) {
		if j.Home { // no round of this workspace
			continue
		}
		if _, err := j.Run(ctx, wsp); err != nil {
			t.Errorf("%s: %v", j.Name, err)
		}
	}
	if err := home.idn.NoteRemoval(ctx, wsp, 1, store.RemovalNote{Step: store.StepLogKept, Checkpoint: new(string), Keys: json.RawMessage(`[]`)}); err != nil {
		t.Fatal(err)
	}
	if served() {
		t.Error("the runner still serves the workspace")
	}
}
