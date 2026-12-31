package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Deleting a workspace for good (11 Deletion and crypto-shredding). The database holds the marks that stop writes to it and
// checks each step for itself; these methods only call its functions (migration 0020). Each side has its own marks, since no
// login sees both. gen is the deletion's number in the workspace: a step of an earlier one is refused.

// RemovalBatch is the most rows RemoveWorkspaceRows takes in one call.
const RemovalBatch = 1000

// RemovalOrder are the workspace's tables in an order in which their rows can go, and LogRemovalOrder those that wait for the
// audit log's time.
var (
	RemovalOrder = strings.Fields(`agent_actor_jtis app_consents approval_decisions approval_statements authorization_codes broker_cas
		broker_join_tokens broker_keysets broker_runs broker_sessions browser_profiles browser_runs call_starts change_set_items
		confirm_challenges connection_activity connection_budget_shares connection_members connection_policies
		content_releases content_session_events credentials_sealed device_authorizations devices enrol_codes
		event_dead_letters event_queue file_handles file_stage_chunks gateway_instances idempotency_keys invites
		kept_items key_rewrap_jobs notify_settings notify_staged oauth_client_jtis oauth_clients oauth_flows
		oidc_links owner_offers passkey_enrolments pats policy_active read_taints refresh_tokens role_bindings
		services setup_modes taint_reader_sessions upstream_consumed_tokens upstream_events upstream_keys
		upstream_requests upstream_sessions watch_batches watches workspace_key_material workspace_keys
		workspace_manager write_marks agents apps browser_sessions change_sets file_stages identity_providers policy_versions roles
		sources withheld_items approvals subscriptions token_families connections work_sessions
		credential_orders store_standings brokers
		browser_hosts users broker_groups`)
	LogRemovalOrder = strings.Fields(`audit_cosignatures audit_checkpoints audit_tree_hashes audit_entries audit_heads
		audit_outbox_delivered workspaces`)
)

// errJoinedRemoval is a mistake in the code: a mark is changed alone, or two transactions could wait for each other.
var errJoinedRemoval = errors.New("store: a step of a workspace's deletion can't join another transaction")

// IsDeleting reports whether the database refused a write because the workspace is being deleted.
func IsDeleting(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "KW001"
}

// CloseWorkspace lets nothing new begin in the workspace. Its rows may go after grace, its audit log after logStays, which is
// at least 7 days. Called again for the same gen it can only end the grace period sooner.
func (s *Store) CloseWorkspace(ctx context.Context, wsp ids.WorkspaceID, gen int64, grace, logStays time.Duration) error {
	_, err := s.removal(ctx, wsp, `SELECT kelso_close($1, $2, $3, $4)`, gen, grace, logStays)
	return err
}

// ReopenWorkspace lifts CloseWorkspace, under a higher gen.
func (s *Store) ReopenWorkspace(ctx context.Context, wsp ids.WorkspaceID, gen int64) error {
	_, err := s.removal(ctx, wsp, `SELECT kelso_reopen($1, $2)`, gen)
	return err
}

// OutsideRemoved records that nothing of the workspace is left at brokers and browser hosts: by is "confirmed", or who went
// on without knowing it. The workspace can't be restored after it.
func (s *Store) OutsideRemoved(ctx context.Context, wsp ids.WorkspaceID, gen int64, by string) error {
	_, err := s.removal(ctx, wsp, `SELECT kelso_outside_done($1, $2, $3)`, gen, by)
	return err
}

// SealWorkspace ends all writing to the workspace for good. The database refuses it, and says why, while something still has
// to be written or told.
func (s *Store) SealWorkspace(ctx context.Context, wsp ids.WorkspaceID, gen int64) error {
	_, err := s.removal(ctx, wsp, `SELECT kelso_seal($1, $2)`, gen)
	return err
}

// RemoveWorkspaceRows removes up to limit rows (at most RemovalBatch) of a table of a sealed workspace and returns how many.
func (s *Store) RemoveWorkspaceRows(ctx context.Context, wsp ids.WorkspaceID, gen int64, table string, limit int) (int64, error) {
	return s.removal(ctx, wsp, `SELECT kelso_remove_rows($1, $2, $3, $4)`, gen, table, limit)
}

// removal calls one of the functions in a transaction of its own and returns its count, if it has one.
func (s *Store) removal(ctx context.Context, wsp ids.WorkspaceID, call string, args ...any) (n int64, err error) {
	if t, ok := ctx.Value(joinKey{}).(*openTx); ok && t != nil {
		return 0, errJoinedRemoval
	}
	err = s.WithWorkspace(ctx, wsp, func(q *Queries) error {
		var got any
		if err := q.db.QueryRow(ctx, call, append([]any{string(wsp)}, args...)...).Scan(&got); err != nil {
			return fmt.Errorf("store: delete workspace: %w", err)
		}
		n, _ = got.(int64)
		return nil
	})
	return n, err
}

// RemovalStep is a step of a deletion that its record keeps the time of.
type RemovalStep string

// The steps, in their order. The database refuses one whose predecessor isn't recorded; only StepCredentials may be missing.
const (
	StepCredentials RemovalStep = "credentials_destroyed" // every broker confirmed it
	StepOutside     RemovalStep = "outside"
	StepKeys        RemovalStep = "keys_destroyed"
	StepRows        RemovalStep = "rows_removed"
	StepLog         RemovalStep = "log_removed"
)

// BeginRemoval closes the workspace on the identity side and writes the record of its deletion, which stays for good.
func (i *Identity) BeginRemoval(ctx context.Context, wsp ids.WorkspaceID, gen int64, grace, logStays time.Duration, askedBy string) error {
	return i.removal(ctx, wsp, `SELECT kelso_removal_begin($1, $2, $3, $4, $5)`, gen, grace, logStays, askedBy)
}

// UndoRemoval lifts BeginRemoval, under a higher gen.
func (i *Identity) UndoRemoval(ctx context.Context, wsp ids.WorkspaceID, gen int64) error {
	return i.removal(ctx, wsp, `SELECT kelso_removal_undo($1, $2)`, gen)
}

// SealRemoval ends all writing for the workspace on the identity side for good.
func (i *Identity) SealRemoval(ctx context.Context, wsp ids.WorkspaceID, gen int64) error {
	return i.removal(ctx, wsp, `SELECT kelso_removal_seal($1, $2)`, gen)
}

// NoteRemoval records, once, that a step is done.
func (i *Identity) NoteRemoval(ctx context.Context, wsp ids.WorkspaceID, gen int64, step RemovalStep) error {
	return i.removal(ctx, wsp, `SELECT kelso_removal_note($1, $2, $3)`, gen, string(step))
}

func (i *Identity) removal(ctx context.Context, wsp ids.WorkspaceID, call string, args ...any) error {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return ErrBadWorkspace
	}
	tx, done, err := i.pool.begin(ctx, string(wsp))
	if err != nil {
		return fmt.Errorf("store: begin identity: %w", err)
	}
	defer done()
	return finish(ctx, tx, "identity transaction", func() error {
		if _, err := tx.Exec(ctx, call, append([]any{string(wsp)}, args...)...); err != nil {
			return fmt.Errorf("store: delete workspace: %w", err)
		}
		return nil
	})
}
