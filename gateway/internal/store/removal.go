package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// Deleting a workspace for good (11 Deletion and crypto-shredding). The database holds the marks that stop writes to it and
// checks each step for itself; these methods only call its functions (migration 0020). Each side has its own marks, since no
// login sees both. gen is the deletion's number in the workspace: a step of an earlier one is refused.

// RemovalBatch is the most rows RemoveWorkspaceRows takes in one call.
const RemovalBatch = 1000

// RemovalOrder are the workspace's tables in an order in which their rows can go, and LogRemovalOrder those that wait for the
// audit log's time.
var (
	RemovalOrder = strings.Fields(`access_bundle_entries agent_actor_jtis agent_bundles agent_connections agent_ends_told agent_key_codes agent_offers app_consents service_question_answers service_questions service_question_calls approval_decisions approval_statements authorization_codes broker_cas
		broker_consents broker_join_tokens broker_keysets broker_runs broker_sessions browser_person_sessions browser_viewers browser_profiles browser_runs call_starts change_set_items
		confirm_challenges connect_sessions connection_activity connection_budget_shares connection_members connection_policies
		content_releases content_session_events credential_consents credentials_sealed device_authorizations devices enrol_codes
		event_dead_letters event_queue file_handles file_stage_chunks gateway_instances idempotency_keys invites
		kept_items key_rewrap_jobs managed_work managed_work_users mcp_usage notify_settings notify_staged oauth_client_jtis oauth_clients oauth_flows
		oidc_links owner_offers passkey_enrolments pats policy_active read_taints refresh_tokens role_bindings token_family_bundles
		services setup_modes taint_reader_sessions upstream_consumed_tokens upstream_events upstream_keys
		upstream_requests upstream_sessions watch_batches watches workspace_key_material workspace_keys
		workspace_manager write_marks scheduled_left destroyed_connections access_bundles agents apps browser_sessions change_sets file_stages identity_providers policy_versions roles
		sources withheld_items approvals subscriptions token_families connections work_sessions
		credential_orders sign_ins_under_way sign_in_places store_standings brokers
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

// ReopenWorkspace lifts CloseWorkspace, under a higher gen. It comes after Identity.UndoRemoval and never before: this side
// doesn't know of the final step, so it would open a workspace whose things at brokers and browser hosts are being removed.
func (s *Store) ReopenWorkspace(ctx context.Context, wsp ids.WorkspaceID, gen int64) error {
	_, err := s.removal(ctx, wsp, `SELECT kelso_reopen($1, $2)`, gen)
	return err
}

// OutsideRemoved records that the deletion waits for no broker and no browser host any more, and by whose word. The workspace can't
// be restored after it. What became of its credentials is in the record on the identity side (Identity.NoteOutside).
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

// RemoveLogContent takes the contents, with their salts, from the entries of a sealed workspace's log with these numbers (at
// most RemovalBatch) and returns how many it took. Whoever calls it has recorded the numbers before.
func (s *Store) RemoveLogContent(ctx context.Context, wsp ids.WorkspaceID, gen int64, seqs []int64) (int64, error) {
	return s.removal(ctx, wsp, `SELECT kelso_remove_log_content($1, $2, $3)`, gen, seqs)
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

// ClearWorkspace takes the name, the slug and the settings from a sealed workspace's own row, which stays with its audit log.
func (s *Store) ClearWorkspace(ctx context.Context, wsp ids.WorkspaceID, gen int64) error {
	_, err := s.removal(ctx, wsp, `SELECT kelso_clear_workspace($1, $2)`, gen)
	return err
}

// WorkspaceTablesLeft returns the tables that still have rows of the workspace. It asks the catalogue and not RemovalOrder, so
// that a table missing there is found too.
func (s *Store) WorkspaceTablesLeft(ctx context.Context, wsp ids.WorkspaceID) (left []string, err error) {
	err = s.WithWorkspace(ctx, wsp, func(q *Queries) error {
		rows, err := q.db.Query(ctx, `SELECT c.relname::text FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'workspace_id'
			WHERE c.relnamespace = to_regnamespace(quote_ident(current_schema())) AND c.relkind IN ('r', 'p') AND NOT c.relispartition ORDER BY 1`)
		if err != nil {
			return err
		}
		tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, t := range tables {
			var has bool
			if err := q.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+pgx.Identifier{t}.Sanitize()+` WHERE workspace_id = $1)`, string(wsp)).Scan(&has); err != nil {
				return fmt.Errorf("store: count %s: %w", t, err)
			}
			if has {
				left = append(left, t)
			}
		}
		return nil
	})
	return left, err
}

// RemovalStep is a step of a deletion that its record keeps the time of.
type RemovalStep string

// The steps before a deletion's end begins (StepRemoval), in their order, and that of a restore.
const (
	StepStopped  RemovalStep = "stopped"  // tokens, sign-ins and approvals have ended
	StepSettled  RemovalStep = "settled"  // no call runs any more, or the open ones were named; the connections are stopped
	StepDrafts   RemovalStep = "drafts"   // what kelso kept at services is ended, or given up and named
	StepReopened RemovalStep = "reopened" // the workspace side is open again too

	stepOperators RemovalStep = "operators" // the operator ordered it too, after the app
)

// The steps, in their order. The database refuses one whose predecessor isn't recorded.
const (
	StepFinal   RemovalStep = "final" // it can't be taken back any more
	stepOutside RemovalStep = "outside"
	StepLogKept RemovalStep = "log_kept" // the record has what the audit log is verified with
	StepKeys    RemovalStep = "keys_destroyed"
	StepRows    RemovalStep = "rows_removed"
	StepLog     RemovalStep = "log_removed"
)

// RemovalNote is a step that is done, with what the record keeps of it.
type RemovalNote struct {
	Step RemovalStep `json:"-"`
	// Of StepLogKept: the last checkpoint, a signed note, and the public keys it is checked with, a JSON list. Both are empty for a
	// log without an entry, and for one that the deletion went on without (UnsignRemoval).
	Checkpoint *string         `json:"checkpoint,omitempty"`
	Keys       json.RawMessage `json:"keys,omitempty"`
	// HomeEntry is written once, together with the step.
	HomeEntry `json:"-"`
}

// HomeEntry is an entry for the audit log of the workspace Home, which is written together with a change. The zero value is none.
type HomeEntry struct {
	Home  ids.WorkspaceID
	Entry json.RawMessage
}

func (e HomeEntry) write(ctx context.Context, tx pgx.Tx) error {
	return e.enqueue(ctx, identitydb.New(tx))
}

func (e HomeEntry) enqueue(ctx context.Context, q *identitydb.Queries) error {
	if e.Entry == nil {
		return nil
	}
	_, err := q.EnqueueAuditEntry(ctx, string(e.Home), e.Entry, nil, time.Now().UTC())
	return err
}

// AppOrder is that a managing app orders a deletion or a restore with its key Kid. NoGrace is that it needs the operator's
// permission to skip the grace period.
type AppOrder struct {
	App, Kid string
	NoGrace  bool
}

// Why an app may not give an order, at the moment in which it would be recorded.
var (
	ErrAppStopped   = errors.New("the operator stopped the app")
	ErrAppKey       = errors.New("the app's key doesn't stand")
	ErrAppNeedGrace = errors.New("the app may not skip the grace period")
)

// stands asks whether the app may give the order, and keeps the answer true until tx ends. It comes after the workspace's own
// lock, so that stopping an app waits for no workspace.
func (o *AppOrder) stands(ctx context.Context, tx pgx.Tx) error {
	if o == nil {
		return nil
	}
	q := identitydb.New(tx)
	a, err := q.HoldManagingAppForOrder(ctx, o.App)
	if err != nil {
		return err
	}
	key, err := q.ManageKeyStands(ctx, o.App, o.Kid)
	switch {
	case err != nil:
		return err
	case !key:
		return ErrAppKey
	case a.Status != "active":
		return ErrAppStopped
	case o.NoGrace && !a.WithoutGrace:
		return ErrAppNeedGrace
	}
	return nil
}

// orderAlone makes this the workspace's only order until tx ends, and returns how it stands before. The database takes the same
// order twice without a complaint, so only this tells whether an order changed something and belongs in the log.
func orderAlone(ctx context.Context, tx pgx.Tx, wsp ids.WorkspaceID) (RemovalStanding, error) {
	q := identitydb.New(tx)
	if err := q.RemovalOrderAlone(ctx, string(wsp)); err != nil {
		return RemovalStanding{}, err
	}
	return q.RemovalStanding(ctx, string(wsp))
}

// BeginRemoval closes the workspace on the identity side and writes the record of its deletion, which stays for good. Called
// again for the same gen it can only end the grace period sooner, and for the app that runs the workspace only while the
// deletion is its own. as is the app that orders it, nil for everybody else.
func (i *Identity) BeginRemoval(ctx context.Context, wsp ids.WorkspaceID, gen int64, grace, logStays time.Duration, askedBy string, as *AppOrder, e HomeEntry) error {
	return i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		before, err := orderAlone(ctx, tx, wsp)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kelso_removal_begin($1, $2, $3, $4, $5)`, string(wsp), gen, grace, logStays, askedBy); err != nil {
			return err
		}
		// Read under the lock, which every change of the record needs.
		r, err := identitydb.New(tx).RemovalStanding(ctx, string(wsp))
		if err != nil {
			return err
		} else if askedBy == r.AppID && r.ByOperator {
			return ErrOperatorsDeletion
		}
		if err := as.stands(ctx, tx); err != nil {
			return err
		}
		if r.Generation == before.Generation && r.State == before.State && r.Restorable == before.Restorable {
			return nil
		}
		return e.write(ctx, tx) // a new row, so nobody waits for it while this has the lock alone
	})
}

// MarkDeleting sets a managed workspace to "deleting", as its record says. With byOperator an app's deletion becomes the
// operator's, and takenOver is written when this call made it so.
func (i *Identity) MarkDeleting(ctx context.Context, wsp ids.WorkspaceID, gen int64, byOperator bool, takenOver HomeEntry) error {
	return i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		q := identitydb.New(tx)
		if err := q.RemovalHold(ctx, string(wsp)); err != nil {
			return err
		}
		now, err := q.RemovalStanding(ctx, string(wsp))
		if err != nil {
			return err
		}
		if now.State != "closed" || now.Generation != gen {
			return errors.New("the deletion was taken back meanwhile")
		}
		if now.AppID == "" {
			return nil
		}
		if byOperator && !now.ByOperator {
			var first bool // two operators can order it at once
			if err := tx.QueryRow(ctx, `SELECT kelso_removal_step($1, $2, $3)`, string(wsp), gen, string(stepOperators)).Scan(&first); err != nil {
				return err
			}
			if first {
				if err := takenOver.write(ctx, tx); err != nil {
					return err
				}
			}
		}
		_, err = q.ManagedDeleting(ctx, string(wsp), gen)
		return err
	})
}

// EndSignIns ends every sign-in to the workspace, only while that is closed for the deletion gen: a restored one keeps its own.
func (i *Identity) EndSignIns(ctx context.Context, wsp ids.WorkspaceID, gen int64) error {
	return i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		q := identitydb.New(tx)
		if err := q.RemovalHold(ctx, string(wsp)); err != nil {
			return err
		}
		if is, err := q.RemovalClosedAt(ctx, string(wsp), gen); err != nil {
			return err
		} else if !is {
			return errors.New("the workspace isn't closed for this deletion")
		}
		_, err := q.EndWorkspaceGrants(ctx, time.Now(), string(wsp))
		return err
	})
}

// MarkRestored gives a managed workspace the state back that it had before its deletion, only while it is restored under gen.
func (i *Identity) MarkRestored(ctx context.Context, wsp ids.WorkspaceID, gen int64) error {
	return i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		q := identitydb.New(tx)
		if err := q.RemovalHold(ctx, string(wsp)); err != nil {
			return err
		}
		_, err := q.ManagedRestored(ctx, string(wsp), gen)
		return err
	})
}

// ErrOperatorsDeletion is that an app may neither restore what the operator deleted nor end its grace period.
var ErrOperatorsDeletion = errors.New("the operator ordered the deletion")

// UndoRemoval lifts BeginRemoval, under the next gen. For an app (as) it doesn't when the operator ordered the deletion too, up to
// this moment.
func (i *Identity) UndoRemoval(ctx context.Context, wsp ids.WorkspaceID, gen int64, as *AppOrder, e HomeEntry) error {
	return i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		before, err := orderAlone(ctx, tx, wsp)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT kelso_removal_undo($1, $2)`, string(wsp), gen); err != nil {
			return err
		}
		if as != nil {
			// Read under the lock, which every change of the record needs.
			operators, err := identitydb.New(tx).RestoredFromOperator(ctx, &gen, string(wsp))
			if err != nil {
				return err
			}
			if operators {
				return ErrOperatorsDeletion
			}
		}
		if err := as.stands(ctx, tx); err != nil {
			return err
		}
		if before.State == "open" {
			return nil
		}
		return e.write(ctx, tx)
	})
}

// RemovalStanding is what beginning a deletion or restoring a workspace starts from.
type RemovalStanding = identitydb.RemovalStandingRow

// Removing returns how the workspace stands now.
func (i *Identity) Removing(ctx context.Context, wsp ids.WorkspaceID) (r RemovalStanding, err error) {
	err = i.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		r, err = q.RemovalStanding(ctx, string(wsp))
		return err
	})
	return r, err
}

// HasPoolStore reports whether a broker pool was asked for a store of the workspace that the gateway may have removed: that of an
// ordinary workspace is its host's to remove. The answer stays when the store is gone.
func (i *Identity) HasPoolStore(ctx context.Context, wsp ids.WorkspaceID) (has bool, err error) {
	err = i.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		rows, err := q.PoolStoreGet(ctx, string(wsp))
		has = len(rows) > 0 && rows[0].AppID != ""
		return err
	})
	return has, err
}

// NoteOutside records, once, that nothing of the workspace is left outside the database that the deletion waits for. The database
// refuses it while the workspace's store in a broker pool hasn't ended, and finds out what that says of its credentials:
// "destroyed", "not_confirmed" or "none" (0074, 0079). unconfirmed: somebody else had some too. hostsConfirmed: when the last of the
// workspace's browser hosts confirmed that it deleted its profiles, nil if none did. serviceAccess and entry are written with it.
func (i *Identity) NoteOutside(ctx context.Context, wsp ids.WorkspaceID, gen int64, unconfirmed bool, hostsConfirmed *time.Time, access *OutsideServices, entry func(credentials string, serviceAccess json.RawMessage) (HomeEntry, error)) error {
	detail, err := json.Marshal(map[string]any{"unconfirmed": unconfirmed, "confirmed_at": hostsConfirmed})
	if err != nil {
		return err
	}
	return i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		var first bool
		if err := tx.QueryRow(ctx, `SELECT kelso_removal_note($1, $2, $3, $4)`, string(wsp), gen, string(stepOutside), detail).Scan(&first); err != nil || !first {
			return err
		}
		var serviceAccess json.RawMessage
		if access != nil {
			proofs, err := identitydb.New(tx).RemovalAccessProofs(ctx, string(wsp))
			if err != nil {
				return err
			}
			serviceAccess, err = access.counts(proofs)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT kelso_removal_services($1, $2, $3)`, string(wsp), gen, serviceAccess); err != nil {
				return err
			}
		}
		is, err := identitydb.New(tx).GetWorkspaceRemoval(ctx, string(wsp))
		if err != nil {
			return err
		}
		if is.Credentials == nil {
			return errors.New("the record doesn't say what became of the credentials")
		}
		e, err := entry(*is.Credentials, serviceAccess)
		if err != nil {
			return err
		}
		return e.write(ctx, tx)
	})
}

// StepRemoval records, once, that one of the steps that NoteRemoval doesn't know is done, and writes the entries with it.
func (i *Identity) StepRemoval(ctx context.Context, wsp ids.WorkspaceID, gen int64, step RemovalStep, entries ...HomeEntry) error {
	return i.removalTx(ctx, wsp, func(tx pgx.Tx) error { return noteStep(ctx, tx, wsp, gen, step, entries) })
}

func noteStep(ctx context.Context, tx pgx.Tx, wsp ids.WorkspaceID, gen int64, step RemovalStep, entries []HomeEntry) error {
	var first bool
	if err := tx.QueryRow(ctx, `SELECT kelso_removal_step($1, $2, $3)`, string(wsp), gen, string(step)).Scan(&first); err != nil || !first {
		return err
	}
	for _, e := range entries {
		if err := e.write(ctx, tx); err != nil {
			return err
		}
	}
	return nil
}

// DraftsEnded records, once, that what kelso kept at services is ended, and what is left: how many, and of the first ones the
// connection and time as JSON. Only the record outlives the workspace.
func (i *Identity) DraftsEnded(ctx context.Context, wsp ids.WorkspaceID, gen int64, left int, items json.RawMessage, entries ...HomeEntry) error {
	return i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		if left > 0 {
			if _, err := tx.Exec(ctx, `SELECT kelso_removal_scheduled($1, $2, $3, $4)`, string(wsp), gen, left, items); err != nil {
				return err
			}
		}
		return noteStep(ctx, tx, wsp, gen, StepDrafts, entries)
	})
}

// UnsignRemoval lets the deletion gen end although the audit log can't be signed to its end, by the word of by and
// because of why, and writes e with that. from is the first entry that no checkpoint vouches for. It answers whether it was this call that did.
func (i *Identity) UnsignRemoval(ctx context.Context, wsp ids.WorkspaceID, gen int64, by, why string, from uint64, e HomeEntry) (first bool, err error) {
	err = i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		seq := int64(from) // #nosec G115 -- bounded by tlog.MaxTreeSize
		if err := tx.QueryRow(ctx, `SELECT kelso_removal_unsigned($1, $2, $3, $4, $5)`, string(wsp), gen, by, why, seq).Scan(&first); err != nil || !first {
			return err
		}
		return e.write(ctx, tx)
	})
	return first, err
}

// ErrOutsideChanged means a store returned before the seal; the committed reset requires outside cleanup again.
var ErrOutsideChanged = errors.New("store: a workspace's store returned before the seal")

// SealRemoval ends all writing for the workspace on the identity side for good. A store's return before that commits a reset of
// its outside result and returns ErrOutsideChanged after the transaction, so the retry has to obtain new confirmation.
func (i *Identity) SealRemoval(ctx context.Context, wsp ids.WorkspaceID, gen int64) error {
	var sealed bool
	err := i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT kelso_removal_seal($1, $2)`, string(wsp), gen); err != nil {
			return err
		}
		var err error
		sealed, err = identitydb.New(tx).RemovalSealed(ctx, string(wsp), gen)
		return err
	})
	if err != nil {
		return err
	}
	if !sealed {
		return ErrOutsideChanged
	}
	return nil
}

// Removals returns the deletions, and the restores, that aren't finished, oldest first.
func (i *Identity) Removals(ctx context.Context) (out []Removal, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		out, err = q.ListWorkspaceRemovals(ctx)
		return err
	})
	return out, err
}

// Removal is a deletion that has begun, or a restore when its State is "open". Now is the database's time, by which the others count.
type Removal = identitydb.ListWorkspaceRemovalsRow

// Keyless returns those of wsps whose keys a deletion destroyed.
func (i *Identity) Keyless(ctx context.Context, wsps []ids.WorkspaceID) (out []ids.WorkspaceID, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		asked := make([]string, len(wsps))
		for n, w := range wsps {
			asked[n] = string(w)
		}
		gone, err := q.ListKeylessWorkspaces(ctx, asked)
		for _, w := range gone {
			out = append(out, ids.WorkspaceID(w))
		}
		return err
	})
	return out, err
}

// NoteRemoval records, once, that a step is done.
func (i *Identity) NoteRemoval(ctx context.Context, wsp ids.WorkspaceID, gen int64, n RemovalNote) error {
	detail, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		var now bool
		if err := tx.QueryRow(ctx, `SELECT kelso_removal_note($1, $2, $3, $4)`, string(wsp), gen, string(n.Step), detail).Scan(&now); err != nil {
			return err
		}
		if !now {
			return nil
		}
		return n.write(ctx, tx)
	})
}

// RemoveWorkspace removes the rows of a sealed workspace on the identity side, except the directory's. codes are the ids of
// its invites and enrolment codes. Accounts stay, and so do addresses, unverified if only the workspace's provider had vouched
// for them.
func (i *Identity) RemoveWorkspace(ctx context.Context, wsp ids.WorkspaceID, gen int64, codes []string) error {
	return i.removalTx(ctx, wsp, func(tx pgx.Tx) error {
		q := identitydb.New(tx)
		if sealed, err := q.RemovalSealed(ctx, string(wsp), gen); err != nil {
			return err
		} else if !sealed {
			return errors.New("the workspace isn't sealed at this generation")
		}
		if _, err := q.RemoveCeremonies(ctx, codes); err != nil {
			return err
		}
		for _, remove := range []func(context.Context, string) (int64, error){q.RemoveSessionGrants, q.RemoveMemberships,
			q.RemoveCredentialLocators, q.EndSessionsOfWorkspacePasskeys, q.RemoveWorkspacePasskeys, q.UnverifyWorkspaceEmails} {
			if _, err := remove(ctx, string(wsp)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (i *Identity) removalTx(ctx context.Context, wsp ids.WorkspaceID, fn func(tx pgx.Tx) error) error {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return ErrBadWorkspace
	}
	tx, done, err := i.pool.begin(ctx, string(wsp))
	if err != nil {
		return fmt.Errorf("store: begin identity: %w", err)
	}
	defer done()
	return finish(ctx, tx, "identity transaction", func() error {
		if err := fn(tx); err != nil {
			return fmt.Errorf("store: delete workspace: %w", err)
		}
		return nil
	})
}
