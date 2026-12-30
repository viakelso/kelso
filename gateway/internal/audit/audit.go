// Package audit is the gateway's per-workspace audit log (12 Audit log, ADR-0013). It implements core.AuditLog and
// core.AuditReader over the store; the hashing, checkpoint format, proofs and verifier are pkg/tlog, so the
// gateway checks its own log with the same code an outside verifier runs.
//
// # Write path (12 Write path)
//
//  1. [Log.Append] inserts an entry inside the caller's transaction (the q of store.WithWorkspace) with its salted
//     commitment and leaf hash but no sequence number, so the entry is durable exactly when the state change is.
//  2. The sequencer ([Log.Sequence], driven by [Log.Run] every ≤ 50 ms) assigns seq in insertion order under the
//     workspace's head-row lock, computes the chain value and stores the Merkle tree hashes, in one short transaction.
//     Callers never wait on the head row; concurrent sequencers on several instances serialize on it.
//  3. [Log.MaybeCheckpoint] signs a C2SP checkpoint every CheckpointEvery entries or CheckpointInterval, whichever
//     comes first, only if the log grew, with the workspace's log-sign key through keys.Manager (KeyWrapper.Sign).
//     While a log key rotation is staged, checkpoints are signed by both the active and the staged key. Before
//     signing, the new tree is proven consistent with the last checkpoint the gateway signed, which it keeps with
//     the pinned log keys outside the database ([Pin], [PinStore]); a database that no longer extends it raises an
//     alarm instead of getting a signature.
//
// # Entries
//
// An entry is a JSON object: the members v, kind, event, time and workspace, then the caller's Fields (12 Entry
// shape). Fields hold ids, summaries and hashes, never content bodies; the canonical entry is capped at
// tlog.MaxEntryBytes. Values of type [Sensitive] are replaced by "‹redacted:len›" before hashing, so a secret never
// reaches the database, the commitment or an export. Query text goes through [Log.KeyedHash].
//
// Members other packages rely on (the evidence and reconciliation queries read them):
//
//   - approval.decided (kind approval, built by [ApprovalDecided]): approval, decider, decision, statement and
//     evidence (standard base64 of the dCBOR statement and evidence), credential_id (base64url, unpadded).
//   - passkey.registered (kind auth, built by [PasskeyRegistered]): user, credential_id (base64url, unpadded),
//     public_key (standard base64 COSE_Key), alg, rp_id, origin.
//   - call and refusal entries that reached a broker: broker, grant (hex gid), receipt (hex SHA-256 of the signed
//     receipt, [ReceiptHash]), result.status (ok | refused | failed | unknown).
//
// Append is total in the field values: a value that doesn't encode becomes [Unencodable], an integer JSON can't
// carry exactly becomes its decimal string, and the largest values are truncated while the entry is too large, so an
// executed action is never left unlogged because of what it returned. The committed bytes are stored as they were
// hashed (audit_entries.body); the jsonb copy only serves the filter queries.
//
// Erasure (an admin action) and pruning (retention) drop bodies, and each appends a record (audit.erased,
// audit.pruned) that the verifier requires: a body dropped without one is a finding. Erasure records and the
// entries approval evidence rests on (approval.decided, passkey.registered, app.keys_seen) can't be erased; pruning
// reaches them only after the retention period, and an app's key set only once another set replaced it before the
// cut-off (Prune).
//
// Errors never contain entry bodies, salts or secrets.
package audit

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// Defaults (12 Structure, 12 Write path).
const (
	DefaultCheckpointEvery    = 1000
	DefaultCheckpointInterval = 60 * time.Second
	DefaultSequenceInterval   = 50 * time.Millisecond
	DefaultBatchSize          = 1000
)

// Config configures a Log.
type Config struct {
	// Host names the log origin: "<Host>/t/<workspace>" (the gateway's public host name). Required.
	Host string
	// CheckpointEvery and CheckpointInterval schedule checkpoints (defaults 1000 entries, 60 s).
	CheckpointEvery    uint64
	CheckpointInterval time.Duration
	// SequenceInterval is the sequencer's tick (default and maximum 50 ms).
	SequenceInterval time.Duration
	// BatchSize caps the entries one sequencer transaction assigns (default 1000).
	BatchSize int
	// Now is the clock (default time.Now).
	Now func() time.Time
	// OnError receives errors of the background loop (Run) and the anchor alarms (ErrRollback, ErrFork,
	// ErrUnpinnedKey, ErrNotAdopted, ErrBadPin); they are never fatal. Default: dropped. Wire it to alerting.
	OnError func(error)
	// AppKeysGrace is how long before the retention cut-off an app's key set must have been replaced for its
	// app.keys_seen entry to be pruned (default core.AppKeySetLifetime); an app's newest entry is never pruned.
	AppKeysGrace time.Duration
	// Pins keeps each workspace's log anchor outside the database (see Pin). Required: production uses FilePins in
	// the gateway's state directory; tests may use MemoryPins.
	Pins PinStore
}

// Log is the per-workspace audit log. It is safe for concurrent use.
type Log struct {
	st  *store.Store
	km  *keys.Manager
	cfg Config
	// detached counts the entries lost (Ran, Refused), which Run records.
	detached *detacher
}

var (
	_ core.AuditLog    = (*Log)(nil)
	_ core.AuditReader = (*Log)(nil)
)

// Errors.
var (
	ErrNoHost      = errors.New("audit: Config.Host is required and must be a valid origin")
	ErrBadEntry    = errors.New("audit: invalid entry")
	ErrNoQueries   = errors.New("audit: Append needs the caller's store.Queries")
	ErrCorruptHead = errors.New("audit: stored head or entry hashes are malformed")
)

// New returns a Log over st, signing checkpoints with km.
func New(st *store.Store, km *keys.Manager, cfg Config) (*Log, error) {
	if !tlog.ValidOrigin(tlog.Origin(cfg.Host, "wsp_x")) || cfg.Host == "" {
		return nil, ErrNoHost
	}
	if cfg.Pins == nil {
		return nil, ErrNoPins
	}
	if cfg.CheckpointEvery == 0 {
		cfg.CheckpointEvery = DefaultCheckpointEvery
	}
	if cfg.CheckpointInterval <= 0 {
		cfg.CheckpointInterval = DefaultCheckpointInterval
	}
	if cfg.SequenceInterval <= 0 || cfg.SequenceInterval > DefaultSequenceInterval {
		cfg.SequenceInterval = DefaultSequenceInterval
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = DefaultBatchSize
	}
	if cfg.AppKeysGrace <= 0 {
		cfg.AppKeysGrace = core.AppKeySetLifetime
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.OnError == nil {
		cfg.OnError = func(error) {}
	}
	return &Log{st: st, km: km, cfg: cfg, detached: detached}, nil
}

// Origin is the log origin of a workspace ("<host>/t/<workspace>"), the first line of its checkpoints and the name of
// its log key.
func (l *Log) Origin(wsp core.WorkspaceID) string { return tlog.Origin(l.cfg.Host, string(wsp)) }

func (l *Log) now() time.Time { return l.cfg.Now().UTC() }

// Run sequences and checkpoints one workspace's log, and records in it what it lost, until ctx ends (the instance holding the workspace's sequencer
// lease runs it; there is one instance). Errors go to Config.OnError and the loop goes on.
func (l *Log) Run(ctx context.Context, wsp core.WorkspaceID) {
	t := time.NewTicker(l.cfg.SequenceInterval)
	defer t.Stop()
	for {
		for {
			n, err := l.Sequence(ctx, wsp)
			if err != nil {
				l.runError(ctx, err)
				break
			}
			if n < l.cfg.BatchSize {
				break
			}
		}
		if _, err := l.MaybeCheckpoint(ctx, wsp); err != nil {
			l.runError(ctx, err)
		}
		if err := l.recordLosses(ctx, wsp); err != nil {
			l.runError(ctx, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// runError reports an error of the background loop, except the ones its context ending caused: a gateway shutting
// down is not an audit failure.
func (l *Log) runError(ctx context.Context, err error) {
	if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return
	}
	l.cfg.OnError(err)
}

// u64 converts a stored non-negative bigint; a negative value (a corrupt row) becomes 0.
func u64(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}
