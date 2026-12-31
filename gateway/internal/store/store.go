// Package store is the gateway's only access to Postgres (11 Data model, ADR-0011).
//
// Every query runs inside [Store.WithWorkspace], which opens a transaction and sets the kelso.workspace setting for that
// transaction only (set_config(..., true), equivalent to SET LOCAL), so the value can't leak to the next user of a
// pooled connection. Row-level security with FORCE on every table (migrations/0001_init.sql) restricts every
// statement to that workspace; the queries in queries/*.sql also filter by workspace_id explicitly, so a query that forgot
// would still be caught by RLS, and RLS failing open would still be caught by the query.
//
// The gateway connects as kelso_app, which is neither the schema owner nor BYPASSRLS. [Open] refuses a role that
// could bypass row-level security. Migrations run as the owning role through [Migrate].
//
// No other package may touch SQL: depguard forbids database/sql and pgx outside this package, and the sqlguard
// analyzer (gateway/internal/store/sqlguard) also forbids constructing [Queries] outside it.
package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Errors returned by Open and WithWorkspace. They never contain the DSN, passwords or row data.
var (
	// ErrBadDSN is returned for a connection string that can't be parsed (the parse error itself may quote it).
	ErrBadDSN = errors.New("store: invalid database connection string")
	// ErrPrivilegedRole is returned by Open when the role can bypass or switch off row-level security: it is, or is
	// a member of, a superuser or BYPASSRLS role, or the owner of the schema or of a relation in it (an owner can
	// ALTER TABLE … NO FORCE ROW LEVEL SECURITY or DROP POLICY).
	ErrPrivilegedRole = errors.New("store: the database role can bypass row-level security; connect as kelso_app")
	// ErrBadWorkspace is returned by WithWorkspace for a workspace id that is not a well-formed wsp_ id.
	ErrBadWorkspace = errors.New("store: malformed workspace id")
)

// Store is a pool of connections as the application role. It is safe for concurrent use.
type Store struct {
	pool connPool
	made Provision // OnNewWorkspace
}

// Options tune Open. The zero value is usable.
type Options struct {
	// MaxConns caps the pool (default: pgxpool's default, max(4, GOMAXPROCS)).
	MaxConns int32
	// ConnectTimeout bounds each new connection (default 10 s).
	ConnectTimeout time.Duration
	// AcquireTimeout bounds the wait for a pooled connection (default DefaultAcquireTimeout); past it the call returns
	// ErrBusy.
	AcquireTimeout time.Duration
	// Log gets a line, without content, for each wait that ended in ErrBusy (default slog.Default()).
	Log *slog.Logger
	// AllowUnverifiedTLS accepts a connection to another host without a verified certificate (ErrUnverifiedTLS): for a
	// network nobody else reaches, as the compose install's internal one.
	AllowUnverifiedTLS bool
	// SearchPath sets the schema search path (tests use a schema per test; production leaves it empty).
	SearchPath string
}

// Open connects to Postgres with dsn and checks that the role is subject to row-level security. It returns
// ErrBadDSN, ErrUnverifiedTLS, ErrPrivilegedRole or a connection error; none of them repeats the DSN.
func Open(ctx context.Context, dsn string, opts Options) (*Store, error) {
	cfg, err := parseDSN(dsn, opts)
	if err != nil {
		return nil, err
	}
	if opts.MaxConns > 0 {
		cfg.MaxConns = opts.MaxConns
	}
	cfg.ConnConfig.ConnectTimeout = opts.ConnectTimeout
	if cfg.ConnConfig.ConnectTimeout <= 0 {
		cfg.ConnConfig.ConnectTimeout = 10 * time.Second
	}
	boundIdle(cfg.ConnConfig.RuntimeParams)
	if opts.SearchPath != "" {
		cfg.ConnConfig.RuntimeParams["search_path"] = opts.SearchPath
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: connect: %w", redact(err))
	}
	if err := checkRole(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: newConnPool(pool, opts)}, nil
}

// boundIdle has the database end a transaction whose gateway sends nothing for a minute, unless the DSN says otherwise. No
// transaction waits for anything on purpose; one of a machine that lost its network would hold its rows until the database
// notices, which takes about two hours with the usual TCP settings.
func boundIdle(params map[string]string) {
	const name = "idle_in_transaction_session_timeout"
	if params[name] == "" {
		params[name] = "60s"
	}
}

// checkRole refuses roles that row-level security doesn't bind (11 Workspace isolation: kelso_app is "neither owner
// nor BYPASSRLS"). Membership counts too, since a member can SET ROLE to the privileged role. The schema checked is
// the one unqualified names resolve to (current_schema()).
func checkRole(ctx context.Context, pool *pgxpool.Pool) error {
	var privileged bool
	err := pool.QueryRow(ctx, `
		SELECT
		  EXISTS (SELECT 1 FROM pg_roles r
		          WHERE (r.rolsuper OR r.rolbypassrls) AND pg_has_role(current_user, r.oid, 'MEMBER'))
		  OR EXISTS (SELECT 1 FROM pg_namespace n
		             WHERE n.nspname = current_schema() AND pg_has_role(current_user, n.nspowner, 'MEMBER'))
		  OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		             WHERE n.nspname = current_schema() AND pg_has_role(current_user, c.relowner, 'MEMBER'))`).Scan(&privileged)
	if err != nil {
		return fmt.Errorf("store: check role: %w", redact(err))
	}
	if privileged {
		return ErrPrivilegedRole
	}
	// The workspace login must not reach the identity side either (29 The identity schema): a member of an install's
	// identity role ("<schema>_identity", IdentityRoleFor) could SET ROLE to it.
	var identity bool
	err = pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles r
		WHERE r.rolname LIKE '%\_identity' AND pg_has_role(current_user, r.oid, 'MEMBER'))`).Scan(&identity)
	if err != nil {
		return fmt.Errorf("store: check role: %w", redact(err))
	}
	if identity {
		return ErrIdentityRole
	}
	return nil
}

// Close closes every connection of the pool.
func (s *Store) Close() { s.pool.p.Close() }

// Ping checks that the database is reachable.
func (s *Store) Ping(ctx context.Context) error {
	c, done, err := s.pool.acquire(ctx, "")
	if err != nil {
		return err
	}
	defer done()
	return c.Ping(ctx)
}

// WithWorkspace runs fn in a transaction with kelso.workspace set to ten via set_config(..., true), so the value can't
// leak across pooled connections. It commits when fn returns nil and rolls back otherwise (also when fn panics; the
// panic is then re-raised). The error of fn is returned unchanged, so callers can match it with errors.Is/As. When no
// connection comes free in time it returns ErrBusy, and fn did not run.
//
// q is valid only during fn. Whatever fn calls that opens a transaction itself gets Join(ctx, q), so it runs inside
// this one; with fn's own ctx it would take a second connection from the pool while this one is held.
func (s *Store) WithWorkspace(ctx context.Context, wsp ids.WorkspaceID, fn func(q *Queries) error) (err error) {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return ErrBadWorkspace
	}
	if t, ok := ctx.Value(joinKey{}).(*openTx); ok && t != nil && t.st == s {
		if t.wsp != string(wsp) {
			return ErrJoinedWorkspace
		}
		return t.savepoint(ctx, fn)
	}
	tx, done, err := s.pool.begin(ctx, string(wsp))
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	var after []func()
	err = func() error {
		defer done()
		return finish(ctx, tx, "transaction", func() error {
			if _, err := tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(wsp)); err != nil {
				return fmt.Errorf("store: set workspace: %w", redact(err))
			}
			return fn(New(&openTx{Tx: tx, st: s, wsp: string(wsp), after: &after}))
		})
	}()
	if err != nil {
		return err
	}
	for _, f := range after {
		f()
	}
	return nil
}

// IsNotFound reports whether err is the "no rows" result of a :one query.
func IsNotFound(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

// IsUniqueViolation reports whether err is a unique or primary key violation (SQLSTATE 23505).
func IsUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

// IsDeadlock reports whether Postgres ended the transaction to resolve a deadlock (SQLSTATE 40P01).
func IsDeadlock(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "40P01"
}

// DeadlockTries bounds how often a transaction that Postgres ended for another one is tried.
const DeadlockTries = 5

// AgainAfterDeadlock runs a transaction again when Postgres ended it for another one: what stops an access must not be lost
// because something else held a row. try sets what it hands out anew each time.
func AgainAfterDeadlock(try func() error) error {
	for n := 1; ; n++ {
		if err := try(); n == DeadlockTries || !IsDeadlock(err) {
			return err
		}
	}
}

// IsCheckViolation reports whether err is a check violation (SQLSTATE 23514), which the schema's triggers also raise.
func IsCheckViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23514"
}

// redact strips errors of the store's own operations (connect, begin, commit) down to their kind: a pgconn
// ConnectError quotes the host, user and database of the DSN. Postgres errors keep their SQLSTATE (a commit's
// serialization failure stays recognisable), context errors stay matchable. Errors returned by the caller's fn and
// by queries are not touched.
func redact(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return fmt.Errorf("postgres error SQLSTATE %s", pg.Code)
	}
	return errors.New("database unreachable or authentication failed")
}
