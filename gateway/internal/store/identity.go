package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// The identity side (29 The identity schema, ADR-0041 §2): accounts, account passkeys and sessions,
// the membership index, credential locators and the instance record live in a schema of their own, next to the
// workspace schema and named after it ("<schema>_identity"). They are reached only through [Identity.WithIdentity],
// on a second pool with its own login (a member of the install's identity role, KELSO_IDENTITY_DATABASE_URL).
// kelso_app has no grant there, and the identity role none on workspace tables: a bug or a compromised write on either
// side alone admits nobody ([CheckMembership]).

// IdentityRoleFor is the install's identity role: named after the workspace schema like the identity schema, and
// granted only that schema, so several installs on one database are kept apart by access, not only by name. The
// installer creates it (the migrations refuse to run without it).
func IdentityRoleFor(workspaceSchema string) string { return workspaceSchema + "_identity" }

// appRole is the database role of the workspace pool.
const appRole = "kelso_app"

// Errors of the identity side. They never contain the DSN, passwords or row data.
var (
	// ErrIdentityRole is returned by OpenIdentity when the role isn't (a member of) the identity schema's own role, is
	// a member of another install's identity role, or
	// could reach workspace data or switch its own protection off: it is, or is a member of, kelso_app, a superuser
	// or BYPASSRLS role, or the owner of the identity schema or of a relation in it. Open returns it when its login is
	// a member of the install's identity role.
	ErrIdentityRole = errors.New("store: the database role can reach the other side's data, or isn't this install's identity role; connect the identity pool as <schema>_identity and the workspace pool as kelso_app, neither a member of the other")
	// ErrNotMember is returned by CheckMembership when the account has no active membership in the workspace, or the
	// membership is disabled.
	ErrNotMember = errors.New("store: not a member of this workspace")
	// ErrMembershipInconsistent is returned by CheckMembership when the two sides disagree: the index names a users
	// row that is missing, belongs to another account, or has left. The request is denied and the caller logs it
	// (membership_inconsistent, 29 Two-sided membership).
	ErrMembershipInconsistent = errors.New("store: the membership index and the workspace disagree")
)

// IdentitySchemaFor is the identity schema the migrations create next to a workspace schema.
func IdentitySchemaFor(workspaceSchema string) string { return workspaceSchema + "_identity" }

// IdentitySchema returns the identity schema next to the schema this store's queries run in.
func (s *Store) IdentitySchema(ctx context.Context) (string, error) {
	c, done, err := s.pool.acquire(ctx, "")
	if err != nil {
		return "", fmt.Errorf("store: current schema: %w", err)
	}
	defer done()
	var sch string
	if err := c.QueryRow(ctx, `SELECT current_schema()`).Scan(&sch); err != nil {
		return "", fmt.Errorf("store: current schema: %w", redact(err))
	}
	return IdentitySchemaFor(sch), nil
}

// Identity is the pool of the identity side. It is safe for concurrent use.
type Identity struct {
	pool connPool
}

// OpenIdentity connects to Postgres with dsn as the identity role, with schema (the identity schema,
// [Store.IdentitySchema]) as the only search path unless the DSN names one, and checks the role: it returns
// ErrBadDSN, ErrUnverifiedTLS, ErrIdentityRole or a connection error, none of which repeats the DSN. opts.SearchPath, when set, wins.
func OpenIdentity(ctx context.Context, dsn, schema string, opts Options) (*Identity, error) {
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
	switch {
	case opts.SearchPath != "":
		cfg.ConnConfig.RuntimeParams["search_path"] = opts.SearchPath
	case cfg.ConnConfig.RuntimeParams["search_path"] == "":
		cfg.ConnConfig.RuntimeParams["search_path"] = pgx.Identifier{schema}.Sanitize()
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: connect identity: %w", redact(err))
	}
	if err := checkIdentityRole(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &Identity{pool: newConnPool(pool, opts)}, nil
}

// checkIdentityRole refuses an identity login that isn't a member of the identity schema's own role (the role and the
// schema share the name "<schema>_identity"), that is a member of another install's identity role (it could read that
// install's accounts by qualified names), or that could reach workspace data (membership of kelso_app) or bypass
// the grants of its own schema (superuser, BYPASSRLS, owner of the schema or of a relation in it). The schema checked
// is the one unqualified names resolve to: the identity schema.
func checkIdentityRole(ctx context.Context, pool *pgxpool.Pool) error {
	var bad bool
	err := pool.QueryRow(ctx, `
		SELECT
		  current_schema() IS NULL
		  OR NOT EXISTS (SELECT 1 FROM pg_roles r
		                 WHERE r.rolname = current_schema() AND pg_has_role(current_user, r.oid, 'MEMBER'))
		  OR EXISTS (SELECT 1 FROM pg_roles r
		             WHERE r.rolname LIKE '%\_identity' AND r.rolname <> current_schema()
		               AND pg_has_role(current_user, r.oid, 'MEMBER'))
		  OR EXISTS (SELECT 1 FROM pg_roles r
		             WHERE (r.rolsuper OR r.rolbypassrls OR r.rolname = $1) AND pg_has_role(current_user, r.oid, 'MEMBER'))
		  OR EXISTS (SELECT 1 FROM pg_namespace n
		             WHERE n.nspname = current_schema() AND pg_has_role(current_user, n.nspowner, 'MEMBER'))
		  OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		             WHERE n.nspname = current_schema() AND pg_has_role(current_user, c.relowner, 'MEMBER'))`,
		appRole).Scan(&bad)
	if err != nil {
		return fmt.Errorf("store: check identity role: %w", redact(err))
	}
	if bad {
		return ErrIdentityRole
	}
	return nil
}

// Close closes every connection of the pool.
func (i *Identity) Close() { i.pool.p.Close() }

// WithIdentity runs fn in a transaction on the identity side. It commits when fn returns nil and rolls back
// otherwise (also when fn panics; the panic is then re-raised). The error of fn is returned unchanged. When no
// connection comes free in time it returns ErrBusy, and fn did not run.
//
// q is valid only during fn. No transaction spans both sides: code that needs both runs one on each and never holds
// one open while it runs the other, the workspace side first where it writes (29 Directory, not data). An
// identity-side change that the workspace logs record writes its entries to the audit outbox in its own
// transaction, and they are appended to each workspace's log after it commits (authn's outbox).
//
// It waits for a connection in the line of work that belongs to no workspace, such as a sign-in. Work for a workspace
// uses WithIdentityFor: a busy workspace must not hold up everybody's sign-ins.
func (i *Identity) WithIdentity(ctx context.Context, fn func(q *identitydb.Queries) error) error {
	return i.in(ctx, "", fn)
}

// WithIdentityFor is WithIdentity for work of the workspace wsp, which waits for a connection in the line of wsp. It
// limits nothing that fn may read.
func (i *Identity) WithIdentityFor(ctx context.Context, wsp ids.WorkspaceID, fn func(q *identitydb.Queries) error) error {
	return i.in(ctx, string(wsp), fn)
}

// WithWebSession is WithIdentity for the lookup of a web session by its cookie. It comes before the workspace is known to
// be the caller's, and before the cookie is known to be anybody's, so it has a line of its own: made-up cookies hold up
// neither a sign-in nor a workspace.
func (i *Identity) WithWebSession(ctx context.Context, fn func(q *identitydb.Queries) error) error {
	return i.in(ctx, "web session", fn)
}

// WithAppClient is WithIdentity for the check of a managing app's client authentication. Nobody is known yet, so it has a
// line of its own, as WithWebSession has.
func (i *Identity) WithAppClient(ctx context.Context, fn func(q *identitydb.Queries) error) error {
	return i.in(ctx, "managing app client", fn)
}

// WithManagingApp is WithIdentity for work of a managing app that is known, which waits in the line of the app.
func (i *Identity) WithManagingApp(ctx context.Context, app string, fn func(q *identitydb.Queries) error) error {
	return i.in(ctx, app, fn)
}

// Waiting returns how many callers wait for a connection in each line. For tests: a wait in the wrong line
// shows only under load.
func (i *Identity) Waiting() map[string]int {
	t := i.pool.turns
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]int{}
	for line, l := range t.lines {
		out[line] = len(l)
	}
	return out
}

// in runs fn in a transaction whose connection comes by the turns of line.
func (i *Identity) in(ctx context.Context, line string, fn func(q *identitydb.Queries) error) (err error) {
	tx, done, err := i.pool.begin(ctx, line)
	if err != nil {
		return fmt.Errorf("store: begin identity: %w", err)
	}
	defer done()
	return finish(ctx, tx, "identity transaction", func() error { return fn(identitydb.New(tx)) })
}

// CheckMembership is the two-sided membership check (29 The identity schema, ADR-0041 §3): account is admitted to
// workspace wsp only when the identity index holds an active membership naming a usr_ id, and, inside the
// workspace, that users row is active and carries the same account. It returns that user id, ErrNotMember (no
// active index row, or the membership is disabled) or ErrMembershipInconsistent (the sides disagree: the users row
// is missing, names another account, or has left while the index row is active).
func CheckMembership(ctx context.Context, st *Store, idn *Identity, account string, wsp ids.WorkspaceID) (ids.UserID, error) {
	if ids.Check(ids.PrefixAccount, account) != nil {
		return "", ErrNotMember
	}
	var user string
	err := idn.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		m, err := q.GetActiveMembership(ctx, account, string(wsp))
		if err != nil {
			return err
		}
		user = m.UserID
		return nil
	})
	if IsNotFound(err) {
		return "", ErrNotMember
	}
	if err != nil {
		return "", err
	}
	var verdict error
	err = st.WithWorkspace(ctx, wsp, func(q *Queries) error {
		u, err := q.GetUser(ctx, string(wsp), user)
		switch {
		case IsNotFound(err):
			verdict = ErrMembershipInconsistent
		case err != nil:
			return err
		case u.AccountID == nil || *u.AccountID != account:
			verdict = ErrMembershipInconsistent
		case u.Status == "active":
		case u.Status == "disabled":
			verdict = ErrNotMember
		default: // left or deleted while the index still says active
			verdict = ErrMembershipInconsistent
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if verdict != nil {
		return "", verdict
	}
	return ids.UserID(user), nil
}
