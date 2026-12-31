package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Migration is one forward-only SQL file of migrations.FS, in goose format: the text between "-- +goose Up" and
// "-- +goose Down" is applied, the Down section is ignored (11 SQLite later: forward-only).
type Migration struct {
	Version  int64    // the number the file name starts with
	Name     string   // the file's base name, e.g. "0001_init.sql"
	Checksum [32]byte // SHA-256 of the whole file
	up       string
}

// SQL returns the statements the migration applies (its Up section).
func (m Migration) SQL() string { return m.up }

// MigrateResult says what a Migrate call did.
type MigrateResult struct {
	// Applied lists the migrations this call applied, in the order applied.
	Applied []Migration
	// Unknown lists versions recorded as applied that this binary doesn't have: a newer gateway migrated the
	// database. They are left alone (expand/contract lets N-1 run against N's schema, 16 Upgrades).
	Unknown []int64
	// Notes are the warnings the migrations raised (RAISE WARNING): what they couldn't carry over, for the operator to read.
	// MigrateDSN fills them.
	Notes []string
}

// migrationLockKey is the advisory lock that serializes migrations across the cluster. Roles are cluster-wide, so
// two schemas migrating at once must not race on CREATE ROLE; conformance/testkit takes the same key.
const migrationLockKey = 7243911

// historyTable records applied migrations in the migrated schema. It holds no workspace data, has no workspace_id and
// kelso_app has no privilege on it.
const historyTable = "kelso_migrations"

var migrationName = regexp.MustCompile(`^([0-9]{4,9})_[a-z0-9_]+\.sql$`)

// ErrMigrationChanged is returned when a migration that was already applied has different content now. Applied
// migrations are immutable; a fix is a new file.
var ErrMigrationChanged = errors.New("store: an applied migration was changed")

// ParseMigrations reads every *.sql file of fsys, checks the names (NNNN_lower_snake.sql, unique numbers) and
// returns them in version order. Files with directives the runner doesn't support (NO TRANSACTION, ENVSUB) are
// refused: every migration must be able to run inside the one transaction Migrate uses.
func ParseMigrations(fsys fs.FS) ([]Migration, error) {
	names, err := fs.Glob(fsys, "*.sql")
	if err != nil {
		return nil, err
	}
	var out []Migration
	seen := map[int64]string{}
	for _, n := range names {
		m := migrationName.FindStringSubmatch(n)
		if m == nil {
			return nil, fmt.Errorf("store: migration %q: name must be NNNN_lower_snake.sql", n)
		}
		v, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("store: migration %q: %w", n, err)
		}
		if other, dup := seen[v]; dup {
			return nil, fmt.Errorf("store: migrations %q and %q share version %d", other, n, v)
		}
		seen[v] = n
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, err
		}
		text := string(b)
		for _, d := range []string{"-- +goose NO TRANSACTION", "-- +goose ENVSUB"} {
			if strings.Contains(text, d) {
				return nil, fmt.Errorf("store: migration %q: %q is not supported", n, d)
			}
		}
		up, ok := upSection(text)
		if !ok {
			return nil, fmt.Errorf("store: migration %q: no \"-- +goose Up\" section", n)
		}
		out = append(out, Migration{Version: v, Name: n, Checksum: sha256.Sum256(b), up: up})
	}
	slices.SortFunc(out, func(a, b Migration) int { return cmp.Compare(a.Version, b.Version) })
	return out, nil
}

func upSection(s string) (string, bool) {
	i := strings.Index(s, "-- +goose Up")
	if i < 0 {
		return "", false
	}
	s = s[i+len("-- +goose Up"):]
	if j := strings.Index(s, "-- +goose Down"); j >= 0 {
		s = s[:j]
	}
	return s, true
}

// Migrate applies every migration of fsys that the database hasn't recorded, in version order, including ones numbered
// below the newest applied one: ranges of numbers are merged in any order, and a database migrated before a
// lower-numbered file was merged still gets it.
//
// Everything happens in one transaction that first takes a cluster-wide advisory lock, so concurrent gateways
// serialize, the lock comes before any read or write, and a failing migration leaves nothing behind: either all
// pending migrations land or none. A migration already applied whose file changed is refused with
// ErrMigrationChanged before anything runs. pool must connect as the schema owner, never as kelso_app.
//
// conv are the conversions that belong to migrations of fsys. What they can't convert fails the call, and leaves nothing
// behind either.
func Migrate(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS, conv ...Conversion) (MigrateResult, error) {
	all, err := ParseMigrations(fsys)
	if err != nil {
		return MigrateResult{}, err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return MigrateResult{}, fmt.Errorf("store: migrate: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(migrationLockKey)); err != nil {
		return MigrateResult{}, fmt.Errorf("store: migrate: lock: %w", err)
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS `+historyTable+` (
		version    bigint      PRIMARY KEY,
		name       text        NOT NULL,
		checksum   bytea       NOT NULL,
		applied_at timestamptz NOT NULL DEFAULT now()
	)`); err != nil {
		return MigrateResult{}, fmt.Errorf("store: migrate: history table: %w", err)
	}
	if _, err := tx.Exec(ctx, `REVOKE ALL ON `+historyTable+` FROM PUBLIC`); err != nil {
		return MigrateResult{}, fmt.Errorf("store: migrate: history table: %w", err)
	}
	applied, err := history(ctx, tx)
	if err != nil {
		return MigrateResult{}, err
	}

	var res MigrateResult
	have := map[int64]bool{}
	var pending []Migration
	for _, m := range all {
		have[m.Version] = true
		sum, ok := applied[m.Version]
		switch {
		case !ok:
			pending = append(pending, m)
		case sum != m.Checksum:
			return MigrateResult{}, fmt.Errorf("%w: %s", ErrMigrationChanged, m.Name)
		}
	}
	for v := range applied {
		if !have[v] {
			res.Unknown = append(res.Unknown, v)
		}
	}
	slices.Sort(res.Unknown)

	for _, m := range pending {
		if _, err := tx.Exec(ctx, m.up); err != nil {
			return MigrateResult{}, fmt.Errorf("store: migration %s: %w", m.Name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO `+historyTable+` (version, name, checksum) VALUES ($1, $2, $3)`,
			m.Version, m.Name, m.Checksum[:]); err != nil {
			return MigrateResult{}, fmt.Errorf("store: migration %s: record: %w", m.Name, err)
		}
		res.Applied = append(res.Applied, m)
	}
	for _, c := range conv {
		if !slices.ContainsFunc(res.Applied, func(m Migration) bool { return m.Version == c.After }) {
			continue
		}
		if err := eachWorkspace(ctx, tx, c.Run); err != nil {
			return MigrateResult{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return MigrateResult{}, fmt.Errorf("store: migrate: commit: %w", err)
	}
	return res, nil
}

func history(ctx context.Context, tx pgx.Tx) (map[int64][32]byte, error) {
	rows, err := tx.Query(ctx, `SELECT version, checksum FROM `+historyTable)
	if err != nil {
		return nil, fmt.Errorf("store: migrate: read history: %w", err)
	}
	defer rows.Close()
	out := map[int64][32]byte{}
	for rows.Next() {
		var v int64
		var sum []byte
		if err := rows.Scan(&v, &sum); err != nil {
			return nil, fmt.Errorf("store: migrate: read history: %w", err)
		}
		var s [32]byte
		copy(s[:], sum) // a wrong length leaves zeros, which never equals a real checksum
		out[v] = s
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: migrate: read history: %w", err)
	}
	return out, nil
}

// MigrateDSN opens a short-lived pool as the owning role (dsn), runs Migrate and closes it. Unlike Open it doesn't
// refuse privileged roles: migrations need the owner.
func MigrateDSN(ctx context.Context, dsn string, opts Options, fsys fs.FS, conv ...Conversion) (MigrateResult, error) {
	var notes []string
	pool, err := ownerPool(ctx, dsn, opts, func(_ *pgconn.PgConn, n *pgconn.Notice) {
		if n.SeverityUnlocalized == "WARNING" {
			notes = append(notes, n.Message)
		}
	})
	if err != nil {
		return MigrateResult{}, err
	}
	defer pool.Close()
	res, err := Migrate(ctx, pool, fsys, conv...)
	if err != nil {
		return res, err
	}
	res.Notes = notes
	return res, nil
}
