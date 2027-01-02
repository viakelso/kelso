package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/system"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// host is what the host-side commands (init after bootstrapping, admin enrol-code, admin join-token) work with: the
// bootstrapped workspace, the database, its keys and the audit log.
type host struct {
	st   state
	cfg  config
	kr   *localfile.Keyring
	db   *store.Store
	km   *keys.Manager
	alog *audit.Log
	pins *audit.FilePins // the audit pins in the state directory; the serving gateway owns them, host commands read them
	gid  []byte          // the current gateway identity hash
	own  bool            // close closes db
	// unlock releases the keyring's writer lock, for a host opened by openHostLocked.
	unlock func()
}

// openHost opens a bootstrapped gateway's state and database (KELSO_DATABASE_URL or its _FILE).
func openHost(ctx context.Context, dir string) (*host, error) {
	return openHostWith(ctx, dir, nil)
}

// openHostLocked is openHost for the commands that change the keyring (keys rotate-root, keys prune-root): it holds
// the keyring's writer lock from before the keyring is read until close.
func openHostLocked(ctx context.Context, dir string, stderr io.Writer) (*host, error) {
	return openHostWith(ctx, dir, stderr)
}

// openHostWith takes the keyring's writer lock first when lockOut is not nil (where it says it waits).
func openHostWith(ctx context.Context, dir string, lockOut io.Writer) (h *host, err error) {
	st := state{dir: dir}
	cfg, ok, err := st.loadConfig()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("no gateway state in %s: run this with the install's environment (KELSO_STATE_DIR and "+
			"KELSO_DATABASE_URL_FILE, from its etc/gateway/gateway.env), or kelso-gateway init to set up a new gateway", dir)
	}
	unlock := func() {}
	if lockOut != nil {
		if unlock, err = st.lockKeyring(ctx, false, lockOut); err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				unlock()
			}
		}()
	}
	kr, err := st.keyring(ctx, false, "")
	if err != nil {
		return nil, err
	}
	if err := checkKeyModel(ctx, kr, st.dir, cfg.Workspace); err != nil {
		return nil, err
	}
	dsn, err := secretEnv("KELSO_DATABASE_URL")
	if err != nil {
		return nil, err
	}
	if dsn == "" {
		return nil, errors.New("KELSO_DATABASE_URL or KELSO_DATABASE_URL_FILE (the kelso_app role) is required")
	}
	db, err := openStore(ctx, dsn)
	if err != nil {
		return nil, err
	}
	h, err = newHost(ctx, st, cfg, kr, db)
	if err != nil {
		db.Close()
		return nil, err
	}
	h.own, h.unlock = true, unlock
	return h, nil
}

// newHost wires the keys, the audit log and the identity over an open database.
func newHost(ctx context.Context, st state, cfg config, kr *localfile.Keyring, db *store.Store) (*host, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil {
		return nil, err
	}
	km := keys.New(db, keys.Envelope(kr, db))
	pins, err := audit.NewFilePins(st.path("audit-pins"), km)
	if err != nil {
		return nil, err
	}
	alog, err := audit.New(db, km, audit.Config{Host: u.Host, Pins: pins})
	if err != nil {
		return nil, err
	}
	id, err := system.LoadIdentity(ctx, kr, st.chain(), cfg.Origin, nil)
	if err != nil {
		return nil, err
	}
	return &host{st: st, cfg: cfg, kr: kr, db: db, km: km, alog: alog, pins: pins, gid: id.GID()}, nil
}

func (h *host) close() {
	if h.own {
		h.db.Close()
	}
	if h.unlock != nil {
		h.unlock()
	}
}
