package main

import (
	"context"
	"errors"
	"fmt"

	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// identityDSNHelp names the identity pool's setting in errors.
const identityDSNHelp = "KELSO_IDENTITY_DATABASE_URL or KELSO_IDENTITY_DATABASE_URL_FILE (a login of the install's identity role, <schema>_identity) is required"

// openIdentity opens the identity pool (29 The identity schema) with dsn, on the
// identity schema next to st's workspace schema. store.OpenIdentity refuses a login that isn't (a member of) the
// install's identity role or could reach workspace data, and store.Open refused a workspace login that is a member of
// an identity role: so the gateway refuses to start with the two logins swapped or one a member of the other.
func openIdentity(ctx context.Context, st *store.Store, dsn string) (*store.Identity, error) {
	if dsn == "" {
		return nil, errors.New(identityDSNHelp)
	}
	sch, err := st.IdentitySchema(ctx)
	if err != nil {
		return nil, err
	}
	opts, err := dbOptions()
	if err != nil {
		return nil, err
	}
	return store.OpenIdentity(ctx, dsn, sch, opts)
}

// identityFromEnv opens the identity pool from KELSO_IDENTITY_DATABASE_URL or its _FILE.
func identityFromEnv(ctx context.Context, st *store.Store) (*store.Identity, error) {
	dsn, err := secretEnv("KELSO_IDENTITY_DATABASE_URL")
	if err != nil {
		return nil, err
	}
	return openIdentity(ctx, st, dsn)
}

// openPools opens the workspace pool (dsn, kelso_app) and the identity pool (identityDSN) as serve wires them.
func openPools(ctx context.Context, dsn, identityDSN string) (*store.Store, *store.Identity, error) {
	st, err := openStore(ctx, dsn)
	if err != nil {
		return nil, nil, err
	}
	idn, err := openIdentity(ctx, st, identityDSN)
	if err != nil {
		st.Close()
		return nil, nil, err
	}
	return st, idn, nil
}

// checkInstance refuses to serve when the instance record doesn't match gateway.json: another origin (account
// passkeys are bound to the instance's) or another operator workspace than the one init created.
func checkInstance(ctx context.Context, idn *store.Identity, cfg config) error {
	op, err := authn.CheckInstance(ctx, idn, cfg.Origin)
	if err != nil {
		return err
	}
	if op != cfg.Workspace {
		return fmt.Errorf("the instance's operator workspace %s isn't this gateway's workspace %s (gateway.json); "+
			"the state directory and the database are from different installs", op, cfg.Workspace)
	}
	return nil
}

// authnRef reads web sessions and account passkeys through authn once it exists (changeset is wired before it).
type authnRef struct{ s *authn.Service }

var (
	_ core.WebSessions      = (*authnRef)(nil)
	_ core.PasskeyDirectory = (*authnRef)(nil)
)

var errAuthnNotReady = errors.New("accounts are not ready")

func (r *authnRef) WebSession(ctx context.Context, wsp core.WorkspaceID, id string) (core.WebSessionState, error) {
	if r.s == nil {
		return core.WebSessionState{}, errAuthnNotReady
	}
	return r.s.WebSession(ctx, wsp, id)
}

func (r *authnRef) Credential(ctx context.Context, wsp core.WorkspaceID, cred []byte) (core.PasskeyRecord, error) {
	if r.s == nil {
		return core.PasskeyRecord{}, errAuthnNotReady
	}
	return r.s.Directory().Credential(ctx, wsp, cred)
}

func (r *authnRef) ForUser(ctx context.Context, wsp core.WorkspaceID, user core.UserID) ([]core.PasskeyRecord, error) {
	if r.s == nil {
		return nil, errAuthnNotReady
	}
	return r.s.Directory().ForUser(ctx, wsp, user)
}
