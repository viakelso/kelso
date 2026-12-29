package authn

import (
	"context"
	"errors"
	"fmt"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// InitResult is what InitInstance created: the default workspace, its owner's membership and the owner's account.
type InitResult struct {
	store.BootstrapResult
	Account core.AccountID
}

// ErrInstanceExists is returned by InitInstance when the identity side already holds the instance record.
var ErrInstanceExists = errors.New("authn: this database's identity schema already holds an instance; kelso-gateway init runs once per install")

// InitInstance sets an instance up (`kelso-gateway init`; 29 The instance record): it creates the workspace p describes
// (init passes the slug "default") with its owner, and the owner's account, then writes identity.instance (the WebAuthn
// RP ID and origin every account passkey is bound to, and the operator workspace: this one) and the owner's account
// with its membership index row. The workspace side is written first, then the identity side, as 29 orders writes that
// touch both. p.OwnerAccount is set here.
func InitInstance(ctx context.Context, st *store.Store, idn *store.Identity, rpID, origin string, p store.BootstrapParams) (InitResult, error) {
	if st == nil || idn == nil {
		return InitResult{}, errors.New("authn: init needs the workspace and the identity store")
	}
	if err := store.ValidateRelyingParty(rpID, origin); err != nil {
		return InitResult{}, err
	}
	if err := idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		_, err := q.GetInstance(ctx)
		if err == nil {
			return ErrInstanceExists
		}
		if store.IsNotFound(err) {
			return nil
		}
		return err
	}); err != nil {
		return InitResult{}, err
	}
	acc := ids.New(ids.PrefixAccount)
	p.OwnerAccount = acc
	boot, err := st.Bootstrap(ctx, p)
	if err != nil {
		return InitResult{}, err
	}
	display := p.OwnerName
	if display == "" {
		display = p.OwnerHandle
	}
	err = idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		if _, err := q.InsertInstance(ctx, rpID, origin, string(boot.WorkspaceID)); err != nil {
			if store.IsUniqueViolation(err) {
				return ErrInstanceExists
			}
			return fmt.Errorf("authn: instance record: %w", err)
		}
		if _, err := q.InsertAccount(ctx, acc, display); err != nil {
			return fmt.Errorf("authn: owner account: %w", err)
		}
		if _, err := q.InsertMembership(ctx, acc, string(boot.WorkspaceID), string(boot.OwnerID)); err != nil {
			return fmt.Errorf("authn: owner membership index: %w", err)
		}
		return nil
	})
	if err != nil {
		return InitResult{}, fmt.Errorf("workspace %s was created but its identity side was not: %w", boot.WorkspaceID, err)
	}
	return InitResult{BootstrapResult: boot, Account: core.AccountID(acc)}, nil
}

// ErrOriginMismatch is returned by CheckInstance when the gateway's configured origin isn't the instance's.
var ErrOriginMismatch = errors.New("authn: the gateway's origin differs from the instance record's (identity.instance); account passkeys are bound to the instance's origin")

// CheckInstance reads identity.instance and refuses a gateway whose configured origin differs from it (serve
// refuses to start): passkeys are bound to the instance's RP ID and origin, and a gateway on another origin would
// refuse every one of them. It returns the instance's operator workspace.
func CheckInstance(ctx context.Context, idn *store.Identity, origin string) (core.WorkspaceID, error) {
	var in identitydb.Instance
	err := idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		var err error
		in, err = q.GetInstance(ctx)
		return err
	})
	if store.IsNotFound(err) {
		return "", errors.New("authn: the identity schema holds no instance record; run kelso-gateway init")
	}
	if err != nil {
		return "", fmt.Errorf("authn: read instance: %w", err)
	}
	if in.Origin != origin {
		return "", fmt.Errorf("%w: configured %s, instance %s", ErrOriginMismatch, origin, in.Origin)
	}
	return core.WorkspaceID(in.OperatorWorkspace), nil
}
