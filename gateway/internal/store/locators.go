package store

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// LocatorKind is the kind of credential a locator finds the workspace of. The table accepts these only.
type LocatorKind string

// The kinds of credential that carry no workspace (29 How a request names its workspace).
const (
	LocatorRefreshToken      LocatorKind = "refresh_token"
	LocatorPAT               LocatorKind = "pat"
	LocatorDeviceCode        LocatorKind = "device_code"
	LocatorUserCode          LocatorKind = "user_code"
	LocatorAuthorizationCode LocatorKind = "authorization_code"
	LocatorJoinToken         LocatorKind = "join_token"
	LocatorInvite            LocatorKind = "invite"
	LocatorEnrolCode         LocatorKind = "enrol_code"
	LocatorAppClient         LocatorKind = "app_client"
	LocatorOAuthFlow         LocatorKind = "oauth_flow"
	LocatorBrokerCA          LocatorKind = "broker_ca" // by the CA's subject key id, in hex
)

// ErrNoLocator is returned by Locate when no workspace is known for the credential.
var ErrNoLocator = errors.New("store: no locator for this credential")

// maxPublicID is the CHECK on credential_locators.public_id.
const maxPublicID = 200

// AddLocator records that the credential with publicID belongs to wsp. publicID is never the secret or its hash. It is
// written after the workspace side of the credential, so a locator never names a credential that was rolled back; one
// whose loss would lock its holder out (a rotated refresh token) is written before the commit instead, and dropped when
// that fails. A second locator for the same credential is a unique violation (IsUniqueViolation): it can't be moved to another
// workspace.
func (i *Identity) AddLocator(ctx context.Context, kind LocatorKind, publicID string, wsp ids.WorkspaceID, expires *time.Time) error {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return ErrBadWorkspace
	}
	return i.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		return q.InsertCredentialLocator(ctx, string(kind), publicID, string(wsp), expires)
	})
}

// Locate returns the workspace of the credential with publicID, or ErrNoLocator, also for an id no credential can
// have: publicID comes from an unauthenticated request. The answer proves nothing. The caller verifies the secret, its
// expiry and its state inside that workspace, and answers ErrNoLocator as it answers a wrong secret.
//
// Whose work it is comes out only here, so each kind of credential has a line of its own for the connection: many
// refreshes of one workspace hold up neither a sign-in nor the use of a code.
func (i *Identity) Locate(ctx context.Context, kind LocatorKind, publicID string) (ids.WorkspaceID, error) {
	if !text(publicID, 1, maxPublicID) {
		return "", ErrNoLocator
	}
	var wsp ids.WorkspaceID
	err := i.in(ctx, "locate "+string(kind), func(q *identitydb.Queries) error {
		l, err := q.GetCredentialLocator(ctx, string(kind), publicID)
		wsp = ids.WorkspaceID(l.WorkspaceID)
		return err
	})
	if IsNotFound(err) {
		return "", ErrNoLocator
	}
	if err != nil {
		return "", err
	}
	return wsp, nil
}

// Located returns the public ids of every credential of a kind that has a locator, in any workspace.
func (i *Identity) Located(ctx context.Context, kind LocatorKind) (out []string, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		out, err = q.ListCredentialLocatorIDs(ctx, string(kind))
		return err
	})
	return out, err
}

// KeepLocator takes the expiry off the locator of a credential of wsp that is now used past its own. A missing locator is
// not an error.
func (i *Identity) KeepLocator(ctx context.Context, kind LocatorKind, publicID string, wsp ids.WorkspaceID) error {
	return i.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		return q.KeepCredentialLocator(ctx, string(kind), publicID)
	})
}

// ExpireLocator lets the locator of a credential of wsp go at at: a spent refresh token is still told from an unknown one for
// a time. A missing one is not an error.
func (i *Identity) ExpireLocator(ctx context.Context, kind LocatorKind, publicID string, wsp ids.WorkspaceID, at time.Time) error {
	return i.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		return q.ExpireCredentialLocator(ctx, at, string(kind), publicID)
	})
}

// DropLocator removes the locator of a credential of wsp that was spent or revoked. A missing one is not an error.
func (i *Identity) DropLocator(ctx context.Context, kind LocatorKind, publicID string, wsp ids.WorkspaceID) error {
	return i.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		_, err := q.DeleteCredentialLocator(ctx, string(kind), publicID)
		return err
	})
}

// SweepLocators removes the locators that expired longer than spare ago by the identity database's clock, and returns how many.
func (i *Identity) SweepLocators(ctx context.Context, spare time.Duration) (n int64, err error) {
	err = i.WithIdentity(ctx, func(q *identitydb.Queries) error {
		n, err = q.SweepCredentialLocators(ctx, spare.Seconds())
		return err
	})
	return n, err
}
