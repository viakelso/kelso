// Package brokerpools keeps the records of the broker pools and of the stores they hold (docs/design/37-managed-workspaces.md,
// Broker pool). A pool holds the stores of many workspaces and has rights in none, so no workspace's admin pairs one: the
// gateway's operator does, on its host. The records are therefore on the identity side of the database.
//
// The tunnel hub acts on them. It takes what brokers send, so it gets these methods and not the identity side's queries, which
// reach the accounts and sessions too.
package brokerpools

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/pkg/poolwire"
	"viakelso.com/kelso/pkg/sas"
)

// The states of a pool.
const (
	Invited = "invited" // nobody has used its token yet
	Pending = "pending" // the operator hasn't compared its code yet
	Active  = "active"
	Revoked = "revoked"
)

// The states of a workspace's store.
const (
	StoreWanted   = "wanted"   // the pool hasn't offered it yet
	StoreActive   = "active"   // it is the one that was offered first, for good
	StoreRemoving = "removing" // ordered
	StoreRemoved  = "removed"  // the pool said that nothing is left of it
)

// Audit events. Those of a pool are in the log of its home, the workspace whose CA signs its certificate. An enrolled store is in its
// workspace's.
const (
	EventToken    = "broker_pool.join_token_created"
	EventApproved = "broker_pool.approved"
	EventRevoked  = "broker_pool.revoked"
	EventStore    = "broker_pool.store_enrolled"
	// EventRemoval: a workspace's store was ordered removed. EventSettled: the operator took one for gone without its pool's word.
	EventRemoval = "broker_pool.store_removal_ordered"
	EventSettled = "broker_pool.store_settled"
	// EventWithdrawn: a join token that no pool had used was taken back.
	EventWithdrawn = "broker_pool.join_token_withdrawn"
	// EventRenewedLate: a pool renewed its certificate after it had expired. An old copy of a pool's folder would come back so too.
	EventRenewedLate = "broker_pool.renewed_after_expiry"
	// EventRejoined: an active pool joined again with a new token.
	EventRejoined = "broker_pool.rejoined"
)

// Pool and Store are the rows.
type (
	Pool  = identitydb.BrokerPool
	Store = identitydb.PoolStore
)

var (
	// ErrRefused is returned for a join token that doesn't let this key in, without a reason for whoever tried.
	ErrRefused = errors.New("brokerpools: join token refused")
	// ErrRevoked is returned to the key of a pool that was revoked.
	ErrRevoked = errors.New("brokerpools: the pool is revoked")
	// ErrKeysChanged is returned when the trust bundle isn't the one that the token names.
	ErrKeysChanged = errors.New("brokerpools: the gateway's keys changed since the token was created")
	// ErrNotActive is returned for a connection of a pool that isn't active.
	ErrNotActive = errors.New("brokerpools: not an active pool")
	// ErrUnknown is returned for a store that no pool was asked for.
	ErrUnknown = kelso.New(problem.NotFound, "a store in a broker pool")
	// ErrTaken is returned for a key or an enrolment that is another store's or a pool's.
	ErrTaken = errors.New("brokerpools: the key or the enrolment is another's")
)

// Records are the pools and stores of one gateway.
type Records struct{ db *store.Identity }

// New returns the records on the identity side db.
func New(db *store.Identity) *Records { return &Records{db: db} }

// one runs a query for at most one row, in the scope of a workspace unless wsp is empty.
func one[T any](ctx context.Context, r *Records, wsp core.WorkspaceID, query func(q *identitydb.Queries) ([]T, error)) (*T, error) {
	var rows []T
	run := func(q *identitydb.Queries) (err error) { rows, err = query(q); return err }
	var err error
	if wsp == "" {
		err = r.db.WithIdentity(ctx, run)
	} else {
		err = r.db.WithIdentityFor(ctx, wsp, run)
	}
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

// audited writes an entry in the transaction of what it tells of.
func audited(ctx context.Context, q *identitydb.Queries, wsp core.WorkspaceID, kind core.AuditKind, event string, now time.Time, fields map[string]any) error {
	raw, err := json.Marshal(core.AuditEntry{Workspace: wsp, Kind: kind, Event: event, Time: now, Fields: fields})
	if err != nil {
		return err
	}
	_, err = q.EnqueueAuditEntry(ctx, string(wsp), raw, nil, now)
	return err
}

// internalUnless leaves an error that is for the caller as it is.
func internalUnless(err error) error {
	var ke *kelso.Error
	switch {
	case err == nil, errors.As(err, &ke):
		return err
	case store.IsDeleting(err):
		return kelso.New(problem.Conflict, "the workspace is being deleted")
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// Invitation is a join token for a pool.
type Invitation struct {
	Home                        core.WorkspaceID
	TokenID                     string
	SecretHash, TrustBundleHash []byte
	Expires                     time.Time
}

// Invite stores a join token.
func (r *Records) Invite(ctx context.Context, i Invitation, now time.Time) error {
	return r.db.WithIdentityFor(ctx, i.Home, func(q *identitydb.Queries) error {
		if err := q.PoolInvite(ctx, identitydb.PoolInviteParams{JoinTokenID: i.TokenID, WorkspaceID: string(i.Home), SecretHash: i.SecretHash,
			TrustBundleHash: i.TrustBundleHash, ExpiresAt: i.Expires, Now: now}); err != nil {
			return err
		}
		return audited(ctx, q, i.Home, core.AuditAdmin, EventToken, now, map[string]any{"join_token": i.TokenID,
			"expires_at": i.Expires.UTC().Format(time.RFC3339), "via": "host"})
	})
}

// List returns every pool, the oldest first.
func (r *Records) List(ctx context.Context) (out []Pool, err error) {
	err = r.db.WithIdentity(ctx, func(q *identitydb.Queries) (err error) { out, err = q.PoolList(ctx); return err })
	return out, internalUnless(err)
}

// Get returns the pool with this broker id, nil if there is none.
func (r *Records) Get(ctx context.Context, id core.BrokerID) (*Pool, error) {
	return one(ctx, r, "", func(q *identitydb.Queries) ([]Pool, error) { return q.PoolGet(ctx, string(id)) })
}

// Approve lets in the pool that waits under this id, if code is the one that its host shows.
func (r *Records) Approve(ctx context.Context, id core.BrokerID, code string, now time.Time) error {
	return r.change(ctx, id, func(q *identitydb.Queries, p Pool) error {
		switch {
		case p.Status == Revoked:
			return kelso.New(problem.InvalidInput, "the pool is revoked")
		case p.Sas == nil || !sas.Equal(*p.Sas, code):
			return kelso.New(problem.InvalidInput, "the code isn't the one that the pool's host shows; don't approve it")
		case p.Status == Active:
			return nil
		}
		if _, err := q.PoolApprove(ctx, string(id)); err != nil {
			return err
		}
		if err := q.FinishCreatingNow(ctx, now, ""); err != nil {
			return err
		}
		return audited(ctx, q, core.WorkspaceID(p.WorkspaceID), core.AuditAdmin, EventApproved, now, map[string]any{"pool": string(id), "via": "host"})
	})
}

// Revoke ends a pool for good. Its connection, and the tunnels of its stores, end when the hub next looks at them.
func (r *Records) Revoke(ctx context.Context, id core.BrokerID, now time.Time) error {
	return r.change(ctx, id, func(q *identitydb.Queries, p Pool) error {
		if n, err := q.PoolRevoke(ctx, string(id)); err != nil || n == 0 {
			return err
		}
		return audited(ctx, q, core.WorkspaceID(p.WorkspaceID), core.AuditAdmin, EventRevoked, now, map[string]any{"pool": string(id), "via": "host"})
	})
}

// Withdraw takes back a join token that no pool has used.
func (r *Records) Withdraw(ctx context.Context, tokenID string, now time.Time) error {
	return internalUnless(r.db.WithIdentity(ctx, func(q *identitydb.Queries) error {
		rows, err := q.PoolOfToken(ctx, tokenID)
		switch {
		case err != nil:
			return err
		case len(rows) != 1:
			return kelso.New(problem.NotFound, "a broker pool's join token")
		case rows[0].ID != nil || rows[0].UsedAt != nil:
			return kelso.New(problem.InvalidInput, "a pool joined with this token; revoke the pool by its own id")
		case rows[0].Status == Revoked:
			return nil
		}
		if err := q.PoolWithdraw(ctx, tokenID); err != nil {
			return err
		}
		return audited(ctx, q, core.WorkspaceID(rows[0].WorkspaceID), core.AuditAdmin, EventWithdrawn, now, map[string]any{"join_token": tokenID, "via": "host"})
	}))
}

func (r *Records) change(ctx context.Context, id core.BrokerID, fn func(q *identitydb.Queries, p Pool) error) error {
	return internalUnless(r.db.WithIdentity(ctx, func(q *identitydb.Queries) error {
		rows, err := q.PoolLock(ctx, string(id))
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return kelso.New(problem.NotFound, "broker pool")
		}
		return fn(q, rows[0])
	}))
}

// Registration is a pool that joins with a token.
type Registration struct {
	Home                        core.WorkspaceID // the workspace that the token was found by
	TokenID                     string
	SecretHash, TrustBundleHash []byte
	ID                          core.BrokerID
	IdentityPub, SealingPub     []byte
	SAS, Version, From          string
	Proved                      bool // the caller has the identity key
}

// Register binds the token to the first key that uses it, and returns the pool's state. The same key asks until it is approved. A
// pool that is active already is let in with a new token of its home too, if it has the same keys: the operator approved those.
// Without that nobody could reach what its stores hold any more, once the answer to its first join was lost.
func (r *Records) Register(ctx context.Context, m Registration, now time.Time) (status string, err error) {
	err = r.db.WithIdentityFor(ctx, m.Home, func(q *identitydb.Queries) error {
		rows, err := q.PoolOfToken(ctx, m.TokenID)
		if err != nil {
			return err
		}
		if len(rows) != 1 || rows[0].WorkspaceID != string(m.Home) || subtle.ConstantTimeCompare(rows[0].SecretHash, m.SecretHash) != 1 {
			return ErrRefused
		}
		p := rows[0]
		if p.ID != nil && (*p.ID != string(m.ID) || subtle.ConstantTimeCompare(p.SealingPub, m.SealingPub) != 1) {
			return ErrRefused // bound to another registrant
		}
		if p.Status == Revoked {
			if p.ID != nil {
				return ErrRevoked
			}
			return ErrRefused
		}
		if p.UsedAt != nil || p.ID == nil && !now.Before(p.ExpiresAt) {
			return ErrRefused
		}
		if subtle.ConstantTimeCompare(p.TrustBundleHash, m.TrustBundleHash) != 1 {
			return ErrKeysChanged
		}
		if p.ID != nil {
			status = p.Status
			return nil
		}
		// A key that is a browser host's, now or before, never becomes a pool's (store.KeyClaim).
		if c, err := store.ClaimKeyIn(ctx, q, string(m.ID), store.KeyBroker, string(m.ID), now); err != nil {
			return err
		} else if c.Role != store.KeyBroker {
			return ErrRefused
		}
		others, err := q.PoolLock(ctx, string(m.ID)) // it joined with another token
		if err != nil {
			return err
		}
		if len(others) > 0 {
			o := others[0]
			switch {
			case !m.Proved || o.WorkspaceID != string(m.Home) || subtle.ConstantTimeCompare(o.SealingPub, m.SealingPub) != 1:
				return ErrRefused
			case o.Status == Revoked:
				return ErrRevoked
			case o.Status != Active: // it waits with the token that its approval is for
				return ErrRefused
			}
			status = Active
			return nil
		}
		status = Pending
		return q.PoolRegister(ctx, identitydb.PoolRegisterParams{ID: string(m.ID), IdentityPub: m.IdentityPub, SealingPub: m.SealingPub,
			Sas: m.SAS, Version: m.Version, RegisteredFrom: m.From, JoinTokenID: m.TokenID})
	})
	return status, err
}

// TokenUsed ends the join token with which the pool got a certificate. ErrRefused: it was used meanwhile.
func (r *Records) TokenUsed(ctx context.Context, home core.WorkspaceID, tokenID string, id core.BrokerID, now time.Time) error {
	return r.db.WithIdentityFor(ctx, home, func(q *identitydb.Queries) error {
		rows, err := q.PoolOfToken(ctx, tokenID)
		if err != nil {
			return err
		}
		if len(rows) != 1 || rows[0].UsedAt != nil || rows[0].Status == Revoked {
			return ErrRefused
		}
		if err := q.PoolTokenUsed(ctx, now, tokenID); err != nil {
			return err
		}
		if rows[0].ID != nil {
			return nil
		}
		return audited(ctx, q, home, core.AuditAdmin, EventRejoined, now, map[string]any{"pool": string(id), "join_token": tokenID})
	})
}

// CertificateIssued notes until when the pool's newest certificate is good. expired is when the one ended that it was renewed with,
// nil if that is no news. The pool's own record doesn't decide it: an old copy of its folder may renew while the pool runs.
func (r *Records) CertificateIssued(ctx context.Context, home core.WorkspaceID, id core.BrokerID, notAfter time.Time, expired *time.Time, now time.Time) error {
	return r.db.WithIdentityFor(ctx, home, func(q *identitydb.Queries) error {
		if err := q.PoolCertificateIssued(ctx, notAfter, string(id)); err != nil || expired == nil {
			return err
		}
		return audited(ctx, q, home, core.AuditAdmin, EventRenewedLate, now, map[string]any{"pool": string(id),
			"expired_at": expired.UTC().Format(time.RFC3339)})
	})
}

// Connected begins a connection of an active pool, and returns its epoch.
func (r *Records) Connected(ctx context.Context, id core.BrokerID, run, version string, now time.Time) (int64, error) {
	epoch, err := one(ctx, r, "", func(q *identitydb.Queries) ([]int64, error) {
		return q.PoolConnected(ctx, run, version, now, string(id))
	})
	if err == nil && epoch == nil {
		err = ErrNotActive
	}
	if err != nil {
		return 0, err
	}
	return *epoch, nil
}

// Look returns a pool, nil if there is none, and the stores that it is still to be asked for: those wanted, and those to be removed.
func (r *Records) Look(ctx context.Context, id core.BrokerID) (p *Pool, open []Store, err error) {
	err = r.db.WithIdentity(ctx, func(q *identitydb.Queries) error {
		pools, err := q.PoolGet(ctx, string(id))
		if err != nil || len(pools) == 0 {
			return err
		}
		p = &pools[0]
		open, err = q.PoolStoresOpen(ctx, string(id))
		return err
	})
	return p, open, err
}

// Store returns the workspace's store, nil if no pool was asked for one.
func (r *Records) Store(ctx context.Context, wsp core.WorkspaceID) (*Store, error) {
	return one(ctx, r, wsp, func(q *identitydb.Queries) ([]Store, error) { return q.PoolStoreGet(ctx, string(wsp)) })
}

// Link is a pool's newest connection.
type Link struct {
	Epoch int64
	Run   string // the process of the pool that made it
	Since time.Time
}

// Holds returns the newest connection of the active pool that holds this store of the workspace, nil if none does.
func (r *Records) Holds(ctx context.Context, wsp core.WorkspaceID, broker core.BrokerID) (*Link, error) {
	a, err := one(ctx, r, wsp, func(q *identitydb.Queries) ([]identitydb.PoolStoreAdmissionRow, error) {
		return q.PoolStoreAdmission(ctx, string(wsp))
	})
	if err != nil || a == nil || a.State != StoreActive || a.PoolStatus != Active || a.BrokerID == nil || *a.BrokerID != string(broker) {
		return nil, err
	}
	l := &Link{Epoch: a.Epoch, Run: a.Run}
	if a.ConnectedAt != nil {
		l.Since = *a.ConnectedAt
	}
	return l, nil
}

// Want asks a pool for the workspace's store, and returns what there is of it then. app is what the workspace's own side names as
// the app that runs it, or empty. The first store stays the workspace's until nothing is left of it, or its pool is revoked. Then
// this asks for another one, and the old one stays out for good.
func (r *Records) Want(ctx context.Context, wsp core.WorkspaceID, pool core.BrokerID, app string, now time.Time) (st Store, err error) {
	err = internalUnless(r.db.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		managed, err := q.GetManagedStanding(ctx, string(wsp))
		if err != nil {
			return err
		}
		if managed.AppID != app {
			return core.CheckUnavailable(errors.New("brokerpools: the two sides name different apps"))
		}
		pools, err := q.PoolGet(ctx, string(pool))
		if err != nil {
			return err
		}
		if len(pools) != 1 || pools[0].Status != Active {
			return kelso.New(problem.NotFound, "an active broker pool")
		}
		have, err := q.PoolStoreLock(ctx, string(wsp))
		if err != nil {
			return err
		}
		if len(have) == 1 {
			if next, err := replaceable(ctx, q, have[0], app); err != nil {
				return err
			} else if next {
				if err := q.PoolStoreKeepFormer(ctx, now, string(wsp)); err != nil {
					return err
				}
				if err := q.PoolStoreForget(ctx, string(wsp)); err != nil {
					return err
				}
			}
		}
		if err := q.PoolStoreWant(ctx, string(wsp), string(pool), app, now); err != nil {
			return err
		}
		if have, err = q.PoolStoreGet(ctx, string(wsp)); err != nil {
			return err
		}
		if len(have) != 1 || have[0].PoolID != string(pool) {
			return kelso.New(problem.Conflict, "another pool holds the workspace's store")
		}
		st = have[0]
		return nil
	}))
	return st, err
}

// replaceable reports whether the workspace may get another store in place of st.
func replaceable(ctx context.Context, q *identitydb.Queries, st Store, app string) (bool, error) {
	// The store is locked first. Its pool cannot reconnect before the confirmation is copied to the former-store record.
	pools, err := q.PoolReadLock(ctx, st.PoolID)
	if err != nil {
		return false, err
	}
	switch revoked := len(pools) == 1 && pools[0].Status == Revoked; {
	case !revoked && st.State == StoreRemoving:
		return false, kelso.New(problem.Conflict, "the workspace's store is still being removed")
	case !revoked && st.State != StoreRemoved:
		return false, nil
	case st.AppID != app:
		return false, kelso.New(problem.Conflict, "the workspace's store was another app's")
	}
	return true, nil
}

// Former is a store that the workspace had before its present one.
type Former = identitydb.FormerPoolStore

// Former returns the store of this enrolment if it was the workspace's before its present one, else nil.
func (r *Records) Former(ctx context.Context, wsp core.WorkspaceID, enrolment string) (*Former, error) {
	f, err := one(ctx, r, wsp, func(q *identitydb.Queries) ([]Former, error) { return q.FormerPoolStore(ctx, enrolment, "") })
	if err != nil || f == nil || f.WorkspaceID != string(wsp) {
		return nil, err
	}
	return f, nil
}

// FormerGone notes that nothing is left of a former store. epoch is that of the connection at which its pool said it.
func (r *Records) FormerGone(ctx context.Context, wsp core.WorkspaceID, enrolment string, epoch int64, endings []poolwire.AccessEnding) error {
	return r.changeFormer(ctx, wsp, enrolment, epoch, func(q *identitydb.Queries) error {
		return q.FormerPoolStoreGone(ctx, epoch, encodeEndings(endings), enrolment)
	})
}

// FormerBack notes that a former store is there, although its pool called it gone before. epoch is as for FormerGone.
func (r *Records) FormerBack(ctx context.Context, wsp core.WorkspaceID, enrolment string, epoch int64) error {
	return r.changeFormer(ctx, wsp, enrolment, epoch, func(q *identitydb.Queries) error { return q.FormerPoolStoreBack(ctx, enrolment, epoch) })
}

func (r *Records) changeFormer(ctx context.Context, wsp core.WorkspaceID, enrolment string, epoch int64, change func(*identitydb.Queries) error) error {
	return r.db.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		stores, err := q.FormerPoolStoreLock(ctx, enrolment)
		if err != nil || len(stores) != 1 || stores[0].WorkspaceID != string(wsp) {
			return err
		}
		// As for a present store, lock the store before its pool and keep the epoch unchanged through the update.
		pools, err := q.PoolReadLock(ctx, stores[0].PoolID)
		if err != nil || len(pools) != 1 || pools[0].Status != Active || pools[0].Epoch != epoch {
			return err
		}
		return change(q)
	})
}

// FormerInPool lists the earlier stores that this pool may still have to remove.
func (r *Records) FormerInPool(ctx context.Context, pool core.BrokerID) (out []Former, err error) {
	err = r.db.WithIdentity(ctx, func(q *identitydb.Queries) (err error) {
		out, err = q.FormerPoolStoresInPool(ctx, string(pool))
		return err
	})
	return out, err
}

// Offer is what a pool offers as a workspace's store.
type Offer struct {
	Workspace  core.WorkspaceID
	Pool       core.BrokerID
	Enrolment  string
	Broker     core.BrokerID
	SealingPub []byte
}

// Bind makes the offer the workspace's store, unless it is already. accept judges the offer against the row, which is locked: two
// offers at once are judged one after the other. If it returns false, nothing is written.
func (r *Records) Bind(ctx context.Context, o Offer, now time.Time, accept func(Store) bool) error {
	err := r.db.WithIdentityFor(ctx, o.Workspace, func(q *identitydb.Queries) error {
		rows, err := q.PoolStoreLock(ctx, string(o.Workspace))
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return ErrUnknown
		}
		if !accept(rows[0]) || rows[0].State != StoreWanted {
			return nil
		}
		if pools, err := q.PoolGet(ctx, string(o.Broker)); err != nil {
			return err
		} else if len(pools) > 0 {
			return ErrTaken // a pool's key is no store's
		}
		if former, err := q.FormerPoolStore(ctx, o.Enrolment, string(o.Broker)); err != nil {
			return err
		} else if len(former) > 0 {
			return ErrTaken
		}
		if err := q.PoolStoreBind(ctx, identitydb.PoolStoreBindParams{WorkspaceID: string(o.Workspace), EnrolmentID: o.Enrolment,
			BrokerID: string(o.Broker), SealingPub: o.SealingPub, Now: now}); err != nil {
			return err
		}
		if err := q.FinishCreatingNow(ctx, now, string(o.Workspace)); err != nil {
			return err
		}
		return audited(ctx, q, o.Workspace, core.AuditSystem, EventStore, now, map[string]any{"broker": string(o.Broker), "pool": string(o.Pool)})
	})
	if store.IsUniqueViolation(err) { // it is another workspace's store
		return ErrTaken
	}
	return err
}

// Remove orders a managed workspace's store removed for good, and returns it. The store of an ordinary workspace is its host's to
// remove. A removed one is ordered away again if its pool hasn't called it gone at its present connection. fields go into the entry
// of the first order.
func (r *Records) Remove(ctx context.Context, wsp core.WorkspaceID, now time.Time, fields map[string]any) (st Store, err error) {
	err = r.db.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		rows, err := q.PoolStoreLock(ctx, string(wsp))
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return ErrUnknown
		}
		if st = rows[0]; st.AppID == "" {
			return kelso.New(problem.InvalidInput, "an ordinary workspace's store is removed on its host")
		}
		switch st.State {
		case StoreWanted: // the pool holds nothing that counts
			return q.PoolStoreState(ctx, StoreRemoved, now, string(wsp))
		case StoreActive:
			if err := q.PoolStoreState(ctx, StoreRemoving, now, string(wsp)); err != nil {
				return err
			}
			f := map[string]any{"broker": *st.BrokerID, "pool": st.PoolID}
			maps.Copy(f, fields)
			return audited(ctx, q, wsp, core.AuditSystem, EventRemoval, now, f)
		case StoreRemoved:
			if at, err := ended(ctx, q, st); err != nil || at != nil {
				return err
			}
			return q.PoolStoreRemoveAgain(ctx, now, string(wsp))
		}
		return nil
	})
	return st, internalUnless(err)
}

// Ended returns when the keys of the workspace's present store went, nil while that isn't known.
func (r *Records) Ended(ctx context.Context, wsp core.WorkspaceID) (at *time.Time, err error) {
	err = r.db.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		rows, err := q.PoolStoreGet(ctx, string(wsp))
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return ErrUnknown
		}
		at, err = ended(ctx, q, rows[0])
		return err
	})
	return at, internalUnless(err)
}

// EndedAll waits for present and former stores: a deletion needs every confirmation or explicit settlement.
func (r *Records) EndedAll(ctx context.Context, wsp core.WorkspaceID) (at *time.Time, err error) {
	err = r.db.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		rows, err := q.PoolStoreGet(ctx, string(wsp))
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return ErrUnknown
		}
		at, err = ended(ctx, q, rows[0])
		if err != nil || at == nil {
			return err
		}
		former, err := q.FormerPoolStores(ctx, string(wsp))
		if err != nil {
			return err
		}
		for _, f := range former {
			if f.AppID == "" {
				continue
			}
			pools, err := q.PoolGet(ctx, f.PoolID)
			if err != nil {
				return err
			}
			since := f.SettledAt
			if f.State == StoreRemoved && f.GoneEpoch != nil && len(pools) == 1 && *f.GoneEpoch == pools[0].Epoch {
				since = f.GoneAt
			}
			if since == nil {
				at = nil
				return nil
			}
			if since.After(*at) {
				at = since
			}
		}
		return nil
	})
	return at, internalUnless(err)
}

func ended(ctx context.Context, q *identitydb.Queries, st Store) (*time.Time, error) {
	switch {
	case st.State != StoreRemoved:
		return nil, nil //nolint:nilnil // not yet
	case st.EnrolmentID == nil: // there never was one
		return &st.ChangedAt, nil
	case st.SettledAt != nil:
		return st.SettledAt, nil
	case st.GoneEpoch == nil:
		return nil, nil //nolint:nilnil // from before the epoch was kept
	}
	pools, err := q.PoolGet(ctx, st.PoolID)
	if err != nil || len(pools) != 1 || pools[0].Epoch != *st.GoneEpoch {
		return nil, err
	}
	return st.GoneAt, nil
}

// Missing notes that the pool doesn't have the store that it is ordered to remove, if is says that it is the one meant. epoch is that
// of the connection at which the pool said it.
func (r *Records) Missing(ctx context.Context, wsp core.WorkspaceID, epoch int64, now time.Time, is func(Store) bool) error {
	_, err := r.ifStill(ctx, wsp, is, func(q *identitydb.Queries, _ Store) error { return q.PoolStoreMissing(ctx, epoch, now, string(wsp)) })
	return err
}

// CameBack notes that a store that was ordered removed is there, whatever its pool or the operator said of it before, if is says that
// it is the one meant. epoch is that of the connection at which the pool named it: a newer one has its own word. It returns whether
// it noted that.
func (r *Records) CameBack(ctx context.Context, wsp core.WorkspaceID, epoch int64, now time.Time, is func(Store) bool) (bool, error) {
	late := false
	still, err := r.ifStill(ctx, wsp, is, func(q *identitydb.Queries, st Store) error {
		pools, err := q.PoolGet(ctx, st.PoolID)
		if err != nil {
			return err
		}
		if late = len(pools) != 1 || pools[0].Epoch > epoch; late {
			return nil
		}
		return q.PoolStoreRemoveAgain(ctx, now, string(wsp))
	})
	return still && !late, err
}

// ifStill changes the workspace's store under the lock on its row, if is says that it is the one meant: a frame of the pool may be
// older than the store.
func (r *Records) ifStill(ctx context.Context, wsp core.WorkspaceID, is func(Store) bool, change func(*identitydb.Queries, Store) error) (still bool, err error) {
	err = r.db.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		rows, err := q.PoolStoreLock(ctx, string(wsp))
		if err != nil || len(rows) != 1 || !is(rows[0]) {
			return err
		}
		still = true
		return change(q, rows[0])
	})
	return still && err == nil, err
}

// missing reports whether the pool, whose epoch is given, says at its present connection that it doesn't have the store.
func missing(st Store, epoch int64) bool { return st.MissingEpoch != nil && *st.MissingEpoch == epoch }

// Waiting is a store that its pool still has to make or remove.
type Waiting = identitydb.PoolStoresWaitingRow

// Waiting returns those stores, the one that waits the longest first. MissingAt is set only where it counts.
func (r *Records) Waiting(ctx context.Context) (out []Waiting, err error) {
	err = r.db.WithIdentity(ctx, func(q *identitydb.Queries) (err error) { out, err = q.PoolStoresWaiting(ctx); return err })
	for i := range out {
		if st := &out[i].PoolStore; !missing(*st, out[i].PoolEpoch) {
			st.MissingAt = nil
		}
	}
	if err == nil {
		err = r.db.WithIdentity(ctx, func(q *identitydb.Queries) error {
			former, err := q.FormerPoolStoresWaiting(ctx)
			if err != nil {
				return err
			}
			for _, f := range former {
				x := f.FormerPoolStore
				out = append(out, Waiting{PoolStore: Store{WorkspaceID: x.WorkspaceID, PoolID: x.PoolID, AppID: x.AppID,
					State: StoreRemoving, EnrolmentID: &x.EnrolmentID, BrokerID: &x.BrokerID, CreatedAt: x.ReplacedAt, ChangedAt: x.ReplacedAt},
					PoolStatus: f.PoolStatus, PoolEpoch: f.PoolEpoch})
			}
			return nil
		})
	}
	return out, internalUnless(err)
}

// Settle takes a store for gone on the operator's word, when its pool can't give its own: it is revoked, or doesn't have the store.
func (r *Records) Settle(ctx context.Context, wsp core.WorkspaceID, now time.Time) error {
	return internalUnless(r.db.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		rows, err := q.PoolStoreLock(ctx, string(wsp))
		if err != nil {
			return err
		}
		former, err := q.FormerPoolStoresLock(ctx, string(wsp))
		if err != nil {
			return err
		}
		settled := false
		if len(rows) == 1 && rows[0].State == StoreRemoving {
			st := rows[0]
			pools, err := q.PoolReadLock(ctx, st.PoolID)
			if err != nil {
				return err
			}
			reason := "pool_does_not_have_it"
			if len(pools) == 1 && pools[0].Status == Revoked {
				reason = "pool_revoked"
			} else if len(pools) != 1 || !missing(st, pools[0].Epoch) {
				return kelso.New(problem.InvalidInput, "its pool hasn't said, since it connected last, that it doesn't have the store; the pool has to remove it")
			}
			if err := q.PoolStoreSettle(ctx, now, string(wsp)); err != nil {
				return err
			}
			if err := audited(ctx, q, wsp, core.AuditAdmin, EventSettled, now, map[string]any{"broker": *st.BrokerID, "pool": st.PoolID,
				"reason": reason, "via": "host"}); err != nil {
				return err
			}
			settled = true
		}
		for _, f := range former {
			if f.AppID == "" || f.SettledAt != nil {
				continue
			}
			pools, err := q.PoolReadLock(ctx, f.PoolID)
			if err != nil {
				return err
			}
			if len(pools) == 1 && f.State == StoreRemoved && f.GoneAt != nil && f.GoneEpoch != nil && *f.GoneEpoch == pools[0].Epoch {
				continue
			}
			if len(pools) != 1 || pools[0].Status != Revoked {
				return kelso.New(problem.InvalidInput, "a former store's pool has to remove it, or be revoked before its store can be settled")
			}
			if err := q.FormerPoolStoreSettle(ctx, now, f.EnrolmentID); err != nil {
				return err
			}
			if err := audited(ctx, q, wsp, core.AuditAdmin, EventSettled, now, map[string]any{"broker": f.BrokerID, "pool": f.PoolID,
				"enrolment": f.EnrolmentID, "reason": "pool_revoked", "via": "host"}); err != nil {
				return err
			}
			settled = true
		}
		if !settled {
			return kelso.New(problem.NotFound, "the workspace has no store that is being removed")
		}
		return nil
	}))
}

// Gone notes that nothing is left of the workspace's store, if is says that it is the one meant. It returns what is said. epoch is that
// of the connection at which the pool said it.
func (r *Records) Gone(ctx context.Context, wsp core.WorkspaceID, epoch int64, now time.Time, is func(Store) bool, endings []poolwire.AccessEnding) (bool, error) {
	return r.ifStill(ctx, wsp, is, func(q *identitydb.Queries, _ Store) error {
		return q.PoolStoreGone(ctx, encodeEndings(endings), epoch, now, string(wsp))
	})
}

// WorkspaceDeletion permits service ending only once the workspace's deletion cannot be restored.
func (r *Records) WorkspaceDeletion(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
	final := false
	err := r.db.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		row, err := q.GetWorkspaceRemoval(ctx, string(wsp))
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		final = row.State != "open" && row.FinalAt != nil
		return nil
	})
	return final, err
}

func encodeEndings(items []poolwire.AccessEnding) json.RawMessage {
	if items == nil {
		return nil
	}
	b, _ := json.Marshal(items)
	return b
}

// WorkspaceForBroker locates a pool store by the public broker id in an OAuth state. The workspace must still verify
// the complete state and the connection. A removed store provides no callback authority.
func (r *Records) WorkspaceForBroker(ctx context.Context, brk core.BrokerID) (wsp core.WorkspaceID, err error) {
	err = r.db.WithIdentity(ctx, func(q *identitydb.Queries) error {
		broker := string(brk)
		s, e := q.PoolStoreWorkspace(ctx, &broker)
		wsp = core.WorkspaceID(s)
		return e
	})
	if store.IsNotFound(err) {
		err = ErrUnknown
	}
	return
}
