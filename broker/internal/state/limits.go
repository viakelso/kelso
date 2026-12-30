package state

import (
	"bytes"
	"context"
	"maps"
	"slices"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// This file applies the limits that belong to an account, in a broker pool (37 The account keeps its limit). Destroying a
// connection doesn't free its account from them, so the account can be connected again, but never with more access.

// accountKeys returns the names of the account that rec is pinned to. It may ask the key backend, once per account.
func (s *State) accountKeys(ctx context.Context, rec brokerlocal.ConnectionRecord) (store.AccountKeys, error) {
	instance, err := s.accountInstance(rec)
	if err != nil {
		return store.AccountKeys{}, err
	}
	k, err := s.limits.Account(ctx, s.workspace, rec.Connector, instance, rec.Account)
	if err != nil {
		return store.AccountKeys{}, refuse(grant.RefusalStoreUnavailable, "account limits")
	}
	return k, nil
}

// limited returns c within limit, and whether that is less than c. A ceiling already within it stays as it is written.
func limited(c, limit brokerlocal.Ceiling) (brokerlocal.Ceiling, bool, error) {
	if within, _ := brokerlocal.CeilingNarrowing(limit, c); within {
		return c, false, nil
	}
	out, err := brokerlocal.ClipCeiling(c, limit)
	return out, true, err
}

// effective returns rec as it may be used: with its ceiling within the limits of its account. Every execution asks for the
// record anew, so a new limit binds a connection that already works. The result is never stored or reported as the
// record. A disabled record is returned as it is: nothing runs on it, and destroying its credential mustn't depend on
// the limits being readable.
func (s *State) effective(tx *store.Tx, rec brokerlocal.ConnectionRecord) (brokerlocal.ConnectionRecord, error) {
	if !s.st.Managed() || rec.Account == "" || rec.Status != brokerlocal.StatusActive {
		return rec, nil
	}
	k, err := s.accountKeys(context.Background(), rec)
	if err != nil {
		return rec, err
	}
	var limits []brokerlocal.Ceiling
	if l, ok, err := tx.Limit(k); err != nil {
		return rec, err
	} else if ok {
		limits = append(limits, l.Ceiling)
	}
	if c, ok, err := s.limits.Host(k); err != nil {
		return rec, err
	} else if ok {
		limits = append(limits, c)
	}
	for _, l := range limits {
		c, _, err := limited(rec.Ceiling, l)
		if err != nil { // no root principal in common, which no ceiling can say
			rec.Status = brokerlocal.StatusDisabled
			return rec, nil //nolint:nilerr // the record allows nothing
		}
		rec.Ceiling = c
	}
	return rec, nil
}

// inUse reports whether a connection holds a credential of its account. The OAuth app's slot names none.
func inUse(tx *store.Tx, con string) bool {
	for _, c := range tx.Credentials(con) {
		if c.Slot != brokerlocal.SlotApp {
			return true
		}
	}
	return false
}

// withoutOwner returns a ceiling of rec without the binding to its owner, for the account's limit or lock. A personal
// connection is bound to its owner whatever its ceiling says (ceiling.Check). In the account's limit the binding would
// keep everybody else in the workspace out of the account, also after the owner disconnected it.
func withoutOwner(rec brokerlocal.ConnectionRecord, c brokerlocal.Ceiling) brokerlocal.Ceiling {
	if boundToOwner(rec, c) {
		c.RootPrincipals = nil
	}
	return c
}

func boundToOwner(rec brokerlocal.ConnectionRecord, c brokerlocal.Ceiling) bool {
	return rec.Scope == brokerlocal.ScopePersonal && len(c.RootPrincipals) == 1 && c.RootPrincipals[0] == rec.Owner
}

// joinLocks returns the lock that promises what both do.
func joinLocks(a, b brokerlocal.Lock) (brokerlocal.Lock, error) {
	max, _, err := limited(a.Max, b.Max)
	if err != nil {
		return a, refuse(brokerlocal.CodeCeilingLocked, "the locks on the account have no root principal in common")
	}
	return brokerlocal.Lock{Max: max, Full: a.Full || b.Full}, nil
}

// accountLock returns what all locks of an account say together, or nil without one.
func accountLock(l store.AccountLimit) (*brokerlocal.Lock, error) {
	var all *brokerlocal.Lock
	for _, id := range slices.Sorted(maps.Keys(l.Locks)) {
		lock := l.Locks[id]
		if all != nil {
			var err error
			if lock, err = joinLocks(*all, lock); err != nil {
				return nil, err
			}
		}
		all = &lock
	}
	return all, nil
}

// addLock adds lock to what the account is locked to by rec, and never takes anything away.
func addLock(l *store.AccountLimit, rec brokerlocal.ConnectionRecord, lock brokerlocal.Lock) error {
	lock.Max = withoutOwner(rec, lock.Max)
	if had, ok := l.Locks[rec.ID]; ok {
		var err error
		if lock, err = joinLocks(had, lock); err != nil {
			return err
		}
	} else if len(l.Locks) >= brokerlocal.MaxLocks {
		return refuse(brokerlocal.CodeInvalidObject, "too many locks on the account")
	}
	if l.Locks == nil {
		l.Locks = map[string]brokerlocal.Lock{}
	}
	l.Locks[rec.ID] = lock
	_, err := accountLock(*l)
	return err
}

// activate puts a connection under its account's limit, in the transaction that stores its credential: the record gets a
// ceiling within it and the account's lock, and the limit follows a narrower record. It returns the record to store.
func (s *State) activate(tx *store.Tx, rec brokerlocal.ConnectionRecord, source string, k store.AccountKeys) (brokerlocal.ConnectionRecord, error) {
	lim, ok, err := tx.Limit(k)
	if err != nil {
		return rec, err
	}
	const others = "the broker host limited the account to other people"
	mine := withoutOwner(rec, rec.Ceiling)
	if !ok {
		lim.Ceiling = mine
	} else {
		if rec.Ceiling, _, err = limited(rec.Ceiling, lim.Ceiling); err != nil {
			return rec, refuse(brokerlocal.CodeCeilingLocked, others)
		}
		if lim.Ceiling, _, err = limited(lim.Ceiling, mine); err != nil {
			return rec, refuse(brokerlocal.CodeCeilingLocked, others)
		}
	}
	m, err := managementIn(tx)
	if err != nil {
		return rec, err
	}
	present, err := accountLock(lim)
	if err != nil {
		return rec, err
	}
	if present != nil && present.Full && source == SourceTunnel {
		return rec, refuse(brokerlocal.CodeCeilingLocked, "the account is locked on the broker host: its credential is set there")
	}
	own, locked := m.Lock(rec.ID)
	if locked {
		if err := addLock(&lim, rec, own); err != nil {
			return rec, err
		}
	}
	if present != nil {
		copied := *present
		if locked {
			if copied, err = joinLocks(own, *present); err != nil {
				return rec, err
			}
		}
		if err := addLock(&lim, rec, copied); err != nil {
			return rec, err
		}
		m.Locks[rec.ID] = copied
		b, err := brokerlocal.MarshalManagement(m)
		if err != nil {
			return rec, refuse(brokerlocal.CodeInvalidObject, "management")
		}
		if err := tx.PutMeta(metaManagement, b); err != nil {
			return rec, err
		}
	}
	return rec, tx.PutLimit(k, lim)
}

// hostChangedCeiling makes the account's limit follow the host's own change of a connection's ceiling, which is the only
// way it widens. Only what the host named follows: the record can say more than the account may do, since a limit can
// have been narrowed through another connection. A lock of the account holds here too, as one of the connection does.
func (s *State) hostChangedCeiling(tx *store.Tx, rec brokerlocal.ConnectionRecord, onlyFileHosts bool) error {
	return s.changeLimit(tx, rec, func(l *store.AccountLimit) error {
		if onlyFileHosts {
			l.Ceiling.FileHosts = rec.Ceiling.FileHosts
		} else {
			people := l.Ceiling.RootPrincipals
			l.Ceiling = rec.Ceiling
			if boundToOwner(rec, rec.Ceiling) { // it says nothing about the people the host chose for the account
				l.Ceiling.RootPrincipals = people
			}
		}
		lock, err := accountLock(*l)
		if err != nil {
			return err
		}
		if lock != nil {
			if ok, why := brokerlocal.WithinLock(*lock, l.Ceiling); !ok {
				return refuse(brokerlocal.CodeCeilingLocked, why+": the account is locked, by this connection or another one of the account: "+
					"kelso-broker lock clear "+rec.ID+" --account first")
			}
		}
		return nil
	})
}

// ceilingNarrowed narrows the account's limit with a connection the gateway narrowed.
func (s *State) ceilingNarrowed(tx *store.Tx, rec brokerlocal.ConnectionRecord) error {
	return s.changeLimit(tx, rec, func(l *store.AccountLimit) (err error) {
		if l.Ceiling, _, err = limited(l.Ceiling, withoutOwner(rec, rec.Ceiling)); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "no root principal in common with the account's limit")
		}
		return nil
	})
}

// lockAccount locks rec's account with a lock the host set on rec, whether or not rec has a credential.
func (s *State) lockAccount(tx *store.Tx, rec brokerlocal.ConnectionRecord, lock brokerlocal.Lock) error {
	if !s.st.Managed() || rec.Account == "" {
		return nil
	}
	k, err := s.accountKeys(context.Background(), rec)
	if err != nil {
		return err
	}
	lim, ok, err := tx.Limit(k)
	if err != nil {
		return err
	}
	if !ok {
		lim.Ceiling = withoutOwner(rec, rec.Ceiling)
	}
	if err := addLock(&lim, rec, lock); err != nil {
		return err
	}
	if lim.Ceiling, _, err = limited(lim.Ceiling, lim.Locks[rec.ID].Max); err != nil {
		return refuse(brokerlocal.CodeCeilingLocked, "no root principal in common with the account's limit")
	}
	return tx.PutLimit(k, lim)
}

// unlockAccount takes away what rec's lock added to its account's, and reports whether there was anything.
func (s *State) unlockAccount(tx *store.Tx, rec brokerlocal.ConnectionRecord) (bool, error) {
	if !s.st.Managed() || rec.Account == "" {
		return false, nil
	}
	k, err := s.accountKeys(context.Background(), rec)
	if err != nil {
		return false, err
	}
	lim, _, err := tx.Limit(k)
	if err != nil {
		return false, err
	}
	if _, ok := lim.Locks[rec.ID]; !ok {
		return false, nil
	}
	delete(lim.Locks, rec.ID)
	return true, tx.PutLimit(k, lim)
}

// AccountLock is what the host locked an account to.
type AccountLock struct {
	Lock        brokerlocal.Lock // all locks together
	Connections []string         // those of the account that it was set on
	Gone        []string         // those it was set on that were deleted, or moved to another account
}

// AccountLocks lists the locked accounts of a pool's store. An account is told by its connections alone: the store
// doesn't name one whose connections are deleted.
func (s *State) AccountLocks() ([]AccountLock, error) {
	if !s.st.Managed() {
		return nil, nil
	}
	var out []AccountLock
	err := s.st.View(func(tx *store.Tx) error {
		return tx.EachLimit(func(name []byte, lim store.AccountLimit, err error) error {
			if err != nil || len(lim.Locks) == 0 {
				return err
			}
			l, err := s.describeLock(tx, name, lim)
			out = append(out, l)
			return err
		})
	})
	return out, err
}

// AccountLockOf returns the lock of a connection's account, wherever it was set.
func (s *State) AccountLockOf(con string) (l AccountLock, ok bool, err error) {
	if !s.st.Managed() {
		return l, false, nil
	}
	err = s.st.View(func(tx *store.Tx) error {
		rec, has, err := tx.Record(con)
		if err != nil || !has || rec.Account == "" {
			return err
		}
		k, err := s.accountKeys(context.Background(), rec)
		if err != nil {
			return err
		}
		lim, _, err := tx.Limit(k)
		if err != nil || len(lim.Locks) == 0 {
			return err
		}
		ok = true
		l, err = s.describeLock(tx, k.Workspace[0], lim)
		return err
	})
	return l, ok, err
}

func (s *State) describeLock(tx *store.Tx, name []byte, lim store.AccountLimit) (AccountLock, error) {
	all, err := accountLock(lim)
	if err != nil {
		return AccountLock{}, err
	}
	out := AccountLock{Lock: *all}
	for _, id := range slices.Sorted(maps.Keys(lim.Locks)) {
		here, err := s.pinnedTo(tx, id, name)
		if err != nil {
			return AccountLock{}, err
		}
		if here {
			out.Connections = append(out.Connections, id)
		} else {
			out.Gone = append(out.Gone, id)
		}
	}
	return out, nil
}

// pinnedTo reports whether connection con exists and is pinned to the account with this name in the store.
func (s *State) pinnedTo(tx *store.Tx, con string, name []byte) (bool, error) {
	rec, ok, err := tx.Record(con)
	if err != nil || !ok || rec.Account == "" {
		return false, err
	}
	k, err := s.accountKeys(context.Background(), rec)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(k.Workspace, func(n []byte) bool { return bytes.Equal(n, name) }), nil
}

// ClearAccountLock ends the whole lock of an account as the local operator: what every connection added to it, deleted
// ones included. con is any connection it was set on, or one of the account. It reports whether there was a lock.
func (s *State) ClearAccountLock(con string) (bool, error) {
	if !s.st.Managed() {
		return false, refuse(brokerlocal.CodeInvalidObject, "accounts have locks of their own only in a broker pool")
	}
	cleared := false
	_, err := s.changeManagement(func(tx *store.Tx, m *brokerlocal.Management) error {
		named := map[string]store.AccountLimit{}
		if err := tx.EachLimit(func(name []byte, lim store.AccountLimit, err error) error {
			if err != nil || len(lim.Locks) == 0 {
				return nil //nolint:nilerr // a damaged limit allows nothing, and mustn't keep another account locked
			}
			_, set := lim.Locks[con]
			if !set {
				if set, err = s.pinnedTo(tx, con, name); err != nil {
					return err
				}
			}
			if set {
				named[string(name)] = lim
			}
			return nil
		}); err != nil {
			return err
		}
		for name, lim := range named {
			for id := range lim.Locks {
				here, err := s.pinnedTo(tx, id, []byte(name))
				if err != nil {
					return err
				}
				if here {
					delete(m.Locks, id)
				}
			}
			lim.Locks = nil
			if err := tx.PutLimitNamed([]byte(name), lim); err != nil {
				return err
			}
			cleared = true
		}
		if !cleared {
			return nil
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindConnection, ID: con,
			Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	return cleared && err == nil, err
}

// lockOutlives refuses to clear the lock of a deleted connection by its id alone: it belongs to the account.
func (s *State) lockOutlives(tx *store.Tx, con string) error {
	if !s.st.Managed() {
		return nil
	}
	return tx.EachLimit(func(_ []byte, lim store.AccountLimit, err error) error {
		if _, ok := lim.Locks[con]; err == nil && ok {
			return refuse(brokerlocal.CodeCeilingLocked, "the connection was deleted, and its lock stays with the account: "+
				"kelso-broker lock clear "+con+" --account ends all locks of that account")
		}
		return nil
	})
}

// changeLimit changes the limit of rec's account in this workspace. A connection that lost the account to another one has
// no say.
func (s *State) changeLimit(tx *store.Tx, rec brokerlocal.ConnectionRecord, change func(l *store.AccountLimit) error) error {
	if !s.st.Managed() || rec.Account == "" {
		return nil
	}
	k, err := s.accountKeys(context.Background(), rec)
	if err != nil {
		return err
	}
	instance, err := s.accountInstance(rec)
	if err != nil {
		return err
	}
	if !inUse(tx, rec.ID) {
		for _, h := range tx.AccountHoldersAt(rec.Connector, instance, rec.Account) {
			if h != rec.ID && inUse(tx, h) {
				return nil
			}
		}
	}
	lim, ok, err := tx.Limit(k)
	if err != nil {
		return err
	}
	if !ok {
		lim.Ceiling = withoutOwner(rec, rec.Ceiling)
	}
	if err := change(&lim); err != nil {
		return err
	}
	return tx.PutLimit(k, lim)
}
