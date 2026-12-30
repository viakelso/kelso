package state

import (
	"context"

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
	own, locked := m.Lock(rec.ID)
	accountLock := brokerlocal.Lock{Max: withoutOwner(rec, own.Max), Full: own.Full}
	switch {
	case lim.Lock == nil && locked:
		lim.Lock = &accountLock
	case lim.Lock != nil:
		if lim.Lock.Full && source == SourceTunnel {
			return rec, refuse(brokerlocal.CodeCeilingLocked, "the account is locked on the broker host: its credential is set there")
		}
		conLock := *lim.Lock
		if locked {
			if conLock, err = joinLocks(own, *lim.Lock); err != nil {
				return rec, err
			}
			if *lim.Lock, err = joinLocks(*lim.Lock, accountLock); err != nil {
				return rec, err
			}
		}
		m.Locks[rec.ID] = conLock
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
	return s.changeLimit(tx, rec, func(l *store.AccountLimit, _ []string) error {
		if onlyFileHosts {
			l.Ceiling.FileHosts = rec.Ceiling.FileHosts
		} else {
			people := l.Ceiling.RootPrincipals
			l.Ceiling = rec.Ceiling
			if boundToOwner(rec, rec.Ceiling) { // it says nothing about the people the host chose for the account
				l.Ceiling.RootPrincipals = people
			}
		}
		if l.Lock != nil {
			if ok, why := brokerlocal.WithinLock(*l.Lock, l.Ceiling); !ok {
				return refuse(brokerlocal.CodeCeilingLocked, why+": the account is locked, by this connection or another one that uses it: "+
					"kelso-broker lock clear first")
			}
		}
		return nil
	})
}

// ceilingNarrowed narrows the account's limit with a connection the gateway narrowed.
func (s *State) ceilingNarrowed(tx *store.Tx, rec brokerlocal.ConnectionRecord) error {
	return s.changeLimit(tx, rec, func(l *store.AccountLimit, _ []string) (err error) {
		if l.Ceiling, _, err = limited(l.Ceiling, withoutOwner(rec, rec.Ceiling)); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "no root principal in common with the account's limit")
		}
		return nil
	})
}

// lockChanged makes the account's lock follow the host's change of a connection's: it is what the locks of all its
// connections say together, so a lesser lock on one, or none, doesn't undo another's.
func (s *State) lockChanged(tx *store.Tx, rec brokerlocal.ConnectionRecord, m *brokerlocal.Management) error {
	return s.changeLimit(tx, rec, func(l *store.AccountLimit, others []string) error {
		l.Lock = nil
		if own, ok := m.Lock(rec.ID); ok {
			max := withoutOwner(rec, own.Max)
			c, _, err := limited(l.Ceiling, max)
			if err != nil {
				return refuse(brokerlocal.CodeCeilingLocked, "no root principal in common with the account's limit")
			}
			l.Ceiling, l.Lock = c, &brokerlocal.Lock{Max: max, Full: own.Full}
		}
		for _, id := range others {
			lock, locked := m.Lock(id)
			if !locked {
				continue
			}
			o, ok, err := tx.Record(id)
			if err != nil {
				return err
			}
			if ok {
				lock.Max = withoutOwner(o, lock.Max)
			}
			if l.Lock != nil {
				if lock, err = joinLocks(*l.Lock, lock); err != nil {
					return err
				}
			}
			l.Lock = &lock
		}
		return nil
	})
}

// changeLimit changes the limit of rec's account in this workspace. A connection that lost the account to another one has
// no say. change also gets the account's other connections that have one: those with a credential, or all if rec has none
// either.
func (s *State) changeLimit(tx *store.Tx, rec brokerlocal.ConnectionRecord, change func(l *store.AccountLimit, others []string) error) error {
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
	used := inUse(tx, rec.ID)
	var others []string
	for _, h := range tx.AccountHoldersAt(rec.Connector, instance, rec.Account) {
		switch {
		case h == rec.ID:
		case inUse(tx, h):
			if !used {
				return nil
			}
			others = append(others, h)
		case !used:
			others = append(others, h)
		}
	}
	lim, ok, err := tx.Limit(k)
	if err != nil {
		return err
	}
	if !ok {
		lim.Ceiling = withoutOwner(rec, rec.Ceiling)
	}
	if err := change(&lim, others); err != nil {
		return err
	}
	return tx.PutLimit(k, lim)
}
