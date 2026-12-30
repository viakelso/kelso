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

// activate puts a connection under its account's limit, in the transaction that stores its credential: the record gets a
// ceiling within it and the account's lock, and the limit follows a narrower record. It returns the record to store.
func (s *State) activate(tx *store.Tx, rec brokerlocal.ConnectionRecord, source string, k store.AccountKeys) (brokerlocal.ConnectionRecord, error) {
	lim, ok, err := tx.Limit(k)
	if err != nil {
		return rec, err
	}
	if ok {
		if rec.Ceiling, _, err = limited(rec.Ceiling, lim.Ceiling); err != nil {
			return rec, refuse(brokerlocal.CodeAccountPinnedElsewhere, "the account is limited to other people")
		}
	}
	lim.Ceiling = rec.Ceiling
	m, err := managementIn(tx)
	if err != nil {
		return rec, err
	}
	own, locked := m.Lock(rec.ID)
	switch {
	case lim.Lock == nil && locked:
		lim.Lock = &own
	case lim.Lock != nil:
		if lim.Lock.Full && source == SourceTunnel {
			return rec, refuse(brokerlocal.CodeCeilingLocked, "the account is locked on the broker host: its credential is set there")
		}
		if locked {
			if lim.Lock.Max, _, err = limited(own.Max, lim.Lock.Max); err != nil {
				return rec, refuse(brokerlocal.CodeCeilingLocked, "the locks of the account and the connection have no root principal in common")
			}
			lim.Lock.Full = lim.Lock.Full || own.Full
		}
		m.Locks[rec.ID] = *lim.Lock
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
			l.Ceiling = rec.Ceiling
		}
		if l.Lock != nil {
			if ok, why := brokerlocal.WithinLock(*l.Lock, l.Ceiling); !ok {
				return refuse(brokerlocal.CodeCeilingLocked, why+": the account is locked: kelso-broker lock clear "+rec.ID+" first")
			}
		}
		return nil
	})
}

// ceilingNarrowed narrows the account's limit with a connection the gateway narrowed.
func (s *State) ceilingNarrowed(tx *store.Tx, rec brokerlocal.ConnectionRecord) error {
	return s.changeLimit(tx, rec, func(l *store.AccountLimit) (err error) {
		if l.Ceiling, _, err = limited(l.Ceiling, rec.Ceiling); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "no root principal in common with the account's limit")
		}
		return nil
	})
}

// changeLimit changes the limit of rec's account in this workspace. A connection that lost the account to another one has
// no say.
func (s *State) changeLimit(tx *store.Tx, rec brokerlocal.ConnectionRecord, change func(*store.AccountLimit) error) error {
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
		lim.Ceiling = rec.Ceiling
	}
	if err := change(&lim); err != nil {
		return err
	}
	return tx.PutLimit(k, lim)
}
