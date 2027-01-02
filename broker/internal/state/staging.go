package state

import (
	"errors"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// StagingPolicy applies the pool's existing account limits inside a staging transaction.
// Callers serialize changes with the State just as credential commits do; it performs no probe or exchange.
func (s *State) StagingPolicy(tx *store.Tx, rec brokerlocal.ConnectionRecord, activate bool) (brokerlocal.ConnectionRecord, error) {
	if !s.st.Managed() || s.limits == nil {
		return rec, store.ErrNotManaged
	}
	effective, err := s.effective(tx, rec)
	if err != nil {
		return rec, err
	}
	if effective.Status != brokerlocal.StatusActive {
		return rec, store.ErrStageAccountLimited
	}
	keys, err := s.accountKeys(tx, rec)
	if err != nil {
		return rec, err
	}
	lim, ok, err := tx.Limit(keys)
	if err != nil {
		return rec, err
	}
	if ok {
		lock, err := accountLock(lim)
		if err != nil {
			return rec, err
		}
		if lock != nil && lock.Full {
			return rec, store.ErrStageAccountLimited
		}
	}
	management, err := managementIn(tx)
	if err != nil {
		return rec, err
	}
	if lock, ok := management.Lock(rec.ID); ok && lock.Full {
		return rec, store.ErrStageAccountLimited
	}
	if !activate {
		return effective, nil
	}
	if rec, err = s.withinCap(tx, rec); err != nil {
		return rec, err
	}
	next, err := s.activate(tx, rec, SourceTunnel, keys)
	if err != nil {
		var refused *ChangeError
		if errors.As(err, &refused) && refused.Code == brokerlocal.CodeCeilingLocked {
			return rec, store.ErrStageAccountLimited
		}
		return rec, err
	}
	// Execution intersects the host's limits independently on every use. The persisted connection keeps its own ceiling.
	return next, nil
}
