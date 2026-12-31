package state

import (
	"bytes"
	"crypto/sha256"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// metaHostList is the store meta key of the host's list (dCBOR host-list).
const metaHostList = "host_list"

// HostList returns the host's list, an empty one when none is set.
func (s *State) HostList() (brokerlocal.HostList, error) {
	var b []byte
	if err := s.st.View(func(tx *store.Tx) error { b = tx.Meta(metaHostList); return nil }); err != nil {
		return brokerlocal.HostList{}, refuse(grant.RefusalStoreUnavailable, "")
	}
	if len(b) == 0 {
		return brokerlocal.HostList{V: brokerlocal.Version}, nil
	}
	l, err := brokerlocal.DecodeHostList(b)
	if err != nil {
		return brokerlocal.HostList{}, refuse(grant.RefusalStoreUnavailable, "stored host list")
	}
	return l, nil
}

// SetHostList replaces the host's list as the local operator (`kelso-broker host-list apply`). It reports whether the list
// changed; a change is logged as kind "settings", id "host-list". A credential's consents stay as they are: they name a
// product, not its apps.
func (s *State) SetHostList(l brokerlocal.HostList) (bool, error) {
	l.V = brokerlocal.Version
	next, err := brokerlocal.MarshalHostList(l)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	err = s.update(func(tx *store.Tx) error {
		old := tx.Meta(metaHostList)
		if len(old) == 0 {
			if old, err = brokerlocal.MarshalHostList(brokerlocal.HostList{V: brokerlocal.Version}); err != nil {
				return err
			}
		}
		if bytes.Equal(old, next) {
			return nil
		}
		changed = true
		if err := tx.PutMeta(metaHostList, next); err != nil {
			return err
		}
		pd, nd := sha256.Sum256(old), sha256.Sum256(next)
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
			ID: brokerlocal.HostListID, PrevDigest: pd[:], NewDigest: nd[:], Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	return changed, err
}
