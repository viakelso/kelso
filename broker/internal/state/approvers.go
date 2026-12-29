package state

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// Pinned approvers (26 Pinned approvers): the owners' passkeys whose assertions the broker accepts as an owner
// confirmation of a connection on a configured host. They are pinned at join and changed only by the local
// operator (`kelso-broker approvers pin|clear`), never over the tunnel: the gateway's Welcome only offers a set.

// metaApprovers is the store meta key of the pinned approver set (dCBOR approver-set).
const metaApprovers = "approvers"

// Approvers returns the pinned approver set; an empty set (version 1, no approvers) when none is pinned.
func (s *State) Approvers() (brokerlocal.ApproverSet, error) {
	var b []byte
	if err := s.st.View(func(tx *store.Tx) error { b = tx.Meta(metaApprovers); return nil }); err != nil {
		return brokerlocal.ApproverSet{}, err
	}
	return decodePins(b)
}

func decodePins(b []byte) (brokerlocal.ApproverSet, error) {
	if len(b) == 0 {
		return brokerlocal.ApproverSet{V: brokerlocal.Version}, nil
	}
	a, err := brokerlocal.DecodeApproverSet(b)
	if err != nil {
		return brokerlocal.ApproverSet{}, refuse(brokerlocal.CodeInvalidObject, "stored approver set")
	}
	return a, nil
}

// PinApprovers replaces the pinned approver set as the local operator: at join, or `kelso-broker approvers pin`
// (an offer) and `approvers clear` (an empty set). The set is validated, keys included. It reports whether the pins
// changed; a change is logged as kind "settings", id "approvers", with the SHA-256 of the old and new encodings.
func (s *State) PinApprovers(set brokerlocal.ApproverSet) (bool, error) {
	set.V = brokerlocal.Version
	if len(set.Approvers) == 0 {
		set = brokerlocal.ApproverSet{V: brokerlocal.Version}
	}
	next, err := brokerlocal.MarshalApproverSet(set)
	if err != nil {
		return false, refuse(brokerlocal.CodeInvalidObject, "approver set")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	err = s.update(func(tx *store.Tx) error {
		old := tx.Meta(metaApprovers)
		if len(old) == 0 {
			old, _ = brokerlocal.Marshal(brokerlocal.ApproverSet{V: brokerlocal.Version})
		}
		if bytes.Equal(old, next) {
			return nil
		}
		changed = true
		if err := tx.PutMeta(metaApprovers, next); err != nil {
			return err
		}
		pd, nd := sha256.Sum256(old), sha256.Sum256(next)
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
			ID: brokerlocal.ApproversID, PrevDigest: pd[:], NewDigest: nd[:], Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	return changed, err
}

// SetApproverOffer keeps the gateway's current approver set (Welcome.approvers) for the local operator to pin. It
// is never pinned by itself. An offer that doesn't decode is dropped.
func (s *State) SetApproverOffer(b []byte) {
	var offer *brokerlocal.ApproverSet
	if len(b) > 0 {
		if a, err := brokerlocal.DecodeApproverSet(b); err == nil {
			offer = &a
		}
	}
	s.mu.Lock()
	s.offer = offer
	s.mu.Unlock()
}

// SetApproverAnswer keeps the gateway's answer to an ApproversRequest as the offer. Unlike Welcome's, an empty answer
// is an offer of none (no owner has a passkey now); an answer that doesn't decode drops the offer and is an error.
func (s *State) SetApproverAnswer(b []byte) error {
	offer := &brokerlocal.ApproverSet{}
	var err error
	if len(b) > 0 {
		var a brokerlocal.ApproverSet
		if a, err = brokerlocal.DecodeApproverSet(b); err == nil {
			offer = &a
		} else {
			offer, err = nil, fmt.Errorf("the gateway's owner passkeys: %w", err)
		}
	}
	s.mu.Lock()
	s.offer = offer
	s.mu.Unlock()
	return err
}

// ApproverOffer returns the gateway's current offer, if its session sent one.
func (s *State) ApproverOffer() (brokerlocal.ApproverSet, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offer == nil {
		return brokerlocal.ApproverSet{}, false
	}
	return *s.offer, true
}

// approverCreds lists the pinned credential ids, sorted, for StateReport.approver_creds.
func (s *State) approverCreds() [][]byte {
	a, err := s.Approvers()
	if err != nil {
		return nil
	}
	out := make([][]byte, 0, len(a.Approvers))
	for _, ap := range a.Approvers {
		out = append(out, slices.Clone(ap.Cred))
	}
	slices.SortFunc(out, bytes.Compare)
	return out
}
