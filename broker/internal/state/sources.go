package state

import (
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// KindSource is the ChangeProposal kind of a source record, re-exported for readability.
const KindSource = brokerv1.ChangeProposal_SOURCE

// SourceStore keeps source records in broker-local state (23 Source records; implemented by broker/internal/watch). It
// works inside the state's transactions, so a source and its change log entry commit together and the state
// digest covers sources like connection records. Without one (Config.Sources nil) a SOURCE proposal is refused
// with brokerlocal.CodeUnsupported and the broker announces Hello.watch_protocol 0.
type SourceStore interface {
	// ApplySource stores a validated source record, or removes the source with rec's id when rec.Removal(). It
	// checks what the shape can't: the connection exists and its ceiling allows the kind's read op for rec.Root,
	// the kind is in the connection's manifest, the cadence and cap fit the poll spec. now is unix seconds; the
	// store clamps exp with brokerlocal.ClampSourceExp. It returns the stored encoding when it changed the record
	// (clipped), and refusals as *ChangeError (Code*). The caller logs the change.
	ApplySource(tx *store.Tx, rec brokerlocal.SourceRecord, now uint64) (stored []byte, clipped bool, err error)
	// Digests returns the digests of the stored source records (brokerlocal.SourceDigest).
	Digests(tx *store.Tx) ([]brokerlocal.ObjectDigest, error)
	// RenewSource persists a SourceRenew: the source's exp becomes brokerlocal.ClampSourceExp(exp, now); exp ≤ now
	// ends the source (it lapses, as at its old exp). It reports false for an unknown or lapsed source, which the
	// caller ignores. It logs no change: SourceDigest excludes exp, so the state digest doesn't move.
	RenewSource(tx *store.Tx, id string, exp, now uint64) (bool, error)
	// NextEpoch increments and returns the persisted batch epoch (WatchBatch.epoch). The scheduler calls it once
	// per broker start, before the first poll, so seq numbers never repeat across restarts.
	NextEpoch(tx *store.Tx) (uint64, error)
}

// source handles a SOURCE proposal: the shape check here, the rest in the SourceStore, in one transaction with the
// change log entry.
func (s *State) source(p *brokerv1.ChangeProposal) ([]byte, bool, string, error) {
	if s.sources == nil {
		return nil, false, "", refuse(brokerlocal.CodeUnsupported, "this broker has no watch protocol")
	}
	if len(p.GetSealed()) != 0 || p.GetSlot() != "" || len(p.GetStatement()) != 0 || len(p.GetEvidence()) != 0 {
		return nil, false, "", refuse(brokerlocal.CodeInvalidObject, "a source carries credential fields")
	}
	rec, err := brokerlocal.DecodeSource(p.GetObject())
	if err != nil {
		return nil, false, "", refuse(brokerlocal.CodeInvalidObject, "source")
	}
	if rec.Con != p.GetConnectionId() {
		return nil, false, rec.ID, refuse(brokerlocal.CodeInvalidObject, "connection id differs from the source")
	}
	var stored []byte
	var clipped bool
	err = s.update(func(tx *store.Tx) error {
		var err error
		stored, clipped, err = s.sources.ApplySource(tx, rec, uint64(s.now().Unix())) //nolint:gosec // G115: unix time is positive
		if err != nil {
			return err
		}
		outcome := brokerlocal.OutcomeApplied
		if clipped {
			outcome = brokerlocal.OutcomeClipped
		}
		var digest []byte
		if !rec.Removal() {
			if d, err := brokerlocal.SourceDigest(rec); err == nil {
				digest = d.SHA256[:]
			}
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceTunnel, ChangeID: p.GetChangeId(),
			Kind: brokerlocal.KindSource, ID: rec.ID, NewDigest: digest, Outcome: outcome})
	})
	return stored, clipped, rec.ID, err
}

// Watches reports whether the state has a SourceStore, i.e. speaks the watch protocol.
func (s *State) Watches() bool { return s.sources != nil }

// RenewSource persists a SourceRenew in its own transaction (SourceStore.RenewSource); the scheduler calls it from
// Scheduler.Renew and applies the new exp only when it is stored. Without a SourceStore there is nothing to renew.
func (s *State) RenewSource(id string, exp uint64) (bool, error) {
	if s.sources == nil {
		return false, nil
	}
	var ok bool
	err := s.st.Update(func(tx *store.Tx) error {
		var err error
		ok, err = s.sources.RenewSource(tx, id, exp, uint64(s.now().Unix())) //nolint:gosec // G115: unix time is positive
		return err
	})
	return ok, err
}

// sourceDigests returns the source digests for the state digest; none without a SourceStore.
func (s *State) sourceDigests(tx *store.Tx) ([]brokerlocal.ObjectDigest, error) {
	if s.sources == nil {
		return nil, nil
	}
	return s.sources.Digests(tx)
}
