package state

import (
	"bytes"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// This file has the creation cap that the pool's host sets once for all stores of a managing app (docs/design/37, The creation
// cap of an app). It is read from the pool's register whenever it is needed. A copy in each store would be wrong in a store that
// was closed when the host changed it, or that comes from a backup.

const (
	// metaCapBy is the store meta key that says whose cap the stored settings hold; without it the store goes by the app's.
	metaCapBy = "creation_cap_by"
	// metaSettingsNoted is the store meta key of the digest of the settings that the change log has last.
	metaSettingsNoted = "settings_noted"
)

const (
	capByHost    = "host"    // set for this store alone: it counts instead of the app's
	capByGateway = "gateway" // narrowed over the tunnel: it counts beside the app's, so it can't keep what the host takes back
)

// capBy says whose cap st, as it is stored, has. A store from before the app's cap has no mark: one that isn't as a new store
// begins was changed there.
func capBy(tx *store.Tx, st brokerlocal.BrokerSettings) string {
	if by := string(tx.Meta(metaCapBy)); by != "" {
		return by
	}
	if !sameCap(st.CreationCap, brokerlocal.DefaultCreationCap()) {
		return capByHost
	}
	return ""
}

// sameCap reports whether two caps allow the same.
func sameCap(a, b brokerlocal.Ceiling) bool {
	return brokerlocal.WithinCap(a, b) && brokerlocal.WithinCap(b, a)
}

// heldSettings are a broker's settings as they count, with what they come from.
type heldSettings struct {
	brokerlocal.BrokerSettings
	stored brokerlocal.BrokerSettings
	app    brokerlocal.Ceiling // the app's cap, read once: what is decided on these settings is decided on one cap
	by     string
}

// settingsNow reads the settings as they count.
func (s *State) settingsNow(tx *store.Tx) (h heldSettings, ok bool, err error) {
	if h.stored, ok, err = tx.Settings(); err != nil || !ok {
		return h, ok, err
	}
	h.BrokerSettings = h.stored
	if s.appCap == nil {
		return h, true, nil
	}
	h.by, h.app = capBy(tx, h.stored), s.appCap()
	switch h.by {
	case capByHost:
	case capByGateway:
		h.CreationCap, err = brokerlocal.ClipCeiling(h.stored.CreationCap, h.app)
	default:
		h.CreationCap = h.app
	}
	return h, true, err
}

// putSettings stores next in place of was, and marks whose cap it is. A cap that stays as it counts isn't taken for a choice of
// its own, so a change of max_inflight alone doesn't cut the store off from the app's.
func (s *State) putSettings(tx *store.Tx, was heldSettings, next brokerlocal.BrokerSettings, source string) error {
	d, err := brokerlocal.SettingsDigest(next)
	if err != nil {
		return err
	}
	if s.appCap == nil {
		return tx.PutSettings(next)
	}
	by := was.by
	switch {
	case source == SourceLocal && sameCap(next.CreationCap, was.app):
		by, next.CreationCap = "", brokerlocal.DefaultCreationCap()
	case sameCap(next.CreationCap, was.CreationCap):
		next.CreationCap = was.stored.CreationCap
	case source == SourceLocal:
		by = capByHost
	case by == "":
		by = capByGateway
	}
	if err := tx.PutSettings(next); err != nil {
		return err
	}
	if err := tx.PutMeta(metaCapBy, []byte(by)); err != nil {
		return err
	}
	return tx.PutMeta(metaSettingsNoted, d.SHA256[:])
}

// NoteAppCap writes a change of the app's cap into this store's change log, as a change of its settings. The cap counts without
// it. A store that wasn't in use, or couldn't write, notes it the next time.
func (s *State) NoteAppCap() error {
	if s.appCap == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.update(func(tx *store.Tx) error {
		h, ok, err := s.settingsNow(tx)
		if err != nil || !ok {
			return err
		}
		now, err := brokerlocal.SettingsDigest(h.BrokerSettings)
		if err != nil {
			return err
		}
		had := tx.Meta(metaSettingsNoted)
		if had == nil { // the log has what is stored
			d, err := brokerlocal.SettingsDigest(h.stored)
			if err != nil {
				return err
			}
			had = d.SHA256[:]
		}
		if bytes.Equal(had, now.SHA256[:]) {
			return nil
		}
		if err := tx.PutMeta(metaSettingsNoted, now.SHA256[:]); err != nil {
			return err
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings, ID: brokerlocal.SettingsID,
			PrevDigest: had, NewDigest: now.SHA256[:], Outcome: brokerlocal.OutcomeAppliedLocally})
	})
}

// OwnCap reports whether the host set the creation cap of this store alone, so that it doesn't go by the app's.
func (s *State) OwnCap() (own bool, err error) {
	if s.appCap == nil {
		return false, nil
	}
	err = s.st.View(func(tx *store.Tx) error {
		h, _, err := s.settingsNow(tx)
		own = h.by == capByHost
		return err
	})
	return own, err
}

// withinCap keeps a connection that gets its first account within the cap as it is now: the host can have narrowed it since the
// connection was made.
func (s *State) withinCap(tx *store.Tx, rec brokerlocal.ConnectionRecord) (brokerlocal.ConnectionRecord, error) {
	if s.appCap == nil {
		return rec, nil
	}
	before, ok, err := tx.Record(rec.ID)
	if err != nil || !ok || before.Account != "" {
		return rec, err
	}
	h, ok, err := s.settingsNow(tx)
	if err != nil || !ok {
		return rec, err
	}
	rec.Ceiling, _, err = limited(rec.Ceiling, h.CreationCap)
	if err != nil {
		return rec, store.ErrStageAccountLimited
	}
	return rec, nil
}
