package state

import (
	"bytes"
	"context"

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

// What the gateway is told that an account may do which is connected from now on (SignInOffers.new_accounts).
const (
	newAccountsReadOnly = "read_only"
	newAccountsChanges  = "changes_allowed"
)

// newAccounts is what the creation cap, as it counts now, lets a new account do, and empty when that can't be told. Nothing is
// decided by it: an account that signs in is cut to the cap of that moment (withinCap).
func (s *State) newAccounts() (may string) {
	_ = s.st.View(func(tx *store.Tx) error {
		switch h, ok, err := s.settingsNow(tx); {
		case err != nil || !ok:
		case h.CreationCap.Access == brokerlocal.AccessReadWrite:
			may = newAccountsChanges
		default:
			may = newAccountsReadOnly
		}
		return nil
	})
	return may
}

// capChoice is what the host says about whose cap a store goes by from now on.
type capChoice int

const (
	capAsItWas capChoice = iota // a cap that differs from the one that counts becomes the store's own
	capOwn                      // the one that counts now becomes the store's own
	capApp                      // the store goes by the app's again
)

// putSettings stores next in place of was, and marks whose cap it is. Settings come as a whole, so a cap that is the same as before
// may be meant or only be passed on. It changes nothing then: neither does max_inflight alone cut the store off from the app's cap,
// nor does it end the store's own one.
func (s *State) putSettings(tx *store.Tx, was heldSettings, next brokerlocal.BrokerSettings, source string, choice capChoice) error {
	d, err := brokerlocal.SettingsDigest(next)
	if err != nil {
		return err
	}
	if s.appCap == nil {
		return tx.PutSettings(next)
	}
	by := was.by
	switch {
	case choice == capApp:
		by, next.CreationCap = "", brokerlocal.DefaultCreationCap()
	case choice == capOwn:
		by = capByHost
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

// CapStand says whose creation cap a store goes by.
type CapStand struct {
	App      bool // a managing app's store: there is an app's cap
	Own      bool // the host set one for this store alone, which counts instead
	Narrowed bool // the gateway narrowed it here, which counts beside the app's
	Less     bool // what counts allows less than the app's in something
}

// CapStand says whose creation cap this store goes by.
func (s *State) CapStand() (c CapStand, err error) {
	if s.appCap == nil {
		return c, nil
	}
	err = s.st.View(func(tx *store.Tx) error {
		h, _, err := s.settingsNow(tx)
		c = CapStand{App: true, Own: h.by == capByHost, Narrowed: h.by == capByGateway, Less: !brokerlocal.WithinCap(h.CreationCap, h.app)}
		return err
	})
	return c, err
}

// LocalKeepCap makes the cap that counts in this store now its own, so that it stays whatever the app's becomes.
func (s *State) LocalKeepCap(context.Context) error { return s.chooseCap(capOwn) }

// LocalFollowApp has the store go by its app's cap again, without its own one and without what the gateway narrowed.
func (s *State) LocalFollowApp(context.Context) error { return s.chooseCap(capApp) }

func (s *State) chooseCap(choice capChoice) error {
	if s.appCap == nil {
		return refuse(brokerlocal.CodeInvalidObject, "this store has no managing app whose creation cap it could go by")
	}
	_, err := s.editSettings(func(*brokerlocal.BrokerSettings) bool { return true }, choice)
	return err
}

// keepsCeiling reports whether rec, as it is stored, keeps its ceiling when its account signs in, whatever the cap is now. One
// that is connected does, also when its credential has expired and is replaced. So does one whose account the host named. Where
// the credential was destroyed, the person disconnected, and what is connected next is new.
func (s *State) keepsCeiling(tx *store.Tx, rec brokerlocal.ConnectionRecord) bool {
	return !s.st.TakesOrders() || rec.Account != "" && (inUse(tx, rec.ID) || tx.PinIsGiven(rec.ID))
}

// CutAtSignIn reports whether the next sign-in over the gateway cuts a connection's ceiling to the creation cap.
func (s *State) CutAtSignIn(con string) (cut bool, err error) {
	err = s.st.View(func(tx *store.Tx) error {
		rec, ok, err := tx.Record(con)
		cut = err == nil && ok && !s.keepsCeiling(tx, rec)
		return err
	})
	return cut, err
}

// withinCap keeps a connection that gets an account within the cap as it is now: the host can have narrowed it since the connection
// was made. It goes by the stored record, so it comes before anything of the sign-in is written.
func (s *State) withinCap(tx *store.Tx, rec brokerlocal.ConnectionRecord) (brokerlocal.ConnectionRecord, error) {
	before, ok, err := tx.Record(rec.ID)
	if err != nil || !ok || s.keepsCeiling(tx, before) {
		return rec, err
	}
	return s.cutToCap(tx, rec)
}

func (s *State) cutToCap(tx *store.Tx, rec brokerlocal.ConnectionRecord) (brokerlocal.ConnectionRecord, error) {
	h, ok, err := s.settingsNow(tx)
	if err != nil || !ok {
		return rec, err
	}
	if rec.Ceiling, _, err = limited(rec.Ceiling, h.CreationCap); err != nil {
		return rec, refuse(brokerlocal.CodeCeilingLocked, "the creation cap leaves nobody who may use the connection")
	}
	return rec, nil
}
