package state

import (
	"cmp"
	"crypto/rand"
	"maps"
	"slices"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
)

// A client seals a credential with a number that the broker gave out shortly before. It is random and never stored: a counter
// could be guessed ahead, and a stored one would come back with a backup.
const (
	// NumberTTL is how long a number is good.
	NumberTTL = 10 * time.Minute
	// numbersPerSlot leaves room for a few pages open at once. The oldest goes first.
	numbersPerSlot = 4
	numbersInAll   = 1024
)

// entryNumber is what an open number was given for.
type entryNumber struct {
	con, slot string
	was       int64 // CredentialMeta.Revision of the slot's credential then, 0 for none
	expires   time.Time
	order     uint64 // in which they were given: two can expire at the same moment
}

// EntryNumber gives out a number for an entry that comes over the tunnel into a slot. It refuses where such an entry would be
// refused, so that the person hears of it before typing.
func (s *State) EntryNumber(con, slot string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Managed() {
		return nil, refuse(grant.RefusalLocalOnly, "a broker pool takes no pasted credential over the tunnel")
	}
	if s.sealing == nil {
		return nil, refuse(brokerlocal.CodeSealMismatch, "no sealing key")
	}
	rec, ok, err := s.Record(con)
	switch {
	case err != nil:
		return nil, refuse(grant.RefusalStoreUnavailable, "")
	case !ok:
		return nil, refuse(brokerlocal.CodeConnectionUnknown, "")
	case !slices.Contains(rec.Slots, slot):
		return nil, refuse(brokerlocal.CodeInvalidObject, "slot")
	}
	if err := s.RemoteCredentialAllowed(con, slot); err != nil {
		return nil, err
	}
	var was int64
	if err := s.st.View(func(tx *store.Tx) error {
		m, _, err := tx.CredentialMeta(con, slot)
		was = m.Revision
		return err
	}); err != nil {
		return nil, refuse(grant.RefusalStoreUnavailable, "")
	}
	now := s.now()
	maps.DeleteFunc(s.numbers, func(_ string, n entryNumber) bool { return !now.Before(n.expires) })
	s.makeRoom(numbersPerSlot, func(n entryNumber) bool { return n.con == con && n.slot == slot })
	s.makeRoom(numbersInAll, func(entryNumber) bool { return true })
	number := make([]byte, hpke.NumberSize)
	_, _ = rand.Read(number)
	s.numbersGiven++
	s.numbers[string(number)] = entryNumber{con: con, slot: slot, was: was, expires: now.Add(NumberTTL), order: s.numbersGiven}
	return number, nil
}

// makeRoom ends the oldest of the numbers that match until fewer than limit are left. Callers hold s.mu.
func (s *State) makeRoom(limit int, match func(entryNumber) bool) {
	var ks []string
	for k, n := range s.numbers {
		if match(n) {
			ks = append(ks, k)
		}
	}
	if len(ks) < limit {
		return
	}
	slices.SortFunc(ks, func(a, b string) int {
		return cmp.Compare(s.numbers[a].order, s.numbers[b].order)
	})
	for _, k := range ks[:len(ks)-limit+1] {
		delete(s.numbers, k)
	}
}

// numbered says how an entry with a number stands, nil for one without. Callers hold s.mu.
func (s *State) numbered(con, slot string, number []byte) *store.Numbered {
	if len(number) == 0 {
		return nil
	}
	n, ok := s.numbers[string(number)]
	return &store.Numbered{Open: ok && n.con == con && n.slot == slot && s.now().Before(n.expires), Was: n.was}
}

// endNumbers ends the open numbers of a connection's slot, or of all its slots for "". Callers hold s.mu.
func (s *State) endNumbers(con, slot string) {
	maps.DeleteFunc(s.numbers, func(_ string, n entryNumber) bool { return n.con == con && (slot == "" || n.slot == slot) })
}
