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
	// LetInTTL is how long an entry that came in time waits for its grant, which the gateway sends right after it. It is its
	// own, so that one that came at the end of NumberTTL can still be stored.
	LetInTTL = 2 * time.Minute
	// numbersPerSlot leaves room for a few pages open at once. The oldest goes first.
	numbersPerSlot = 4
	// numbersInAll bounds the memory. The gateway gives each person a share of it (numberShare in its admin package).
	numbersInAll = 16384
)

// entryNumber is what a number was given for, and the entry that came with it.
type entryNumber struct {
	con, slot string
	was       int64 // CredentialMeta.Revision of the slot's credential then, 0 for none
	expires   time.Time
	order     uint64 // in which they were given: two can expire at the same moment
	change    string // of the entry, "" while the number is open
	entry     store.EntryID
}

// ended also looks at the wall clock, because the monotonic one can stand still while the machine sleeps.
func (n entryNumber) ended(now time.Time) bool {
	return !now.Before(n.expires) || !now.Round(0).Before(n.expires.Round(0))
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
	maps.DeleteFunc(s.numbers, func(_ string, n entryNumber) bool { return n.ended(now) })
	s.makeRoom(con, slot)
	if len(s.numbers) >= s.numbersMax {
		return nil, refuse(grant.RefusalRateLimited, "as many numbers as are kept")
	}
	number := make([]byte, hpke.NumberSize)
	_, _ = rand.Read(number)
	s.numbersGiven++
	s.numbers[string(number)] = entryNumber{con: con, slot: slot, was: was, expires: now.Add(NumberTTL), order: s.numbersGiven}
	return number, nil
}

// makeRoom ends the oldest open numbers of a slot until there is room for one more. It never ends another slot's, or whoever
// asks for many would end the entries of others. Callers hold s.mu.
func (s *State) makeRoom(con, slot string) {
	var ks []string
	for k, n := range s.numbers {
		if n.change == "" && n.con == con && n.slot == slot {
			ks = append(ks, k)
		}
	}
	if len(ks) < numbersPerSlot {
		return
	}
	slices.SortFunc(ks, func(a, b string) int {
		return cmp.Compare(s.numbers[a].order, s.numbers[b].order)
	})
	for _, k := range ks[:len(ks)-numbersPerSlot+1] {
		delete(s.numbers, k)
	}
}

// numbered says how an entry that comes with a number as a change stands. Callers hold s.mu.
func (s *State) numbered(con, slot string, number []byte, change string, id store.EntryID) store.Numbered {
	n, ok := s.numbers[string(number)]
	ok = ok && n.con == con && n.slot == slot && !n.ended(s.now())
	return store.Numbered{Open: ok && n.change == "", Was: n.was, LetIn: ok && n.change == change && n.entry == id}
}

// letIn ends an open number with the entry that came with it. An earlier entry of the slot is refused from now on, so its number
// goes: one slot would otherwise fill the places of all. Callers hold s.mu.
func (s *State) letIn(number []byte, change string, id store.EntryID) {
	if n, ok := s.numbers[string(number)]; ok && n.change == "" {
		maps.DeleteFunc(s.numbers, func(_ string, o entryNumber) bool { return o.change != "" && o.con == n.con && o.slot == n.slot })
		n.change, n.entry, n.expires = change, id, s.now().Add(LetInTTL)
		s.numbers[string(number)] = n
	}
}

// endNumbers ends the open numbers of a connection's slot, or of all its slots for "". An entry that was let in is older than
// what ends them, and the store knows that. Callers hold s.mu.
func (s *State) endNumbers(con, slot string) {
	maps.DeleteFunc(s.numbers, func(_ string, n entryNumber) bool {
		return n.change == "" && n.con == con && (slot == "" || n.slot == slot)
	})
}
