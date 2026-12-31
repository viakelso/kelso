package store_test

import (
	"errors"
	"strconv"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
)

// What is known of a connection's entries goes with it, and that of another one stays.
func TestEntriesGoWithTheirConnection(t *testing.T) {
	s, _ := open(t)
	id := store.NewEntryID([]byte("sealed"))
	for _, con := range []string{con1, con2} {
		if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con)) }); err != nil {
			t.Fatal(err)
		}
		if _, err := s.TakeEntry(con, "default", "chg_1", id, store.Numbered{Open: true}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Update(func(tx *store.Tx) error { return tx.DeleteRecord(con1) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TakeEntry(con1, "default", "chg_2", id, store.Numbered{Open: true}); err != nil {
		t.Errorf("the deleted connection's entry is still known: %v", err)
	}
	if _, err := s.TakeEntry(con2, "default", "chg_2", id, store.Numbered{Open: true}); !errors.Is(err, store.ErrEntryUsed) {
		t.Errorf("the other connection's entry: %v", err)
	}
}

// What is known of an entry goes after a day, or when many newer ones came, and the entry is then refused for its number.
func TestOldEntriesGo(t *testing.T) {
	s, _ := open(t)
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con1)) }); err != nil {
		t.Fatal(err)
	}
	take := func(name string, by store.Numbered) error {
		_, err := s.TakeEntry(con1, "default", "chg_"+name, store.NewEntryID([]byte(name)), by)
		return err
	}
	given, used := store.Numbered{Open: true}, store.Numbered{LetIn: true}
	if err := take("first", given); err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		if err := take("newer"+strconv.Itoa(i), given); err != nil {
			t.Fatal(err)
		}
	}
	if err := take("newer99", used); err != nil {
		t.Errorf("the newest one, repeated: %v", err)
	}
	if err := take("first", used); !errors.Is(err, store.ErrEntryEnded) {
		t.Errorf("the first one: %v, want %v", err, store.ErrEntryEnded)
	}
	if err := take("moved", store.Numbered{Open: true, Was: 7}); !errors.Is(err, store.ErrEntryEnded) {
		t.Errorf("for another credential than the slot's: %v, want %v", err, store.ErrEntryEnded)
	}
}
