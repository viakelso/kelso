package store_test

import (
	"errors"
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
		if _, err := s.TakeEntry(con, "default", "chg_1", id); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Update(func(tx *store.Tx) error { return tx.DeleteRecord(con1) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TakeEntry(con1, "default", "chg_2", id); err != nil {
		t.Errorf("the deleted connection's entry is still known: %v", err)
	}
	if _, err := s.TakeEntry(con2, "default", "chg_2", id); !errors.Is(err, store.ErrEntryUsed) {
		t.Errorf("the other connection's entry: %v", err)
	}
}
