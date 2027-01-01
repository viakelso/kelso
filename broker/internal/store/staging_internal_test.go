package store

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// With no staged attempt, stage retirement is a no-op; ordinary retirement still validates the connection record.
func TestRetiringWithoutStagesDoesNotReadTheRecordTwice(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "state.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Update(func(b *bolt.Tx) error {
		for _, name := range [][]byte{bucketStaging, bucketMCPContinuations, bucketMeta, bucketRecords, bucketCreds} {
			if _, err := b.CreateBucket(name); err != nil {
				return err
			}
		}
		if err := b.Bucket(bucketMeta).Put(keyGiven, binary.BigEndian.AppendUint64(nil, 1)); err != nil {
			return err
		}
		if err := b.Bucket(bucketRecords).Put([]byte("con_example"), []byte("invalid record")); err != nil {
			return err
		}
		tx := &Tx{tx: b, s: &Store{managed: true}}
		if err := tx.retireStages("con_example", "default", 1); err != nil {
			t.Fatalf("empty stage retirement read a connection: %v", err)
		}
		if _, err := tx.RetireUpTo("con_example", "default", 1); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("ordinary retirement stopped validating its record: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
