package store

import (
	"errors"
	"path/filepath"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
)

// OpenFile opens or creates a private file for another part of the broker that keeps state, under the same rules as Open:
// a regular file of this user, in a directory nobody else can write to, and ErrLocked while another process has it.
func OpenFile(path string) (*bolt.DB, error) {
	if err := checkDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: tryLock, FreelistType: bolt.FreelistMapType, OpenFile: openPrivate})
	if errors.Is(err, bolterrors.ErrTimeout) {
		return nil, ErrLocked
	}
	return db, err
}
