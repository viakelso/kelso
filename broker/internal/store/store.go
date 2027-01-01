// Package store is the broker's local state file: an embedded bbolt database, mode 0600, holding the broker-local
// objects (06 Broker-local state and the trust boundary), the account index, the credential store in `local` mode
// (06 Credential store) and the append-only logs (the change log and the receipt log).
//
// The store knows no protocol and makes no decisions: package state decides what may change, package receipts
// keeps the receipt chain. The store gives them atomic transactions (Update, View) over typed accessors.
//
// Secrets are envelope-encrypted before they reach bbolt: a fresh AES-256-GCM DEK per credential version, wrapped
// under the broker's credential KEK through keywrap.KeyWrapper, with the AAD binding workspace, broker group,
// connection, slot, kind and version (11 AEAD framing, aead.CredentialAAD). A ciphertext moved to another row fails
// to open. Plaintext secrets exist only in the Credential values that Credential and CommitRotated return.
//
// Deleted and superseded credentials. bbolt does not zero freed pages, so the ciphertext and wrapped DEK of a
// deleted or rotated credential can stay in the file until the pages are reused. They open only with the credential
// KEK, which never lives in the file. Versions restart at 1 after a delete, so whoever holds the file and the KEK
// could put an old row back; protecting against that is the KEK's job (keywrap), not the file's. Operators who need
// old secrets gone from the disk compact the file (`bbolt compact`) after deleting.
package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"

	"viakelso.com/kelso/pkg/keywrap"
)

// Errors. None of them carries a secret, a record or a path beyond what the caller passed.
var (
	// ErrClosed is returned by every method after Close.
	ErrClosed = errors.New("store: closed")
	// ErrNotFound is returned when a credential or record does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrVersionConflict is returned by PutCredential and CommitRotated when the stored version is not the one the
	// caller read: another writer won (commit-before-use, 06 Putting a credential in, Refresh).
	ErrVersionConflict = errors.New("store: credential version changed concurrently")
	// ErrCorrupt is returned when a stored value doesn't decode or a ciphertext doesn't open.
	ErrCorrupt = errors.New("store: stored value is corrupt or does not open")
	// ErrInsecureFile is returned by Open for a state file that is not a private regular file.
	ErrInsecureFile = errors.New("store: state file is not private (must be a regular file owned by this user, mode 0600)")
	// ErrLocked is returned by Open while another process has the state file open.
	ErrLocked = errors.New("store: another process has the state file open")
	// ErrInvalid is returned for arguments that can't be stored (empty ids, oversize values).
	ErrInvalid = errors.New("store: invalid argument")
)

// legacyWorkspaceKey is the meta key a state file written before the rename to workspace binds its workspace under.
const legacyWorkspaceKey = "tenant"

// Bucket names. They are part of the on-disk format.
var (
	bucketMeta     = []byte("meta")
	bucketRecords  = []byte("records")
	bucketIDs      = []byte("ids") // every connection id ever stored; ids are never reused (06 Who can change it)
	bucketSettings = []byte("settings")
	bucketAccounts = []byte("accounts")
	bucketEarlier  = []byte("earlier_accounts") // accountPrefix of an account's earlier id → its stable id
	bucketCreds    = []byte("credentials")
	bucketLogs     = []byte("logs") // one nested bucket per Log
)

var keySettings = []byte("settings")

// FormatVersion is the on-disk format version stored under meta/format.
const FormatVersion = 1

// tryLock makes bbolt try the file lock once: it gives up when the timeout is shorter than its retry interval, and 0
// would wait without end and without a way to stop.
const tryLock = time.Nanosecond

// Options configure Open.
type Options struct {
	// Path of the bbolt file. It is created with mode 0600 if missing.
	Path string
	// KeyWrapper holds the broker's credential KEK (OS keychain, TPM, PKCS#11, OpenBao transit or a local file).
	KeyWrapper keywrap.KeyWrapper
	// Workspace is the broker's workspace id ("wsp_…"); it names the KEK and is bound into every credential's AAD.
	Workspace string
	// BrokerGroup is the broker's group id, bound into every credential's AAD.
	BrokerGroup string
	// Managed opens a broker pool's store (destroy.go): a new file, or one made with it. It needs a KeyWrapper that is a
	// keywrap.VersionDestroyer.
	Managed bool
	// Enrolment is what the pool's host fixed for this workspace. A store with one opens held: CatchUp makes it usable
	// (held.go).
	Enrolment *Enrolment
	// Create makes the file of a new enrolment. Without it a missing or empty file is refused: a new one in the place of a
	// lost one would take over its keys. It is refused for a store that has a key.
	Create bool
	// Now is the clock for timestamps (default time.Now).
	Now func() time.Time
}

// Store is the broker's state file. It is safe for concurrent use; bbolt serialises writers.
type Store struct {
	questionMu      sync.Mutex
	activeQuestions map[string]int
	db              *bolt.DB
	kw              keywrap.KeyWrapper
	workspace       string
	group           string
	now             func() time.Time
	closed          atomic.Bool
	managed         bool
	keyChange       sync.Mutex // one ReplaceKey at a time
	macKey          sync.Mutex // one macRef at a time
	keySpace        string     // managed: the name of this store's own keys (destroy.go)
	enrolment       *Enrolment // managed: what the pool enrolled it as
	held            atomic.Bool
	ending          atomic.Bool

	hearMu sync.Mutex
	hear   []func(con string)
}

// Open opens or creates the state file. It refuses a file that isn't a private regular file, makes sure the
// credential KEK exists, and creates the buckets. It doesn't wait for a file another process has open: that is
// ErrLocked, and the caller decides whether to try again.
func Open(ctx context.Context, o Options) (*Store, error) {
	if o.Path == "" || o.KeyWrapper == nil || o.Workspace == "" || o.BrokerGroup == "" {
		return nil, fmt.Errorf("%w: path, key wrapper, workspace and broker group are required", ErrInvalid)
	}
	if _, ok := o.KeyWrapper.(keywrap.VersionDestroyer); o.Managed && !ok {
		return nil, fmt.Errorf("store: a broker pool's key backend must destroy a key version at once: %w", keywrap.ErrUnsupported)
	}
	if o.Create && o.Enrolment == nil {
		return nil, fmt.Errorf("%w: only an enrolment creates a store by request", ErrInvalid)
	}
	if o.Enrolment != nil {
		if !o.Managed {
			return nil, fmt.Errorf("%w: only a broker pool's store is enrolled", ErrInvalid)
		}
		if err := o.Enrolment.check(); err != nil {
			return nil, err
		}
		e := *o.Enrolment
		o.Enrolment = &e
	}
	if err := checkDir(filepath.Dir(o.Path)); err != nil {
		return nil, err
	}
	if o.Enrolment != nil && !o.Create { // bbolt would make a file of either
		if fi, err := os.Lstat(o.Path); errors.Is(err, os.ErrNotExist) || err == nil && fi.Size() == 0 {
			return nil, ErrNoStore
		}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	db, err := bolt.Open(o.Path, 0o600, &bolt.Options{Timeout: tryLock, FreelistType: bolt.FreelistMapType,
		OpenFile: openPrivate})
	if errors.Is(err, ErrInsecureFile) {
		return nil, ErrInsecureFile
	}
	if errors.Is(err, bolterrors.ErrTimeout) {
		return nil, ErrLocked
	}
	if err != nil {
		return nil, fmt.Errorf("store: open state file: %w", err)
	}
	s := &Store{db: db, kw: o.KeyWrapper, workspace: o.Workspace, group: o.BrokerGroup, now: o.Now, managed: o.Managed,
		enrolment: o.Enrolment}
	s.held.Store(o.Enrolment != nil)
	if err := s.init(ctx, o.Create); err != nil {
		_ = db.Close()
		return nil, err
	}
	mark, err := s.EndingState()
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.ending.Store(mark != nil)
	return s, nil
}

func (s *Store) init(ctx context.Context, create bool) error {
	err := s.db.Update(func(tx *bolt.Tx) error {
		// Only a file without anything is new. One that merely lost something is damaged.
		first, _ := tx.Cursor().First()
		isNew := first == nil
		if s.managed && !isNew {
			if err := complete(tx); err != nil {
				return err
			}
		}
		if s.enrolment != nil && isNew && !create {
			return ErrNoStore
		}
		for _, b := range [][]byte{bucketMeta, bucketRecords, bucketIDs, bucketSettings, bucketAccounts, bucketEarlier, bucketCreds, bucketLogs, bucketConsents, bucketMCPProtocols, bucketMCPContinuations} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		if !s.managed { // a pool's store takes no sealed entries
			if _, err := tx.CreateBucketIfNotExists(bucketEntries); err != nil {
				return err
			}
		}
		meta := tx.Bucket(bucketMeta)
		want := []byte{FormatVersion}
		if s.managed {
			want[0] = FormatManaged
			if isNew {
				space := NewKeySpace()
				if s.enrolment != nil {
					space = s.enrolment.KeySpace
				}
				if err := meta.Put(keyKeySpace, []byte(space)); err != nil {
					return err
				}
			}
			if err := s.enrol(meta, isNew); err != nil {
				return err
			}
			for _, b := range [][]byte{bucketGenerations, bucketLimits, bucketStaging, bucketStageOutcomes} {
				if _, err := tx.CreateBucketIfNotExists(b); err != nil {
					return err
				}
			}
			t := &Tx{tx: tx, s: s}
			if isNew {
				if err := t.start(); err != nil {
					return err
				}
			}
			if create && meta.Get(keyNew) == nil {
				return fmt.Errorf("%w: the store exists already", ErrInvalid)
			}
		} else if meta.Get(keyKeySpace) != nil && meta.Get([]byte("format")) == nil {
			return fmt.Errorf("%w: a broker pool's store without its format", ErrCorrupt)
		}
		switch got := meta.Get([]byte("format")); {
		case got == nil:
			if err := meta.Put([]byte("format"), want); err != nil {
				return err
			}
		case len(got) == 1 && got[0] != want[0] && (got[0] == FormatVersion || got[0] == FormatManaged):
			return fmt.Errorf("%w: a broker pool's store and an ordinary one can't be opened as each other", ErrInvalid)
		case len(got) != 1 || got[0] != want[0]:
			return fmt.Errorf("%w: unknown format version", ErrCorrupt)
		}
		// A file written before the rename to workspace (docs/design/29) binds its workspace under the old key. Taking
		// it as a new file would write a second binding beside the first, so it is refused, not adopted.
		if meta.Get([]byte(legacyWorkspaceKey)) != nil {
			return fmt.Errorf("%w: the state file predates the rename to workspace (meta key %q); it is not migrated, "+
				"re-enroll the broker with a new state file", ErrInvalid, legacyWorkspaceKey)
		}
		for _, k := range []struct{ key, val string }{{"workspace", s.workspace}, {"group", s.group}} {
			switch got := meta.Get([]byte(k.key)); {
			case got == nil:
				if err := meta.Put([]byte(k.key), []byte(k.val)); err != nil {
					return err
				}
			case string(got) != k.val:
				return fmt.Errorf("%w: the state file belongs to another %s", ErrInvalid, k.key)
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("store: initialise: %w", err)
	}
	if s.managed {
		return s.openManaged(ctx)
	}
	if _, err := s.kekRef(ctx); err != nil {
		return err
	}
	return nil
}

// kekRef returns the current credential KEK, creating the first version on a new broker.
func (s *Store) kekRef(ctx context.Context) (keywrap.KeyRef, error) {
	tid := keywrap.WorkspaceID(s.workspace)
	if s.managed {
		tid = keywrap.WorkspaceID(s.keySpace)
	}
	ref, err := s.kw.Current(ctx, tid, keywrap.PurposeCredential)
	if errors.Is(err, keywrap.ErrNotFound) {
		ref, err = s.kw.Rotate(ctx, tid, keywrap.PurposeCredential)
	}
	if err != nil {
		return keywrap.KeyRef{}, fmt.Errorf("store: credential key unavailable: %w", err)
	}
	return ref, nil
}

// Digest returns a digest of data under a key of the store's own, made at the first use, so that what the store keeps
// doesn't tell data to who guesses it. label separates the uses. After a rotation of the key the digests differ.
func (s *Store) Digest(ctx context.Context, label string, data []byte) ([]byte, error) {
	ref, err := s.macRef(ctx)
	if err != nil {
		return nil, err
	}
	d, err := s.kw.MAC(ctx, ref, label, data)
	if err != nil {
		return nil, fmt.Errorf("store: digest: %w", err)
	}
	return d, nil
}

func (s *Store) macRef(ctx context.Context) (keywrap.KeyRef, error) {
	s.macKey.Lock() // two first uses would make two keys
	defer s.macKey.Unlock()
	ws := keywrap.WorkspaceID(s.workspace)
	if s.managed {
		ws = keywrap.WorkspaceID(s.keySpace)
	}
	ref, err := s.kw.Current(ctx, ws, keywrap.PurposeMAC)
	if errors.Is(err, keywrap.ErrNotFound) {
		ref, err = s.kw.Rotate(ctx, ws, keywrap.PurposeMAC)
	}
	if err != nil {
		return keywrap.KeyRef{}, fmt.Errorf("store: digest key unavailable: %w", err)
	}
	return ref, nil
}

// Close closes the file. Later calls fail with ErrClosed.
func (s *Store) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	err := s.db.Close()
	if s.managed {
		openKeySpaces.Delete(s.keySpace)
	}
	return err
}

// Available reports whether the store can serve reads (06 Verification order step 5, store_unavailable).
func (s *Store) Available() bool { return !s.closed.Load() && !s.held.Load() && !s.ending.Load() }

// Workspace returns the broker's workspace id.
func (s *Store) Workspace() string { return s.workspace }

// View runs fn in a read-only transaction.
func (s *Store) View(fn func(*Tx) error) error {
	if s.held.Load() {
		return ErrHeld
	}
	return s.view(fn)
}

func (s *Store) view(fn func(*Tx) error) error { return s.endingView(false, fn) }

func (s *Store) endingView(allow bool, fn func(*Tx) error) error {
	if s.closed.Load() {
		return ErrClosed
	}
	return s.db.View(func(tx *bolt.Tx) error {
		if !allow && tx.Bucket(bucketMeta).Get(keyEnding) != nil {
			return ErrEnding
		}
		return fn(&Tx{tx: tx, s: s})
	})
}

// Update runs fn in a read-write transaction, committed only if fn returns nil.
func (s *Store) Update(fn func(*Tx) error) error {
	if s.held.Load() {
		return ErrHeld
	}
	return s.update(fn)
}

func (s *Store) update(fn func(*Tx) error) error { return s.endingUpdate(false, fn) }

func (s *Store) endingUpdate(allow bool, fn func(*Tx) error) error {
	if s.closed.Load() {
		return ErrClosed
	}
	var gone []string
	if err := s.db.Update(func(tx *bolt.Tx) error {
		if !allow && tx.Bucket(bucketMeta).Get(keyEnding) != nil {
			return ErrEnding
		}
		t := &Tx{tx: tx, s: s}
		if s.managed && !bytes.Equal(tx.Bucket(bucketMeta).Get(keySum), t.sum()) {
			return s.holdIf(errChecksum) // or the new checksum would make the damage look right
		}
		if err := fn(t); err != nil {
			return err
		}
		gone = t.gone
		if t.unpinned {
			if err := t.forgetEarlier(); err != nil { // only now: a pin that moves is gone for a moment
				return err
			}
		}
		if t.unsummed {
			return t.putSum()
		}
		return nil
	}); err != nil {
		return err
	}
	if len(gone) > 0 {
		s.hearMu.Lock()
		hear := slices.Clone(s.hear)
		s.hearMu.Unlock()
		for _, con := range gone {
			for _, f := range hear {
				f(con)
			}
		}
	}
	return nil
}

// OnGone adds a function that is called after a credential of a connection was deleted or overwritten, in whatever way, for
// those that keep values of it in memory. It is called before Update returns, and it must not block or change the store.
func (s *Store) OnGone(f func(con string)) {
	s.hearMu.Lock()
	defer s.hearMu.Unlock()
	s.hear = append(s.hear, f)
}

// Path returns the file path of the store.
func (s *Store) Path() string { return s.db.Path() }
