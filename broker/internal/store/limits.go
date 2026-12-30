package store

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

// This file keeps what an account may do at most, in a broker pool (37 The account keeps its limit). A workspace's own
// limits are in its store (Tx.Limit). The limits of the pool's host hold in every workspace and are in the Limits file,
// with the names of the keys that both are stored under.

// limitsKeys is the workspace name of the pool's own MAC key. No workspace id has this form, so destroying a
// workspace's keys never touches it.
const limitsKeys keywrap.WorkspaceID = "pool"

// limitsMAC separates this use of a MAC key from others.
const limitsMAC = "kelso.account-limit.v1"

// maxCachedAccounts bounds the memory of computed keys; beyond it they are computed again.
const maxCachedAccounts = 4096

var (
	bucketLimits  = []byte("limits")
	bucketKeyRefs = []byte("keys") // Limits: sequence → key reference, oldest first

	// keyLimitsKey in a pool store's meta bucket is the reference of the key its latest limit was written under.
	keyLimitsKey = []byte("limits_key")
)

// AccountLimit is the most an account may do, whatever connection uses it.
type AccountLimit struct {
	V       uint                `cbor:"v"`
	Ceiling brokerlocal.Ceiling `cbor:"ceiling"`
	// Locks are what the host locked the account to, by the connection it named. They all hold together. One stays when
	// its connection is destroyed or deleted: only the host clears it.
	Locks map[string]brokerlocal.Lock `cbor:"locks,omitempty"`
	// Copies are the connections in Locks whose lock the host didn't set on them: they got it when they signed in to the
	// locked account.
	Copies []string `cbor:"copies,omitempty"`
}

// AccountKeys names an account in the stores without telling which it is: keyed hashes, the newest key's first. An older
// key's hash can't be turned into a newer one's without the account, so lookups try them all.
type AccountKeys struct {
	Workspace [][]byte // in its workspace's store
	Host      [][]byte // in Limits

	refs []string // of the keys the names were computed with
}

// LimitsOptions configures OpenLimits.
type LimitsOptions struct {
	Path       string
	KeyWrapper keywrap.KeyWrapper
	// Create sets up the file and its first key, once for a pool. Without it a missing file is refused: a new one would
	// make every limit of the host look as if it had never been set. It is refused for a file that has a key.
	Create bool
	// NewKey stores limits under a new key from now on. The older keys stay in use for lookups: without them every limit
	// stored so far would be lost. It is an option of Open because a store that is in use could still write under the old
	// key, and the older row would then be hidden by a newer one.
	NewKey bool
}

// Limits holds the account limits of a pool's host and the pool's MAC key. All stores of the pool share it.
type Limits struct {
	db   *bolt.DB
	kw   keywrap.KeyWrapper
	refs []keywrap.KeyRef // newest first; fixed once open

	mu    sync.Mutex
	cache map[string]AccountKeys
}

// ErrOtherLimits: the limits of this store were written under a key that the pool's limits file doesn't know, because the
// file is a new one or another pool's.
var ErrOtherLimits = fmt.Errorf("%w: the limits file doesn't belong to this store", ErrCorrupt)

// ErrNoLimits: the pool's limits file is missing, or its setup wasn't finished.
var ErrNoLimits = errors.New("store: the pool has no limits file: restore it with the stores, or set the pool up")

// OpenLimits opens the pool's limits file. It has the same protection as a store's file.
func OpenLimits(ctx context.Context, o LimitsOptions) (*Limits, error) {
	if o.Path == "" || o.KeyWrapper == nil {
		return nil, fmt.Errorf("%w: path and key wrapper are required", ErrInvalid)
	}
	if err := checkDir(filepath.Dir(o.Path)); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(o.Path); errors.Is(err, os.ErrNotExist) && !o.Create {
		return nil, ErrNoLimits
	}
	db, err := bolt.Open(o.Path, 0o600, &bolt.Options{Timeout: tryLock, FreelistType: bolt.FreelistMapType,
		OpenFile: openPrivate})
	switch {
	case errors.Is(err, ErrInsecureFile):
		return nil, ErrInsecureFile
	case errors.Is(err, bolterrors.ErrTimeout):
		return nil, ErrLocked
	case err != nil && !errors.As(err, new(syscall.Errno)): // the file was read and is no database
		return nil, fmt.Errorf("%w: the limits file isn't one: restore it with the stores or, if the pool's setup was "+
			"interrupted, delete it and set the pool up again", ErrCorrupt)
	case err != nil:
		return nil, fmt.Errorf("store: open limits file: %w", err)
	}
	l := &Limits{db: db, kw: o.KeyWrapper, cache: map[string]AccountKeys{}}
	if err := l.init(ctx, o); err != nil {
		_ = db.Close()
		return nil, err
	}
	return l, nil
}

func (l *Limits) init(ctx context.Context, o LimitsOptions) error {
	if err := l.db.Update(func(tx *bolt.Tx) error {
		if _, err := tx.CreateBucketIfNotExists(bucketLimits); err != nil {
			return err
		}
		b, err := tx.CreateBucketIfNotExists(bucketKeyRefs)
		if err != nil {
			return err
		}
		return b.ForEach(func(_, v []byte) error {
			ref, err := aead.ParseKeyRef(string(v))
			if err != nil {
				return fmt.Errorf("%w: limits key reference", ErrCorrupt)
			}
			l.refs = append(l.refs, ref)
			return nil
		})
	}); err != nil {
		return fmt.Errorf("store: initialise limits: %w", err)
	}
	slices.Reverse(l.refs)
	switch {
	case len(l.refs) == 0 && !o.Create:
		return ErrNoLimits
	case len(l.refs) > 0 && o.Create:
		return fmt.Errorf("%w: the pool has its limits file already", ErrInvalid)
	case len(l.refs) > 0 && !o.NewKey:
		return nil
	}
	ref, err := l.kw.Rotate(ctx, limitsKeys, keywrap.PurposeMAC)
	if err != nil {
		return fmt.Errorf("store: new limits key: %w", err)
	}
	kref, err := aead.MarshalKeyRef(ref)
	if err != nil {
		return err
	}
	l.refs = slices.Insert(l.refs, 0, ref)
	return l.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketKeyRefs)
		n, err := b.NextSequence()
		if err != nil {
			return err
		}
		return b.Put(binary.BigEndian.AppendUint64(nil, n), []byte(kref))
	})
}

// Close closes the file.
func (l *Limits) Close() error { return l.db.Close() }

// Account returns the names of a service's account in a workspace. instance is FenceInstance's.
func (l *Limits) Account(ctx context.Context, workspace, connector, instance, account string) (AccountKeys, error) {
	if workspace == "" || connector == "" || account == "" {
		return AccountKeys{}, fmt.Errorf("%w: account", ErrInvalid)
	}
	in := frames(workspace, connector, instance, account)
	l.mu.Lock()
	k, ok := l.cache[in]
	l.mu.Unlock()
	if ok {
		return k, nil
	}
	for _, ref := range l.refs {
		w, err := l.kw.MAC(ctx, ref, limitsMAC, []byte(frames("workspace")+in))
		if err != nil {
			return AccountKeys{}, fmt.Errorf("store: limits key: %w", err)
		}
		h, err := l.kw.MAC(ctx, ref, limitsMAC, []byte(frames("host", connector, instance, account)))
		if err != nil {
			return AccountKeys{}, fmt.Errorf("store: limits key: %w", err)
		}
		kref, err := aead.MarshalKeyRef(ref)
		if err != nil {
			return AccountKeys{}, err
		}
		k.Workspace, k.Host, k.refs = append(k.Workspace, w), append(k.Host, h), append(k.refs, kref)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.cache) >= maxCachedAccounts {
		clear(l.cache)
	}
	l.cache[in] = k
	return k, nil
}

// frames joins parts so that no two lists of parts give the same string.
func frames(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		b.Write(binary.BigEndian.AppendUint32(nil, uint32(len(p)))) //nolint:gosec // ids and hosts are short
		b.WriteString(p)
	}
	return b.String()
}

// Host returns the limit the pool's host set for the account.
func (l *Limits) Host(k AccountKeys) (c brokerlocal.Ceiling, ok bool, err error) {
	err = l.db.View(func(tx *bolt.Tx) error {
		var lim AccountLimit
		lim, ok, err = getLimit(tx.Bucket(bucketLimits), k.Host)
		c = lim.Ceiling
		return err
	})
	return c, ok, err
}

// SetHost limits an account in every workspace of the pool, for connections that work already too.
func (l *Limits) SetHost(k AccountKeys, c brokerlocal.Ceiling) error {
	return l.db.Update(func(tx *bolt.Tx) error { return putLimit(tx.Bucket(bucketLimits), k.Host, AccountLimit{Ceiling: c}) })
}

// ClearHost removes the host's limit of an account. Limits of its workspaces stay.
func (l *Limits) ClearHost(k AccountKeys) error {
	return l.db.Update(func(tx *bolt.Tx) error { return deleteLimit(tx.Bucket(bucketLimits), k.Host) })
}

// CarryHost gives an account's host limit to its other id too, for an account whose id changes. If both have one, join
// says what holds for to; its error is returned and changes nothing. from keeps its limit.
func (l *Limits) CarryHost(from, to AccountKeys, join func(to, from brokerlocal.Ceiling) (brokerlocal.Ceiling, error)) error {
	if _, ok, err := l.Host(from); err != nil || !ok {
		return err
	}
	return l.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLimits)
		old, ok, err := getLimit(b, from.Host)
		if err != nil || !ok {
			return err
		}
		lim, ok, err := getLimit(b, to.Host)
		if err != nil {
			return err
		}
		if ok {
			if old.Ceiling, err = join(lim.Ceiling, old.Ceiling); err != nil {
				return err
			}
		}
		return putLimit(b, to.Host, AccountLimit{Ceiling: old.Ceiling})
	})
}

// Limit returns what the account may do at most in this workspace. Only a pool's store has such limits. They outlive
// credentials, connections and store keys. A store whose limits are named under a key that the Limits file doesn't know
// is refused: with that file lost or older than the store, every limit would look as if it had never been set.
func (t *Tx) Limit(k AccountKeys) (AccountLimit, bool, error) {
	if !t.s.managed {
		return AccountLimit{}, false, ErrNotManaged
	}
	if ref := t.tx.Bucket(bucketMeta).Get(keyLimitsKey); ref != nil && !slices.Contains(k.refs, string(ref)) {
		return AccountLimit{}, false, ErrOtherLimits
	}
	return getLimit(t.tx.Bucket(bucketLimits), k.Workspace)
}

// PutLimit replaces the account's limit in this workspace.
func (t *Tx) PutLimit(k AccountKeys, lim AccountLimit) error {
	if !t.s.managed {
		return ErrNotManaged
	}
	if _, _, err := t.Limit(k); err != nil {
		return err
	}
	if err := t.tx.Bucket(bucketMeta).Put(keyLimitsKey, []byte(k.refs[0])); err != nil {
		return err
	}
	return putLimit(t.tx.Bucket(bucketLimits), k.Workspace, lim)
}

// BelongsTo reports whether l is the limits file that this store's limits were written with.
func (t *Tx) BelongsTo(l *Limits) (bool, error) {
	ref := t.tx.Bucket(bucketMeta).Get(keyLimitsKey)
	if ref == nil {
		return true, nil
	}
	for _, r := range l.refs {
		s, err := aead.MarshalKeyRef(r)
		if err != nil || s == string(ref) {
			return err == nil, err
		}
	}
	return false, nil
}

// DeleteLimit removes the account's limit in this workspace, once another id of the account has it.
func (t *Tx) DeleteLimit(k AccountKeys) error {
	if !t.s.managed {
		return ErrNotManaged
	}
	return deleteLimit(t.tx.Bucket(bucketLimits), k.Workspace)
}

// EachLimit calls fn for every account limit of this workspace, with its name in the store. fn gets an error in the place
// of a limit that can't be read. With another limits file than the store's that is each of them: their names then fit no
// account, and every connection would look as if it had left.
func (t *Tx) EachLimit(l *Limits, fn func(name []byte, lim AccountLimit, err error) error) error {
	if !t.s.managed {
		return ErrNotManaged
	}
	own, err := t.BelongsTo(l)
	if err != nil {
		return err
	}
	b := t.tx.Bucket(bucketLimits)
	return b.ForEach(func(k, _ []byte) error {
		lim, _, err := getLimit(b, [][]byte{k})
		if !own {
			lim, err = AccountLimit{}, ErrOtherLimits
		}
		return fn(slices.Clone(k), lim, err)
	})
}

// PutLimitNamed replaces the limit that EachLimit gave with this name.
func (t *Tx) PutLimitNamed(name []byte, lim AccountLimit) error {
	if !t.s.managed {
		return ErrNotManaged
	}
	return putLimit(t.tx.Bucket(bucketLimits), [][]byte{name}, lim)
}

// DeleteLimitNamed removes the limit that EachLimit gave with this name, readable or not.
func (t *Tx) DeleteLimitNamed(name []byte) error {
	if !t.s.managed {
		return ErrNotManaged
	}
	return t.tx.Bucket(bucketLimits).Delete(name)
}

// DropLimits removes every limit of this workspace, and with them the tie to the limits file they were written with. It
// returns those that could be read.
func (t *Tx) DropLimits() ([]AccountLimit, error) {
	if !t.s.managed {
		return nil, ErrNotManaged
	}
	b := t.tx.Bucket(bucketLimits)
	var names [][]byte
	var old []AccountLimit
	if err := b.ForEach(func(k, _ []byte) error {
		names = append(names, slices.Clone(k))
		if lim, _, err := getLimit(b, names[len(names)-1:]); err == nil {
			old = append(old, lim)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := deleteLimit(b, names); err != nil && len(names) > 0 {
		return nil, err
	}
	return old, t.tx.Bucket(bucketMeta).Delete(keyLimitsKey)
}

func getLimit(b *bolt.Bucket, keys [][]byte) (AccountLimit, bool, error) {
	if len(keys) == 0 {
		return AccountLimit{}, false, fmt.Errorf("%w: no limits key", ErrInvalid)
	}
	for _, k := range keys {
		v := b.Get(k)
		if v == nil {
			continue
		}
		var lim AccountLimit
		if err := dcbor.Unmarshal(v, &lim); err != nil || lim.V != 1 || brokerlocal.ValidateCeiling(lim.Ceiling) != nil {
			return AccountLimit{}, false, fmt.Errorf("%w: account limit", ErrCorrupt)
		}
		for _, l := range lim.Locks {
			if brokerlocal.ValidateCeiling(l.Max) != nil {
				return AccountLimit{}, false, fmt.Errorf("%w: account limit", ErrCorrupt)
			}
		}
		return lim, true, nil
	}
	return AccountLimit{}, false, nil
}

func putLimit(b *bolt.Bucket, keys [][]byte, lim AccountLimit) error {
	if err := brokerlocal.ValidateCeiling(lim.Ceiling); err != nil {
		return err
	}
	lim.V = 1
	v, err := dcbor.Marshal(lim)
	if err != nil {
		return err
	}
	if err := deleteLimit(b, keys); err != nil {
		return err
	}
	return b.Put(keys[0], v)
}

func deleteLimit(b *bolt.Bucket, keys [][]byte) error {
	if len(keys) == 0 {
		return fmt.Errorf("%w: no limits key", ErrInvalid)
	}
	for _, k := range keys {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	return nil
}
