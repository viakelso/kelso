// Package pool is a broker pool: one process that holds the stores of many workspaces (docs/design/37, Broker pool).
package pool

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/poolwire"
)

// This file is the pool's register (pool.db): what its host decided, and every enrolment. A place in it is taken before a
// folder, an identity or a key exists, and a removed workspace keeps its row for good.

var (
	// ErrNoRegister is returned for a pool without its register. Only a setup makes one: a new one would enrol every
	// workspace again beside the stores that exist.
	ErrNoRegister = errors.New("pool: the register is missing")
	// ErrInvalid is returned for a name of the wrong form.
	ErrInvalid = errors.New("pool: invalid name")
	// ErrNotAllowed is returned for an app, or an ordinary workspace, that the host doesn't allow.
	ErrNotAllowed = errors.New("pool: not allowed on this host")
	// ErrFull is returned when a limit of the host is reached.
	ErrFull = errors.New("pool: full")
	// ErrConflict is returned for anything else than what is written already.
	ErrConflict = errors.New("pool: contradicts the enrolment")
	// ErrRemoved is returned for a workspace whose store is removed, or is being removed.
	ErrRemoved = errors.New("pool: the store is removed")
	// ErrNotFound is returned for a workspace without an enrolment.
	ErrNotFound = errors.New("pool: no such enrolment")
	// ErrListChanged is returned for a host's list that should replace another one than the present.
	ErrListChanged = errors.New("pool: the host's list was changed meanwhile")
)

// State is how far an enrolment is. It only moves on.
type State uint8

const (
	Reserved State = iota + 1 // it has its place, and maybe an identity
	Bound                     // the gateway confirmed it and the store is made: from now on a missing file is a loss
	Removing                  // the store's keys and files are going
	Removed                   // they are gone
)

// Entry is an enrolment. Everything but Broker and State is fixed when its place is taken, and Broker is written once.
type Entry struct {
	V         uint            `cbor:"v"`
	Workspace string          `cbor:"workspace"`
	ID        string          `cbor:"id"`
	App       string          `cbor:"app"`
	Ordinary  bool            `cbor:"ordinary"`
	Broker    string          `cbor:"broker"`
	KeySpace  string          `cbor:"key_space"`
	State     State           `cbor:"state"`
	Endings   *RemovalEndings `cbor:"endings,omitempty"`
}

// Limits are the host's.
type Limits struct {
	Stores     uint   `cbor:"stores"`      // enrolments that aren't removed
	Pending    uint   `cbor:"pending"`     // of these, not bound yet
	FreeBytes  uint64 `cbor:"free_bytes"`  // stays free on the disk
	StoreBytes uint64 `cbor:"store_bytes"` // set aside for each enrolment that isn't bound yet
}

// DefaultLimits fit one small host: a store in use takes less than 1 MiB of memory, and its file about 75 MiB when it has as many
// orders as it can keep.
var DefaultLimits = Limits{Stores: 500, Pending: 20, FreeBytes: 2 << 30, StoreBytes: 128 << 20}

const formatRegister = 1

var (
	bucketMeta   = []byte("meta")
	bucketApps   = []byte("apps")
	bucketCaps   = []byte("creation_caps") // by app: a dCBOR ceiling. An app without one has the default, read only
	bucketStores = []byte("stores")        // by workspace
	bucketFormer = []byte("former")        // by workspace and enrolment: what bucketStores had before the workspace got its next store
	bucketLists  = []byte("host_lists")    // the last changes of the host's list, by number (8 bytes, big-endian)

	keyFormat   = []byte("format")
	keyPool     = []byte("pool")
	keyLimits   = []byte("limits")
	keyOrdinary = []byte("ordinary")
	keyHostList = []byte("host_list") // dCBOR host-list, as a broker keeps its own (api/cddl/broker-local.cddl)
)

var (
	workspaceForm = regexp.MustCompile(`^wsp_[a-z2-7]{26}$`)
	appForm       = regexp.MustCompile(`^app_[a-z2-7]{26}$`)
)

// Register is the open register. It is safe for concurrent use.
type Register struct {
	db   *bolt.DB
	pool string
	free func() (uint64, error)
	busy func() func() // called when a write begins, and what it returns when it ended
}

// OpenRegister opens the register of the pool with this broker id. create makes a new one and refuses an existing file.
func OpenRegister(path, pool string, create bool) (*Register, error) {
	switch _, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist) && !create:
		return nil, ErrNoRegister
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("pool: register: %w", err)
	case err == nil && create:
		return nil, fmt.Errorf("pool: register: %w", fs.ErrExist)
	}
	db, err := store.OpenFile(path)
	if err != nil {
		return nil, fmt.Errorf("pool: register: %w", err)
	}
	r := &Register{db: db, pool: pool, free: func() (uint64, error) { return freeBytes(filepath.Dir(path)) }}
	if create {
		err = db.Update(r.make)
	} else {
		err = db.View(r.check)
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return r, nil
}

func (r *Register) make(tx *bolt.Tx) error {
	for _, b := range [][]byte{bucketMeta, bucketApps, bucketStores} {
		if _, err := tx.CreateBucket(b); err != nil {
			return err
		}
	}
	m := tx.Bucket(bucketMeta)
	return errors.Join(m.Put(keyFormat, []byte{formatRegister}), m.Put(keyPool, []byte(r.pool)), putLimits(tx, DefaultLimits))
}

func (r *Register) check(tx *bolt.Tx) error {
	m := tx.Bucket(bucketMeta)
	if m == nil || tx.Bucket(bucketApps) == nil || tx.Bucket(bucketStores) == nil || string(m.Get(keyFormat)) != string([]byte{formatRegister}) {
		return errors.New("pool: the file isn't a register this version knows")
	}
	if string(m.Get(keyPool)) != r.pool {
		return errors.New("pool: the register belongs to another pool")
	}
	return nil
}

// update runs a write, and tells busy how long it takes.
func (r *Register) update(fn func(*bolt.Tx) error) error {
	if r.busy != nil {
		defer r.busy()()
	}
	return r.db.Update(fn)
}

// Close closes the file.
func (r *Register) Close() error { return r.db.Close() }

// AllowApp puts an app on the host's list, or takes it off. Off the list it gets no new store.
func (r *Register) AllowApp(app string, allow bool) error {
	_, err := r.SetApp(app, allow, nil)
	return err
}

// SetApp is AllowApp, and sets the creation cap of all the app's stores. It returns the one before. Without limit that stays as it is,
// also for an app that goes off the list: the stores it has go on by it.
func (r *Register) SetApp(app string, allow bool, limit *brokerlocal.Ceiling) (was brokerlocal.Ceiling, err error) {
	if !appForm.MatchString(app) {
		return was, fmt.Errorf("%w: app", ErrInvalid)
	}
	var next []byte
	if limit != nil {
		if err := brokerlocal.ValidateCeiling(*limit); err != nil {
			return was, err
		}
		if next, err = brokerlocal.Marshal(*limit); err != nil {
			return was, err
		}
	}
	err = r.update(func(tx *bolt.Tx) error {
		// One that can't be read is replaced all the same, and doesn't keep an app from being refused.
		if was, err = capOf(tx, app); err != nil && next == nil && allow {
			return err
		}
		if next != nil {
			b, err := tx.CreateBucketIfNotExists(bucketCaps)
			if err != nil {
				return err
			}
			if err := b.Put([]byte(app), next); err != nil {
				return err
			}
		}
		if allow {
			return tx.Bucket(bucketApps).Put([]byte(app), []byte{1})
		}
		return tx.Bucket(bucketApps).Delete([]byte(app))
	})
	return was, err
}

// CreationCap returns the most that a connection made from now on in a store of this app may be allowed. When it can't be read that
// is the default, read only, with the error.
func (r *Register) CreationCap(app string) (c brokerlocal.Ceiling, err error) {
	err = r.db.View(func(tx *bolt.Tx) error { c, err = capOf(tx, app); return err })
	if err != nil {
		return brokerlocal.DefaultCreationCap(), err
	}
	return c, nil
}

func capOf(tx *bolt.Tx, app string) (brokerlocal.Ceiling, error) {
	c := brokerlocal.DefaultCreationCap()
	b := tx.Bucket(bucketCaps)
	if b == nil {
		return c, nil
	}
	v := b.Get([]byte(app))
	if v == nil {
		return c, nil
	}
	var set brokerlocal.Ceiling
	if err := dcbor.Unmarshal(v, &set); err != nil || brokerlocal.ValidateCeiling(set) != nil {
		return c, errors.New("pool: an app's creation cap in the register can't be read: set it again (pool managing-app allow APP, with --allow-changes or --allow-changes=false)")
	}
	return set, nil
}

// AllowOrdinary lets ordinary workspaces in, or no longer.
func (r *Register) AllowOrdinary(allow bool) error {
	return r.update(func(tx *bolt.Tx) error {
		if allow {
			return tx.Bucket(bucketMeta).Put(keyOrdinary, []byte{1})
		}
		return tx.Bucket(bucketMeta).Delete(keyOrdinary)
	})
}

// HostList returns the list of the pool's host, by which all its stores go (docs/design/40, The host's list). It is always a hosted
// one, with no product as long as none is set.
func (r *Register) HostList() (l brokerlocal.HostList, err error) {
	err = r.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketMeta).Get(keyHostList)
		if b == nil {
			l = brokerlocal.HostList{V: brokerlocal.Version, Hosted: true}
			return nil
		}
		l, err = brokerlocal.DecodeHostList(b)
		return err
	})
	if err != nil {
		return brokerlocal.HostList{}, fmt.Errorf("pool: the host's list: %w", err)
	}
	return l, nil
}

// keptLists is how many changes of the host's list stay for the stores that haven't noted them yet.
const keptLists = 100

type listChange struct {
	Prev []byte `cbor:"prev"`
	Next []byte `cbor:"next"`
}

// HostListNumber returns the number of the last change of the host's list, 0 before the first, also when the list can't be read.
func (r *Register) HostListNumber() (n uint64, err error) {
	err = r.db.View(func(tx *bolt.Tx) error { n, _, err = lastList(tx); return err })
	return n, err
}

// HostListChanges returns the last changes of the host's list, the oldest first.
func (r *Register) HostListChanges() (out []store.ListChange, err error) {
	err = r.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLists)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			c, err := readList(k, v)
			out = append(out, c)
			return err
		})
	})
	return out, err
}

func lastList(tx *bolt.Tx) (n uint64, digest []byte, err error) {
	if b := tx.Bucket(bucketLists); b != nil {
		if k, v := b.Cursor().Last(); k != nil {
			c, err := readList(k, v)
			return c.Number, c.Next, err
		}
	}
	none, err := brokerlocal.HostListDigest(brokerlocal.HostList{Hosted: true})
	return 0, none, err
}

func readList(k, v []byte) (store.ListChange, error) {
	var c listChange
	if err := dcbor.Unmarshal(v, &c); err != nil || len(k) != 8 || len(c.Prev) != sha256.Size || len(c.Next) != sha256.Size {
		return store.ListChange{}, errors.New("pool: a change of the host's list can't be read")
	}
	return store.ListChange{Number: binary.BigEndian.Uint64(k), Prev: c.Prev, Next: c.Next}, nil
}

// SetHostList replaces the host's list whose last change has the number at, one that can't be read too, and says whether that
// changed it. The change gets the next number in the same step, for the stores' change logs.
func (r *Register) SetHostList(l brokerlocal.HostList, at uint64) (changed bool, err error) {
	l.V, l.Hosted = brokerlocal.Version, true
	next, err := brokerlocal.MarshalHostList(l)
	if err != nil {
		return false, err
	}
	err = r.update(func(tx *bolt.Tx) error {
		n, prev, err := lastList(tx)
		if err != nil {
			return err
		}
		if n != at {
			return ErrListChanged
		}
		m := tx.Bucket(bucketMeta)
		old := m.Get(keyHostList)
		if bytes.Equal(old, next) || old == nil && len(l.Products) == 0 && len(l.OwnApps) == 0 && len(l.SignInServers) == 0 {
			return nil
		}
		changed = true
		digest := sha256.Sum256(next)
		v, err := dcbor.Marshal(listChange{Prev: prev, Next: digest[:]})
		if err != nil {
			return err
		}
		lists, err := tx.CreateBucketIfNotExists(bucketLists)
		if err != nil {
			return err
		}
		if n >= keptLists {
			if err := lists.Delete(binary.BigEndian.AppendUint64(nil, n+1-keptLists)); err != nil {
				return err
			}
		}
		return errors.Join(lists.Put(binary.BigEndian.AppendUint64(nil, n+1), v), m.Put(keyHostList, next))
	})
	return changed && err == nil, err
}

// SetLimits replaces the host's limits. What is enrolled stays.
func (r *Register) SetLimits(l Limits) error {
	return r.update(func(tx *bolt.Tx) error { return putLimits(tx, l) })
}

func putLimits(tx *bolt.Tx, l Limits) error {
	b, err := dcbor.Marshal(l)
	if err != nil {
		return err
	}
	return tx.Bucket(bucketMeta).Put(keyLimits, b)
}

// Reserve returns the workspace's enrolment, and takes a place for a new one if there is none. app is empty for an ordinary
// workspace. After a removed enrolment there is another one only for who names that one in after.
func (r *Register) Reserve(workspace, app, after string) (Entry, error) {
	if !workspaceForm.MatchString(workspace) || app != "" && !appForm.MatchString(app) {
		return Entry{}, ErrInvalid
	}
	free, freeErr := r.free() // outside the transaction: a disk that hangs must not hold it
	var e Entry
	err := r.update(func(tx *bolt.Tx) error {
		have, ok, err := get(tx, workspace)
		switch {
		case err != nil:
			return err
		case ok && (have.State == Removing || have.State == Removed && have.ID != after):
			return ErrRemoved
		case ok && (have.App != app || have.State != Removed && have.ID == after):
			return ErrConflict
		case ok && have.State != Removed:
			e = have
			return nil
		case app == "" && tx.Bucket(bucketMeta).Get(keyOrdinary) == nil, app != "" && tx.Bucket(bucketApps).Get([]byte(app)) == nil:
			return ErrNotAllowed
		case freeErr != nil:
			return fmt.Errorf("pool: free disk space: %w", freeErr)
		}
		if former, err := formerOf(tx, workspace); err != nil {
			return err
		} else if !ok && len(former) > 0 && !slices.ContainsFunc(former, func(f Entry) bool { return f.ID == after }) {
			return ErrRemoved // the next one was dropped
		}
		if err := room(tx, free); err != nil {
			return err
		}
		if ok {
			if err := putFormer(tx, have); err != nil {
				return err
			}
		}
		e = Entry{V: 1, Workspace: workspace, ID: newID(), App: app, Ordinary: app == "", KeySpace: store.NewKeySpace(), State: Reserved}
		return put(tx, e)
	})
	if err != nil {
		return Entry{}, err
	}
	return e, nil
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24+)
	return "enr_" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
}

// room returns ErrFull if one more enrolment would pass a limit.
func room(tx *bolt.Tx, free uint64) error {
	var l Limits
	if err := dcbor.Unmarshal(tx.Bucket(bucketMeta).Get(keyLimits), &l); err != nil {
		return fmt.Errorf("pool: limits: %w", err)
	}
	var stores, pending uint
	if err := tx.Bucket(bucketStores).ForEach(func(k, _ []byte) error {
		e, _, err := get(tx, string(k))
		if e.State < Removed {
			stores++
		}
		if e.State == Reserved {
			pending++
		}
		return err
	}); err != nil {
		return err
	}
	switch {
	case stores >= l.Stores:
		return fmt.Errorf("%w: %d stores", ErrFull, stores)
	case pending >= l.Pending:
		return fmt.Errorf("%w: %d enrolments under way", ErrFull, pending)
	case free < l.FreeBytes || (free-l.FreeBytes)/max(l.StoreBytes, 1) < uint64(pending)+1:
		return fmt.Errorf("%w: too little free disk space", ErrFull)
	}
	return nil
}

func get(tx *bolt.Tx, workspace string) (Entry, bool, error) {
	v := tx.Bucket(bucketStores).Get([]byte(workspace))
	if v == nil {
		return Entry{}, false, nil
	}
	var e Entry
	if err := dcbor.Unmarshal(v, &e); err != nil || e.V != 1 || e.Workspace != workspace || e.State < Reserved || e.State > Removed {
		return Entry{}, false, errors.New("pool: an enrolment in the register is damaged")
	}
	return e, true, nil
}

func put(tx *bolt.Tx, e Entry) error {
	b, err := dcbor.Marshal(e)
	if err != nil {
		return err
	}
	return tx.Bucket(bucketStores).Put([]byte(e.Workspace), b)
}

func putFormer(tx *bolt.Tx, e Entry) error {
	former, err := tx.CreateBucketIfNotExists(bucketFormer)
	if err != nil {
		return err
	}
	b, err := dcbor.Marshal(e)
	if err != nil {
		return err
	}
	return former.Put([]byte(e.Workspace+"/"+e.ID), b)
}

func formerOf(tx *bolt.Tx, workspace string) (out []Entry, err error) {
	former := tx.Bucket(bucketFormer)
	if former == nil {
		return nil, nil
	}
	c, prefix := former.Cursor(), []byte(workspace+"/")
	for k, v := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, v = c.Next() {
		var e Entry
		if err := dcbor.Unmarshal(v, &e); err != nil || e.V != 1 || string(k) != e.Workspace+"/"+e.ID {
			return nil, errors.New("pool: a former enrolment in the register is damaged")
		}
		out = append(out, e)
	}
	return out, nil
}

// Former returns the removed enrolments that the workspace had before its present one.
func (r *Register) Former(workspace string) (out []Entry, err error) {
	err = r.db.View(func(tx *bolt.Tx) error { out, err = formerOf(tx, workspace); return err })
	return out, err
}

// Get returns a workspace's enrolment, a removed one too.
func (r *Register) Get(workspace string) (e Entry, ok bool, err error) {
	err = r.db.View(func(tx *bolt.Tx) error { e, ok, err = get(tx, workspace); return err })
	return e, ok, err
}

// All returns every enrolment, the removed ones too.
func (r *Register) All() (out []Entry, err error) {
	err = r.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketStores).ForEach(func(k, _ []byte) error {
			e, _, err := get(tx, string(k))
			out = append(out, e)
			return err
		})
	})
	return out, err
}

// Adopt writes the enrolment of a store that is there without one, or over a place that was only reserved, by this enrolment or by an
// earlier one: the register is older than the store's folder. The limits don't count, because nothing new is taken.
func (r *Register) Adopt(e Entry) error {
	if !workspaceForm.MatchString(e.Workspace) || e.ID == "" || e.Broker == "" || e.State != Reserved && e.State != Bound ||
		e.Ordinary != (e.App == "") || e.App != "" && !appForm.MatchString(e.App) {
		return ErrInvalid
	}
	return r.update(func(tx *bolt.Tx) error {
		if have, ok, err := get(tx, e.Workspace); err != nil {
			return err
		} else if ok {
			switch {
			case have.State >= Removing:
				return ErrRemoved
			case have.State != Reserved || have.ID == e.ID && e.State != Bound:
				return ErrConflict
			}
		}
		if former, err := formerOf(tx, e.Workspace); err != nil {
			return err
		} else if slices.ContainsFunc(former, func(f Entry) bool { return f.ID == e.ID }) {
			return ErrRemoved
		}
		return put(tx, e)
	})
}

// Settings are what the host decided.
type Settings struct {
	Apps     []string
	Caps     map[string]brokerlocal.Ceiling // of the apps whose creation cap was set, also of one that gets no new store any more
	BadCaps  []string                       // the apps in Caps whose cap can't be read, so that it is the default there
	Ordinary bool
	Limits   Limits
}

// Settings returns the host's decisions.
func (r *Register) Settings() (s Settings, err error) {
	err = r.db.View(func(tx *bolt.Tx) error {
		s.Ordinary = tx.Bucket(bucketMeta).Get(keyOrdinary) != nil
		if err := dcbor.Unmarshal(tx.Bucket(bucketMeta).Get(keyLimits), &s.Limits); err != nil {
			return fmt.Errorf("pool: limits: %w", err)
		}
		if b := tx.Bucket(bucketCaps); b != nil {
			s.Caps = map[string]brokerlocal.Ceiling{}
			if err := b.ForEach(func(k, _ []byte) error {
				c, err := capOf(tx, string(k))
				if s.Caps[string(k)] = c; err != nil { // read only then, which is how the stores take it
					s.BadCaps = append(s.BadCaps, string(k))
				}
				return nil
			}); err != nil {
				return err
			}
		}
		return tx.Bucket(bucketApps).ForEach(func(k, _ []byte) error { s.Apps = append(s.Apps, string(k)); return nil })
	})
	return s, err
}

// Enrolment is what the workspace's store is made with and opened with.
func (r *Register) Enrolment(e Entry) store.Enrolment {
	return store.Enrolment{ID: e.ID, Pool: r.pool, Broker: e.Broker, App: e.App, Ordinary: e.Ordinary, KeySpace: e.KeySpace}
}

// change reads an enrolment, lets fn change it, and writes it back.
func (r *Register) change(workspace string, fn func(*Entry) error) error {
	return r.update(func(tx *bolt.Tx) error {
		e, ok, err := get(tx, workspace)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		was := e
		if err := fn(&e); err != nil || e == was {
			return err
		}
		return put(tx, e)
	})
}

// SetBroker fixes the store's broker id.
func (r *Register) SetBroker(workspace, broker string) error {
	return r.change(workspace, func(e *Entry) error {
		switch {
		case e.State >= Removing:
			return ErrRemoved
		case broker == "" || e.Broker != "" && e.Broker != broker:
			return ErrConflict
		}
		e.Broker = broker
		return nil
	})
}

// Bind notes that the gateway confirmed the enrolment and the store is made. From then on nothing makes it anew.
func (r *Register) Bind(workspace string) error {
	return r.change(workspace, func(e *Entry) error {
		switch {
		case e.State >= Removing:
			return ErrRemoved
		case e.Broker == "":
			return ErrConflict
		}
		e.State = Bound
		return nil
	})
}

// Drop forgets an enrolment that isn't bound, and frees its place.
func (r *Register) Drop(workspace string) error {
	return r.update(func(tx *bolt.Tx) error {
		e, ok, err := get(tx, workspace)
		if err != nil || !ok {
			return err
		}
		if e.State != Reserved {
			return ErrConflict
		}
		return tx.Bucket(bucketStores).Delete([]byte(workspace))
	})
}

// Removing notes that the store goes, before anything of it does.
func (r *Register) Removing(workspace string) error {
	return r.change(workspace, func(e *Entry) error { e.State = max(e.State, Removing); return nil })
}

// Removed notes that nothing of the store is left.
func (r *Register) Removed(workspace string) error {
	return r.change(workspace, func(e *Entry) error {
		if e.State < Removing {
			return ErrConflict
		}
		e.State = Removed
		return nil
	})
}

// RemovalEndings is the terminal metadata returned with an already removed store; never a secret or a pending job.
type RemovalEndings struct {
	Items []ConnectionEnding `cbor:"items"`
}
type ConnectionEnding = poolwire.AccessEnding

func (r *Register) RecordEndings(workspace string, items []ConnectionEnding) error {
	return r.change(workspace, func(e *Entry) error {
		if e.State != Removing {
			return ErrConflict
		}
		e.Endings = &RemovalEndings{Items: slices.Clone(items)}
		return nil
	})
}
