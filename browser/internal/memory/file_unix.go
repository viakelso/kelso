//go:build unix

package memory

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
	"google.golang.org/protobuf/proto"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

// ErrOpen is returned while another process has the memory open.
var ErrOpen = errors.New("memory: another process has it open")

// The buckets of the file, and the keys of "about". This is the format, version 1.
var (
	profiles = []byte("profiles") // id → how it went and the wanted state
	sessions = []byte("sessions") // id → the profile's id
	events   = []byte("events")   // number → event
	about    = []byte("about")
	whole    = []byte("whole") // one key: the sum over everything else

	format = []byte("format")
	last   = []byte("last") // the highest number of an event
	lost   = []byte("lost")
)

const version = 1

// tryLock makes bbolt try the file's lock once: it gives up when the timeout is shorter than its retry interval, and 0
// would wait without end.
const tryLock = time.Nanosecond

func file(dir string) string { return filepath.Join(dir, "memory.db") }

// sum is over a set of records, in any order. bbolt has a checksum only for its two header pages, so without this a record
// that is missing, damaged or from an earlier time could go unnoticed, and a session would start again.
type sum [sha256.Size]byte

// turn takes a record in, or out if it is in.
func (s *sum) turn(bucket, key, value []byte) {
	h := sha256.New()
	for _, b := range [][]byte{bucket, key, value} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
		h.Write(b)
	}
	for i, b := range h.Sum(nil) {
		s[i] ^= b
	}
}

// Create makes the memory of a host that has just been enrolled, in a folder that is empty or doesn't exist yet. If it
// fails, the folder has to be emptied before the next try.
func Create(dir string) error {
	err := os.Mkdir(dir, 0o700)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("memory: %w", err)
	}
	if err := private(dir); err != nil {
		return err
	}
	if there, err := os.ReadDir(dir); err != nil {
		return fmt.Errorf("memory: %w", err)
	} else if len(there) > 0 {
		return fmt.Errorf("memory: %s isn't empty", dir)
	}
	db, err := openFile(dir, os.O_CREATE|os.O_EXCL, new(*os.File))
	if err != nil {
		return fmt.Errorf("memory: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{profiles, sessions, events, about, whole} {
			if _, err := tx.CreateBucket(b); err != nil {
				return err
			}
		}
		return tx.Bucket(whole).Put(whole, make([]byte, len(sum{})))
	})
	if err == nil { // last: a file without a format is no memory
		err = commit(db, func(c *change) {
			c.put(about, last, number(0))
			c.put(about, format, []byte{version})
		})
	}
	if err = errors.Join(err, db.Close(), syncDir(dir), syncDir(filepath.Dir(dir))); err != nil {
		return fmt.Errorf("memory: %w", err)
	}
	return nil
}

// Open reads the memory in dir, all of it. It returns ErrLost if there is none, or if anything of it is missing or damaged:
// only an enrolment makes a new one.
func Open(dir string) (*Memory, error) {
	if err := private(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, ErrLost
	} else if err != nil {
		return nil, err
	}
	m := &Memory{dir: dir, max: usual, profiles: map[string]Profile{}, started: map[string]bool{}}
	var f *os.File
	err := guarded(func() (err error) {
		if m.db, err = openFile(dir, 0, &f); err != nil {
			return err
		}
		if err := headers(f); err != nil {
			return err
		}
		return m.db.View(m.read)
	})
	if err == nil {
		return m, nil
	}
	if m.db != nil {
		_ = m.db.Close()
	} else if f != nil { // bbolt has panicked, and what it has mapped of the file would keep the lock
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
	var system syscall.Errno
	switch {
	case errors.Is(err, bolterrors.ErrTimeout):
		return nil, ErrOpen
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, ErrLost):
		return nil, ErrLost
	case errors.Is(err, errNotPrivate), errors.Is(err, errVersion), errors.As(err, &system):
		return nil, fmt.Errorf("memory: %w", err)
	}
	return nil, fmt.Errorf("%w (%s can't be read completely: %w)", ErrLost, file(dir), err)
}

// guarded turns a crash of do into an error: bbolt trusts a damaged file and follows it anywhere.
func guarded(do func() error) (err error) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("damaged: %v", r)
		}
	}()
	return do()
}

// openFile sets opened as soon as the file is open: bbolt closes nothing when it panics after that.
func openFile(dir string, flags int, opened **os.File) (*bolt.DB, error) {
	return bolt.Open(file(dir), 0o600, &bolt.Options{Timeout: tryLock, FreelistType: bolt.FreelistMapType,
		OpenFile: func(path string, flag int, mode os.FileMode) (*os.File, error) {
			f, err := os.OpenFile(path, flag&^os.O_CREATE|flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, mode) //nolint:gosec // the host's own folder
			if errors.Is(err, syscall.ELOOP) {
				return nil, fmt.Errorf("%s: %w", path, errNotPrivate)
			}
			if err != nil {
				return nil, err
			}
			i, err := f.Stat()
			switch {
			case err != nil:
			case !i.Mode().IsRegular() || !own(i):
				err = fmt.Errorf("%s: %w", path, errNotPrivate)
			default:
				*opened = f
				return f, nil
			}
			_ = f.Close()
			return nil, err
		}})
}

// headers refuses a file with only one good header page. bbolt would go on with the other one, which is the state before the
// last change. A power cut doesn't leave such a page: what counts of it fits in one sector. It also looks at the pages that
// bbolt's own check takes for good without a look: there it would end this process instead of returning an error.
func headers(f *os.File) error {
	const start, size = 16, 56 // in a page: where the header starts, and what its checksum covers
	const header, freelist = 4, 16
	var page, change, free uint64
	word := binary.NativeEndian.Uint64
	is := func(b []byte, id uint64, kind uint16) bool {
		return word(b) == id && binary.NativeEndian.Uint16(b[8:]) == kind
	}
	for n := range uint64(2) {
		b := make([]byte, start+size+8)
		if _, err := f.ReadAt(b, int64(n*page)); err != nil { //nolint:gosec // the second page
			return err
		}
		h := fnv.New64a()
		h.Write(b[start : start+size])
		if h.Sum64() != word(b[start+size:]) || !is(b, n, header) {
			return errors.New("a header page is damaged")
		}
		page = uint64(binary.NativeEndian.Uint32(b[start+8:]))
		if c := word(b[start+48:]); c >= change {
			change, free = c, word(b[start+32:])
		}
	}
	b := make([]byte, start)
	if _, err := f.ReadAt(b, int64(free*page)); err != nil { //nolint:gosec // the header is good
		return err
	}
	if !is(b, free, freelist) {
		return errors.New("the list of free pages is damaged")
	}
	return nil
}

// read takes everything in, and refuses a file that isn't whole.
func (m *Memory) read(tx *bolt.Tx) error {
	b := tx.Bucket(about)
	if b == nil {
		return errors.New("not finished")
	}
	switch v := b.Get(format); {
	case len(v) != 1:
		return errors.New("not finished")
	case v[0] != version:
		return fmt.Errorf("%s: %w (%d)", file(m.dir), errVersion, v[0])
	}
	var got sum
	for _, name := range [][]byte{profiles, sessions, events, about} {
		b := tx.Bucket(name)
		if b == nil {
			return errors.New("a part is missing")
		}
		if err := b.ForEach(func(k, v []byte) error {
			got.turn(name, k, v)
			return m.take(name, k, v)
		}); err != nil {
			return err
		}
	}
	if b = tx.Bucket(whole); b == nil {
		return errors.New("a part is missing")
	}
	records := 0
	if err := b.ForEach(func(k, v []byte) error { // not Get, which can find the sum in a bucket that is damaged around it
		records++
		if !bytes.Equal(k, whole) || !bytes.Equal(v, got[:]) {
			return errors.New("something is missing or damaged")
		}
		return nil
	}); err != nil {
		return err
	}
	if records == 0 {
		return errors.New("something is missing or damaged")
	}
	if m.lost {
		return ErrLost
	}
	// The pages that bbolt takes for free are in no record. One that isn't free would be written over later.
	if err := lengths(tx); err != nil {
		return err
	}
	var err error
	for e := range tx.Check() {
		err = e
	}
	return err
}

// lengths refuses a page that goes on past the end or into a free page. bbolt's check would count up to there for the first,
// and doesn't see the second.
func lengths(tx *bolt.Tx) error {
	end, more := int(tx.Size())/tx.DB().Info().PageSize, 0
	for id := range end {
		p, err := tx.Page(id)
		switch {
		case err != nil:
			return err
		case more > 0 && p.Type != "free":
			more--
		case more > 0 || p.Type != "free" && id+p.OverflowCount >= end:
			return errors.New("a page is too long")
		case p.Type != "free":
			more = p.OverflowCount
		}
	}
	return nil
}

func (m *Memory) take(bucket, k, v []byte) (err error) {
	switch {
	case bytes.Equal(bucket, profiles):
		m.profiles[string(k)], err = decode(v)
	case bytes.Equal(bucket, sessions):
		m.started[string(k)] = true
	case bytes.Equal(bucket, events):
		e := &v1.Event{}
		err = proto.Unmarshal(v, e)
		m.waiting = append(m.waiting, e)
	case bytes.Equal(k, last) && len(v) == 8:
		m.last = binary.BigEndian.Uint64(v)
	case bytes.Equal(k, lost):
		m.lost = true
	}
	return err
}

var (
	errNotPrivate = errors.New("it must belong to the user of this process, be closed to everybody else (0700, its files 0600) and be no link")
	errVersion    = errors.New("another version of kelso-browserd has written it")
)

// private refuses a folder where somebody else could put another file in place of the memory.
func private(dir string) error {
	i, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("memory: %w", err)
	}
	if !i.IsDir() || !own(i) {
		return fmt.Errorf("memory: %s: %w", dir, errNotPrivate)
	}
	return nil
}

func own(i fs.FileInfo) bool {
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid() && i.Mode().Perm()&0o077 == 0
}

// syncDir returns once the names in a folder are on the disk.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the host's own folder
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
