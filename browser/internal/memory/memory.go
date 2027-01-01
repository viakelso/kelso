// Package memory is what a browser host must not forget (38 What the host remembers): the wanted state of every profile
// with its number, the sessions a browser was started for, and the events that the gateway doesn't have yet.
//
// It is one bbolt file on a local disk. Each change is one transaction, and it is on the disk before the call returns.
package memory

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sync"

	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

var (
	// ErrLost says that the host has forgotten something, so it can't tell which sessions have run.
	ErrLost = errors.New("memory: the host can't tell any more which sessions it has started, so it starts none. " +
		"Its key and its profiles stay, and a copy from a backup doesn't help; the way back, which the gateway confirms, isn't built yet")
	// ErrStarted says that a browser was started for the session before.
	ErrStarted = errors.New("memory: the session has had its browser")
	// ErrUnconfirmed says that the gateway hasn't confirmed this copy yet. It could be an old one.
	ErrUnconfirmed = errors.New("memory: the gateway hasn't confirmed yet that this is the newest copy")
	// ErrInvalid says that a wanted state can't be one: a malformed id, or a number that isn't higher than the last.
	ErrInvalid = errors.New("memory: not a wanted state")
	// ErrFull says that a limit is reached. What was to be kept must not happen.
	ErrFull = errors.New("memory: no room for more")
	// ErrStuck says that a change may or may not have reached the disk. Nothing changes any more until the memory is
	// opened again, which shows what is there.
	ErrStuck = errors.New("memory: a change may not have reached the disk; restart the host")
	// ErrClosed says that the memory may belong to another process by now.
	ErrClosed = errors.New("memory: closed")
)

// limits keep the file and this process small. At a limit something new is refused, and nothing old is deleted.
type limits struct {
	profiles, sessions, events int // how many
	want, event                int // bytes of one
}

var usual = limits{profiles: 1000, sessions: 500_000, events: 10_000, want: 64 << 10, event: 2 << 10}

var idForm = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Profile is what the host knows of a profile.
type Profile struct {
	Want *v1.Want
	// Failure is how it went: 0 as long as nothing went wrong.
	Failure v1.Failure
}

// Memory is safe for concurrent use.
type Memory struct {
	dir string
	max limits

	disk   sync.Mutex // held during a change, and taken before mu
	db     *bolt.DB
	stuck  bool
	closed bool
	// confirmed: the gateway has said to this process how far it has the host's events, and that isn't further than this copy.
	// It is never on the disk: an old copy would bring it along.
	confirmed bool

	// What the file has, changed only after a commit and with both locks. mu is never held during a file operation.
	mu       sync.Mutex
	profiles map[string]Profile
	started  map[string]bool
	waiting  []*v1.Event
	last     uint64 // the highest number of an event, ever
	lost     bool
}

// Close gives the file to the next process. After that nothing can be changed here.
func (m *Memory) Close() error {
	m.disk.Lock()
	defer m.disk.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	if err := m.db.Close(); err != nil {
		return fmt.Errorf("memory: %w", err)
	}
	return nil
}

// Profiles are the ids of those the host has a number for.
func (m *Memory) Profiles() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Sorted(maps.Keys(m.profiles))
}

// Profile is what the host knows of one. Its Want is for reading only.
func (m *Memory) Profile(id string) (Profile, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.profiles[id]
	return p, ok
}

// Started reports whether a browser was ever started for a session.
func (m *Memory) Started(session string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.started[session]
}

// Set keeps a new wanted state, which must have a higher number than the profile's last. start says that a browser is about
// to be started for it: Set returns ErrStarted if the session has had one, ErrLost if the host can't tell, and
// ErrUnconfirmed if it can't tell yet.
func (m *Memory) Set(w *v1.Want, start bool) error {
	id, session := w.GetProfileId(), w.GetRunning().GetSessionId()
	if !idForm.MatchString(id) || w.GetRunning() != nil && !idForm.MatchString(session) || start && w.GetRunning() == nil {
		return ErrInvalid
	}
	p := Profile{Want: proto.CloneOf(w)}
	b, err := p.encode()
	if err != nil {
		return err
	}
	m.disk.Lock()
	defer m.disk.Unlock()
	have, there := m.profiles[id]
	switch {
	case w.GetNumber() <= have.Want.GetNumber():
		return ErrInvalid
	case start && m.lost:
		return ErrLost
	case start && m.started[session]:
		return ErrStarted
	case start && !m.confirmed:
		return ErrUnconfirmed
	case len(b) > m.max.want, !there && len(m.profiles) >= m.max.profiles, start && len(m.started) >= m.max.sessions:
		return ErrFull
	}
	// The session is kept for good: there is no time after which an old copy of a gateway's database can't ask for it again.
	return m.change(func(c *change) {
		c.put(profiles, []byte(id), b)
		if start {
			c.put(sessions, []byte(session), []byte(id))
		}
	}, func() {
		m.profiles[id] = p
		if start {
			m.started[session] = true
		}
	})
}

// Fail keeps how the wanted state with this number went.
func (m *Memory) Fail(profile string, number uint64, f v1.Failure) error {
	m.disk.Lock()
	defer m.disk.Unlock()
	p, ok := m.profiles[profile]
	if !ok || p.Want.GetNumber() != number {
		return errors.New("memory: not the profile's number")
	}
	p.Failure = f
	b, err := p.encode()
	if err != nil {
		return err
	}
	return m.change(func(c *change) { c.put(profiles, []byte(profile), b) }, func() { m.profiles[profile] = p })
}

// Forget deletes the wanted state of every profile, the sessions that were started and the events that wait: at the end of
// the workspace, when no browser runs any more (38 The end of a workspace). The numbers of events go on from where they
// were. What bbolt frees stays in the file until it is written over.
func (m *Memory) Forget() error {
	m.disk.Lock()
	defer m.disk.Unlock()
	return m.change(func(c *change) {
		for id := range m.profiles {
			c.put(profiles, []byte(id), nil)
		}
		for session := range m.started {
			c.put(sessions, []byte(session), nil)
		}
		for _, e := range m.waiting {
			c.put(events, number(e.GetSequence()), nil)
		}
	}, func() {
		clear(m.profiles)
		clear(m.started)
		m.waiting = nil
	})
}

// Add numbers an event and keeps it until the gateway confirms it. Whoever caused it hears of success only after that. It
// returns ErrUnconfirmed as Set does: an old copy would give numbers again, and could catch up with the gateway's unnoticed.
func (m *Memory) Add(e *v1.Event) (*v1.Event, error) {
	e = proto.CloneOf(e)
	if f := e.GetFileMoved(); f != nil {
		f.Origin = origin(f.GetOrigin())
	}
	m.disk.Lock()
	defer m.disk.Unlock()
	if !m.confirmed {
		return nil, ErrUnconfirmed
	}
	e.Sequence = m.last + 1
	b, err := proto.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("memory: %w", err)
	}
	if len(m.waiting) >= m.max.events || len(b) > m.max.event {
		return nil, ErrFull
	}
	if err := m.change(func(c *change) {
		c.put(events, number(e.Sequence), b)
		c.put(about, last, number(e.Sequence)) // its number must not come again, also when the event is gone
	}, func() { m.waiting, m.last = append(m.waiting, e), e.Sequence }); err != nil {
		return nil, err
	}
	return e, nil
}

// origin is an address without everything that could be private: only scheme, host and port stay.
func origin(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}

// Events are those that the gateway hasn't confirmed, for reading only.
func (m *Memory) Events() []*v1.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.waiting)
}

// Confirm takes the highest number of an event that the gateway has, and forgets the events up to there. Only after that can
// anything start in this process. It returns ErrLost if this host has never made that many: then its memory is an old copy,
// and stays lost. A lower number than an earlier one is fine: the gateway was restored from a backup, and the host is ahead.
func (m *Memory) Confirm(n uint64) error {
	m.disk.Lock()
	defer m.disk.Unlock()
	if n > m.last {
		return m.lose()
	}
	if m.closed {
		return ErrClosed
	}
	m.confirmed = !m.lost
	done := 0
	for done < len(m.waiting) && m.waiting[done].GetSequence() <= n {
		done++
	}
	if done == 0 {
		return nil
	}
	return m.change(func(c *change) {
		for _, e := range m.waiting[:done] {
			c.put(events, number(e.GetSequence()), nil)
		}
	}, func() { m.waiting = slices.Clone(m.waiting[done:]) })
}

// lose makes sure that no browser starts any more, also after a restart. The caller holds m.disk.
func (m *Memory) lose() error {
	if m.closed {
		return ErrClosed
	}
	if m.lost {
		return ErrLost
	}
	err := m.change(func(c *change) { c.put(about, lost, []byte{1}) }, func() {})
	m.mu.Lock()
	m.lost = true
	m.mu.Unlock()
	if err != nil { // The next process must not find the file. If that fails too, it still needs the gateway's word first
		err = errors.Join(err, os.Rename(file(m.dir), file(m.dir)+".lost"), syncDir(m.dir))
	}
	return errors.Join(ErrLost, err)
}

// change is one transaction. sum is over everything that the file has.
type change struct {
	tx  *bolt.Tx
	sum sum
	err error // the first one
}

// put sets the value of a key; nil removes it.
func (c *change) put(bucket, key, value []byte) {
	if c.err != nil {
		return
	}
	b := c.tx.Bucket(bucket)
	if old := b.Get(key); old != nil {
		c.sum.turn(bucket, key, old)
	}
	if value == nil {
		c.err = b.Delete(key)
		return
	}
	c.sum.turn(bucket, key, value)
	c.err = b.Put(key, value)
}

// change writes what do puts, and then lets done change what this process knows. The caller holds m.disk.
func (m *Memory) change(do func(*change), done func()) error {
	switch {
	case m.closed:
		return ErrClosed
	case m.stuck:
		return ErrStuck
	}
	if err := commit(m.db, do); err != nil {
		// The new state can be on the disk all the same. Another change on top of the old one would undo it.
		m.stuck = true
		return fmt.Errorf("%w: %w", ErrStuck, err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	done()
	return nil
}

func commit(db *bolt.DB, do func(*change)) error {
	return db.Update(func(tx *bolt.Tx) error {
		c := &change{tx: tx}
		copy(c.sum[:], tx.Bucket(whole).Get(whole))
		do(c)
		if c.err != nil {
			return c.err
		}
		return tx.Bucket(whole).Put(whole, c.sum[:])
	})
}

func number(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// encode doesn't use JSON for the wanted state, which would drop the fields that only a newer gateway knows.
func (p Profile) encode() ([]byte, error) {
	b, err := proto.MarshalOptions{}.MarshalAppend(binary.BigEndian.AppendUint32(nil, uint32(p.Failure)), p.Want) //nolint:gosec // an enum
	if err != nil {
		return nil, fmt.Errorf("memory: %w", err)
	}
	return b, nil
}

func decode(b []byte) (p Profile, err error) {
	if len(b) < 4 {
		return p, errors.New("too short")
	}
	p = Profile{Want: &v1.Want{}, Failure: v1.Failure(binary.BigEndian.Uint32(b))} //nolint:gosec // an enum
	return p, proto.Unmarshal(b[4:], p.Want)
}
