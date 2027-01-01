// Package journal keeps what agents did in the browsers of this host: a line per command and two per file, for as long
// as the audit log (38 The journal). It holds no content, only what cdp.Record and transfer.Moved allow.
//
// Two things it rests on and can't check: its folder is on a local disk, because the lock that keeps a second process out
// may not hold on a network disk, and the clock is right.
package journal

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/browser/internal/cdp"
	"viakelso.com/kelso/browser/internal/transfer"
	"viakelso.com/kelso/pkg/clock"
)

const (
	// Share is what one session may write, about 400,000 commands. Total is what the whole journal may hold.
	Share = 64 << 20
	Total = 8 << 30
	// Keep is how long a line is kept at least, if the clock is right. The guard against a wrong one is only a help.
	Keep = 400 * 24 * time.Hour

	least    = 4 << 10             // what a file counts at least, or empty ones would come together without end
	length   = 24 * time.Hour      // no session is longer, so none writes later than this after its start
	doubt    = 30 * 24 * time.Hour // further than this from the last time seen, a clock is in doubt. Smaller jumps can add up
	patience = 2 * time.Second     // for the disk. Whoever takes control waits for the line that is being written
)

var (
	// ErrShare says that a session has written its share. It must end.
	ErrShare = errors.New("journal: the session has written its share")
	// ErrFull says that no other session may start. The journal never makes room by deleting early, because an agent could
	// flush out its own traces then.
	ErrFull = errors.New("journal: full")
	// ErrDisk says that the disk doesn't answer. Until it does, no session starts.
	ErrDisk = errors.New("journal: the disk doesn't answer")
	// ErrOwner says that another process has this journal open.
	ErrOwner = errors.New("journal: another process has it open")
	// ErrClock says that nothing is deleted until the operator has confirmed the clock.
	ErrClock = errors.New("journal: the clock is far from the last time seen, so nothing is deleted until it is confirmed")

	errClosed = errors.New("journal: closed")
)

type limits struct{ share, total, least int64 }

// Journal is a folder with a file per session. Only one process has it open, if the folder is on a local disk.
type Journal struct {
	limits
	dir      string
	clock    clock.Clock
	patience time.Duration
	lock     *os.File // holds the last time seen, too
	create   func(path string) (io.WriteCloser, error)
	remove   func(path string) error

	// mu is never held during a file operation: every session needs it to end.
	mu     sync.Mutex
	files  map[string][]*file // by session. There is one each, unless somebody put another one into the folder
	used   int64              // the charges of all files
	seen   time.Time          // the last time the clock was believed; zero if nobody knows
	saved  time.Time          // what the lock file says about it
	saving bool
	busy   int // file operations under way
	unsure int // those of them that nobody waits for any more
	closed bool
}

type file struct {
	name   string
	from   time.Time
	charge int64
	held   bool // a session writes it, or it is being deleted
}

const (
	stamp    = "20060102T150405Z"
	lockName = "lock"
)

var (
	idForm   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	fileForm = regexp.MustCompile(`^([0-9]{8}T[0-9]{6}Z)-([A-Za-z0-9_-]{1,64})\.jsonl$`)
)

// Open opens the journal in dir, and makes the folder if it isn't there. Other files in it are left alone. It returns
// ErrOwner while another process has it open. dir must be on a local disk.
func Open(dir string, c clock.Clock) (*Journal, error) {
	return with(limits{Share, Total, least}, dir, c)
}

func with(most limits, dir string, c clock.Clock) (*Journal, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	l, err := lock(filepath.Join(dir, lockName))
	if err != nil {
		return nil, err
	}
	j := &Journal{limits: most, dir: dir, clock: c, patience: patience, lock: l,
		create: func(path string) (io.WriteCloser, error) {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600) //nolint:gosec // Start chose the name
			if err != nil {
				return nil, err
			}
			// Without this a crash of the machine could lose the file, and with it lines that were put on the disk.
			if err := syncFolder(dir); err != nil {
				return nil, errors.Join(err, f.Close(), os.Remove(path))
			}
			return f, nil
		},
		remove: os.Remove, files: map[string][]*file{}}
	if err := j.scan(); err != nil {
		_ = l.Close()
		return nil, fmt.Errorf("journal: %w", err)
	}
	return j, nil
}

func syncFolder(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the journal's own
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func (j *Journal) scan() error {
	entries, err := os.ReadDir(j.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		m := fileForm.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		from, err := time.Parse(stamp, m[1])
		if err != nil {
			continue
		}
		i, err := e.Info()
		if err != nil {
			return err
		}
		f := &file{name: e.Name(), from: from, charge: max(i.Size(), j.least)}
		j.files[m[2]] = append(j.files[m[2]], f)
		j.used += f.charge
	}
	b := make([]byte, len(stamp))
	if _, err := j.lock.ReadAt(b, 0); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if t, err := time.Parse(stamp, string(b)); err == nil {
		j.seen, j.saved = t, t
	} else if len(j.files) == 0 {
		j.seen = j.clock.Now().UTC() // nothing here yet that a wrong clock could delete
	}
	return nil
}

// Close gives the folder to the next owner. It fails while a session runs or the disk still has something to do.
func (j *Journal) Close() error {
	j.mu.Lock()
	was, used := j.closed, j.busy > 0
	for _, files := range j.files {
		used = used || slices.ContainsFunc(files, func(f *file) bool { return f.held })
	}
	j.closed = was || !used
	j.mu.Unlock()
	switch {
	case was:
		return nil
	case used:
		return errors.New("journal: still in use")
	}
	return j.lock.Close()
}

// disk does something with the disk, but doesn't wait longer than patience for it. done learns the outcome under j.mu,
// once and maybe late: until then nothing is known, so what it would free stays taken.
func (j *Journal) disk(do func() error, done func(err error, late bool)) error {
	var ended, late bool // j.mu
	j.mu.Lock()
	if j.closed {
		defer j.mu.Unlock()
		done(errClosed, false)
		return errClosed
	}
	j.busy++
	j.mu.Unlock()
	result := make(chan error, 1)
	go func() {
		err := do()
		if err != nil {
			err = fmt.Errorf("journal: %w", err)
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		ended = true
		j.busy--
		if late {
			j.unsure--
		}
		done(err, late)
		result <- err
	}()
	wait := time.NewTimer(j.patience)
	defer wait.Stop()
	select {
	case err := <-result:
		return err
	case <-wait.C:
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if ended {
		return <-result
	}
	late = true
	j.unsure++
	return ErrDisk
}

// ready says whether anything new may begin. The caller holds j.mu.
func (j *Journal) ready() error {
	switch {
	case j.closed:
		return errClosed
	case j.unsure > 0:
		return ErrDisk
	}
	return nil
}

// Start begins the lines of a session. It returns ErrFull unless there is room for its whole share next to those of the
// sessions that run, so that a session never ends because of another one. A clock in doubt doesn't keep it from starting.
func (j *Journal) Start(session string) (*Session, error) {
	if !idForm.MatchString(session) {
		return nil, errors.New("journal: not the id of a session")
	}
	if err := j.Prune(); err != nil && !errors.Is(err, ErrClock) {
		return nil, err
	}
	f, err := j.reserve(session)
	if err != nil {
		return nil, err
	}
	var to io.WriteCloser
	err = j.disk(func() error {
		var err error
		to, err = j.create(filepath.Join(j.dir, f.name))
		return err
	}, func(err error, late bool) {
		switch {
		case err != nil:
			j.forget(session, f)
		case late: // nobody writes it any more
			j.release(f, 0)
			go func() { _ = to.Close() }()
		}
	})
	if err != nil {
		return nil, err
	}
	return &Session{j: j, id: session, entry: f, file: to}, nil
}

// reserve takes a whole share for a session, before its file is there.
func (j *Journal) reserve(session string) (*file, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.ready(); err != nil {
		return nil, err
	}
	if len(j.files[session]) > 0 {
		return nil, errors.New("journal: the session has run before")
	}
	if j.used+j.share > j.total {
		return nil, ErrFull
	}
	from := j.clock.Now().UTC()
	if from.Before(j.seen) {
		from = j.seen // a clock that is behind would let the lines go early once it is right again
	}
	f := &file{name: from.Format(stamp) + "-" + session + ".jsonl", from: from, charge: j.share, held: true}
	j.files[session] = []*file{f}
	j.used += f.charge
	return f, nil
}

// release ends the writing of a file: it counts what is in it from now on. The caller holds j.mu.
func (j *Journal) release(f *file, size int64) {
	j.used -= f.charge
	f.charge, f.held = max(size, j.least), false
	j.used += f.charge
}

// forget takes a file that isn't there out of the books. The caller holds j.mu.
func (j *Journal) forget(session string, f *file) {
	j.used -= f.charge
	j.files[session] = slices.DeleteFunc(j.files[session], func(o *file) bool { return o == f })
	if len(j.files[session]) == 0 {
		delete(j.files, session)
	}
}

// Prune deletes the lines that have been kept long enough. Start does it too, but the host has to call it every day: a
// clock is only believed for so long after the last time seen. It returns ErrClock, and deletes nothing, while the clock
// is in doubt.
func (j *Journal) Prune() error {
	type old struct {
		session string
		f       *file
	}
	var due []old
	now, save, err := func() (now time.Time, save bool, err error) {
		j.mu.Lock()
		defer j.mu.Unlock()
		if err := j.ready(); err != nil {
			return now, false, err
		}
		now = j.clock.Now().UTC()
		if off := now.Sub(j.seen); off > doubt || off < -doubt {
			return now, false, ErrClock
		}
		if now.After(j.seen) {
			j.seen = now
		}
		for id, files := range j.files {
			for _, f := range files {
				if !f.held && now.After(f.from.Add(length+Keep)) {
					due = append(due, old{id, f})
				}
			}
		}
		return now, now.Sub(j.saved) >= time.Hour, nil
	}()
	if err != nil {
		return err
	}
	if save {
		if err := j.save(now); err != nil {
			return err
		}
	}
	for _, o := range due {
		if err := j.drop(o.session, o.f); err != nil {
			return err
		}
	}
	return nil
}

// Delete deletes the lines of every session, also of those that ended long ago: only at the end of the workspace, when no
// session runs any more (38 The end of a workspace). Nothing that an agent can do calls it. It fails while a session
// writes, and then deletes nothing.
func (j *Journal) Delete() error {
	type one struct {
		session string
		f       *file
	}
	var all []one
	j.mu.Lock()
	err := j.ready()
	for id, files := range j.files {
		for _, f := range files {
			if f.held && err == nil {
				err = errors.New("journal: a session still writes")
			}
			all = append(all, one{id, f})
		}
	}
	j.mu.Unlock()
	if err != nil {
		return err
	}
	for _, o := range all {
		if err := j.drop(o.session, o.f); err != nil {
			return err
		}
	}
	return j.disk(func() error { return syncFolder(j.dir) }, func(error, bool) {})
}

// drop deletes a file, unless somebody else does already.
func (j *Journal) drop(session string, f *file) error {
	j.mu.Lock()
	if err := j.ready(); err != nil || f.held || !slices.Contains(j.files[session], f) {
		j.mu.Unlock()
		return err
	}
	f.held = true
	j.mu.Unlock()
	return j.disk(func() error {
		if err := j.remove(filepath.Join(j.dir, f.name)); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}, func(err error, _ bool) {
		if f.held = false; err == nil {
			j.forget(session, f)
		}
	})
}

// save writes down the last time seen, for the next start of the host. If that is being done, it does nothing.
func (j *Journal) save(now time.Time) error {
	j.mu.Lock()
	if j.saving {
		j.mu.Unlock()
		return nil
	}
	j.saving = true
	j.mu.Unlock()
	return j.disk(func() error {
		if _, err := j.lock.WriteAt([]byte(now.Format(stamp)), 0); err != nil {
			return err
		}
		return j.lock.Sync()
	}, func(err error, _ bool) {
		if j.saving = false; err == nil {
			j.saved = now
		}
	})
}

// ConfirmClock is the operator's word that the clock is right, after ErrClock. What is old enough by it goes with the
// next Prune, so nothing but a person may call it.
func (j *Journal) ConfirmClock() error {
	j.mu.Lock()
	err := j.ready()
	if err == nil && j.saving {
		err = errors.New("journal: busy, try again")
	}
	j.mu.Unlock()
	if err != nil {
		return err
	}
	now := j.clock.Now().UTC()
	if err := j.save(now); err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.seen = now
	return nil
}

// Session writes the lines of one session.
type Session struct {
	j     *Journal
	id    string
	entry *file // j.mu

	mu       sync.Mutex
	file     io.WriteCloser
	size     int64
	files    int // how many it has moved or begun to
	commands int // how many it has written down
	ended    bool
	fault    error // why nothing more is written
}

// line is all that is written down. Its fields are chosen here one by one, so that a new one of cdp.Record doesn't get
// into the journal by itself.
type line struct {
	Time    string `json:"time"`
	Session string `json:"session"`
	Command int    `json:"command"` // counts the session's commands
	Method  string `json:"method"`
	Target  string `json:"target,omitempty"`
	Origin  string `json:"origin,omitempty"`
	Blocked bool   `json:"blocked,omitempty"`
}

// unsentLine says that a command that was written down wasn't sent after all, because its agent had lost control. Where
// it stands, that is certain. A command line is an attempt: without such a line its outcome is unknown, for instance after
// a crash or a write that failed. Nothing that reads the journal may take a missing unsent line for "sent".
type unsentLine struct {
	Time    string `json:"time"`
	Session string `json:"session"`
	Command int    `json:"command"`
	Unsent  bool   `json:"unsent"`
}

// fileLine is one of the two lines of a file. They have the same number, which counts the session's files.
type fileLine struct {
	Time      string `json:"time"`
	Session   string `json:"session"`
	File      int    `json:"file"`
	Direction string `json:"direction"`
	Origin    string `json:"origin,omitempty"`
	State     string `json:"state"` // "started", then a transfer.Outcome. A file that only started has an unknown outcome
	Size      *int64 `json:"size,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
}

// Command writes a command down, before it may be sent: the line is an attempt, not proof that it was sent. After an
// error the command must not be sent, and the session writes nothing more: a line that broke off may be the last one of a
// file, never one in the middle.
//
// The line has left this process then, so it outlives its crash. What a crash of the machine loses is what the system
// hadn't put on the disk yet.
//
// It returns the command's number, for Unsent.
func (s *Session) Command(r cdp.Record) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands++
	return s.commands, s.write(line{Time: s.now(), Session: s.id, Command: s.commands, Method: r.Method, Target: r.Session,
		Origin: r.Origin, Blocked: r.Blocked}, false)
}

// Unsent writes down that a command that Command wrote down wasn't sent.
func (s *Session) Unsent(command int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(unsentLine{Time: s.now(), Session: s.id, Command: command, Unsent: true}, false)
}

var _ cdp.Journal = (*Session)(nil)

// File writes down that a file is about to be moved, and end how that went. The first line is on the disk when File
// returns, so it outlives a crash of the machine too. After an error nothing may be moved. origin is that of the page:
// scheme, host and port, never a path.
func (s *Session) File(upload bool, origin string) (end func(transfer.Moved) error, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := fileLine{Time: s.now(), Session: s.id, File: s.files + 1, Direction: "download", Origin: origin, State: "started"}
	if upload {
		l.Direction = "upload"
	}
	if err := s.write(l, true); err != nil {
		return nil, err
	}
	s.files++
	return func(m transfer.Moved) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		l.Time, l.State, l.Size, l.SHA256 = s.now(), string(m.Outcome), &m.Size, hex.EncodeToString(m.SHA256[:])
		return s.write(l, false)
	}, nil
}

func (s *Session) now() string { return s.j.clock.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

// write adds a line, and puts it on the disk if a crash of the machine must not lose it. The caller holds s.mu.
func (s *Session) write(l any, keep bool) error {
	b, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	b = append(b, '\n')
	switch {
	case s.fault != nil:
	case s.size+int64(len(b)) > s.j.share:
		s.fault = ErrShare
	default:
		to := s.file
		if s.fault = s.j.disk(func() error {
			_, err := to.Write(b)
			if err == nil && keep {
				err = toDisk(to)
			}
			return err
		}, func(error, bool) {}); s.fault == nil {
			s.size += int64(len(b))
		} else {
			s.size = s.j.share // nobody knows how much of it is there
		}
	}
	return s.fault
}

func toDisk(f io.Writer) error {
	if f, ok := f.(interface{ Sync() error }); ok {
		return f.Sync()
	}
	return nil
}

// Close ends the session's lines and puts them on the disk. What it didn't use of its share is free for others, as soon as
// the disk has answered.
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return nil
	}
	s.ended, s.fault = true, errors.New("journal: the session has ended")
	to, size := s.file, s.size
	return s.j.disk(func() error {
		return errors.Join(toDisk(to), to.Close())
	}, func(error, bool) { s.j.release(s.entry, size) })
}
