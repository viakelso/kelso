package journal

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/cdp"
	"viakelso.com/kelso/browser/internal/transfer"
	"viakelso.com/kelso/pkg/clock"
)

var start = time.Date(2030, 1, 1, 22, 0, 0, 0, time.UTC)

const click = `{"time":"2030-01-01T22:00:00.000Z","session":"brs_a","command":1,"method":"Input.dispatchMouseEvent"}` + "\n"

// open opens the journal in dir, small enough to fill it: two sessions of three lines like click.
func open(t *testing.T, dir string, c clock.Clock) *Journal {
	t.Helper()
	line := int64(len(click))
	j, err := with(limits{share: 3 * line, total: 6 * line}, dir, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

// reopen is a restart of the host.
func reopen(t *testing.T, j *Journal, c clock.Clock) *Journal {
	t.Helper()
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	return open(t, j.dir, c)
}

// pass lets d go by on a host that prunes all the time.
func pass(t *testing.T, j *Journal, c *clock.Fake, d time.Duration) {
	t.Helper()
	for d > 0 {
		step := min(d, 10*24*time.Hour)
		c.Advance(step)
		d -= step
		if err := j.Prune(); err != nil {
			t.Fatal(err)
		}
	}
}

// soon fails the test when do waits for something that doesn't come.
func soon(t *testing.T, what string, do func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); do() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s waits", what)
	}
}

func begin(t *testing.T, j *Journal, id string) *Session {
	t.Helper()
	s, err := j.Start(id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// all is everything in the folder but the journal's own lock.
func all(t *testing.T, dir string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	for _, f := range files {
		if filepath.Base(f) == lockName {
			continue
		}
		c, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(c)
	}
	return b.String()
}

var mouse = cdp.Record{Method: "Input.dispatchMouseEvent"}

// A command is in the file when Command returns, because it is sent right after, and so is one that wasn't sent after
// all, by its number. Nobody else on the machine reads it.
func TestCommandIsWritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "journal")
	j, err := Open(dir, clock.NewFake(start))
	if err != nil {
		t.Fatal(err)
	}
	s := begin(t, j, "brs_a")
	for i, r := range []cdp.Record{mouse, {Method: "Page.navigate", Session: strings.Repeat("A", 32), Origin: "https://shop.example", Blocked: true}} {
		if n, err := s.Command(r); err != nil || n != i+1 {
			t.Fatalf("command %d: %v", n, err)
		}
	}
	if err := s.Unsent(1); err != nil {
		t.Fatal(err)
	}
	want := click + `{"time":"2030-01-01T22:00:00.000Z","session":"brs_a","command":2,"method":"Page.navigate","target":"` + strings.Repeat("A", 32) +
		`","origin":"https://shop.example","blocked":true}` + "\n" +
		`{"time":"2030-01-01T22:00:00.000Z","session":"brs_a","command":1,"unsent":true}` + "\n"
	if got := all(t, dir); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(files) != 1 {
		t.Fatalf("%v, %v", files, err)
	}
	for path, mode := range map[string]os.FileMode{dir: 0o700, files[0]: 0o600, filepath.Join(dir, lockName): 0o600} {
		if i, err := os.Stat(path); err != nil || i.Mode().Perm() != mode {
			t.Errorf("%s: %v, %v", path, i.Mode(), err)
		}
	}
}

// counted counts how often its file is put on the disk.
type counted struct {
	*os.File
	syncs int
	err   error
}

func (c *counted) Sync() error { c.syncs++; return errors.Join(c.err, c.File.Sync()) }

// A file has two lines: one on the disk before any of it is sent, so that not even a crash of the machine loses it, and one
// about its end. A transfer without the second has an unknown outcome, so nothing else may look like an end.
func TestFileIsWritten(t *testing.T) {
	dir := t.TempDir()
	j, err := Open(dir, clock.NewFake(start))
	if err != nil {
		t.Fatal(err)
	}
	s := begin(t, j, "brs_a")
	c := &counted{File: s.file.(*os.File)}
	s.file = c
	up, err := s.File(true, "https://shop.example")
	if err != nil || c.syncs != 1 {
		t.Fatalf("%v, on the disk %d times", err, c.syncs)
	}
	first := `{"time":"2030-01-01T22:00:00.000Z","session":"brs_a","file":1,"direction":"upload","origin":"https://shop.example","state":"started"}` + "\n"
	if got := all(t, dir); got != first {
		t.Errorf("got  %s\nwant %s", got, first)
	}
	if _, err := s.File(false, ""); err != nil {
		t.Fatal(err)
	}
	if err := up(transfer.Moved{Size: 3, SHA256: sha256.Sum256([]byte("abc")), Outcome: transfer.Complete}); err != nil {
		t.Fatal(err)
	}
	want := first + `{"time":"2030-01-01T22:00:00.000Z","session":"brs_a","file":2,"direction":"download","state":"started"}` + "\n" +
		`{"time":"2030-01-01T22:00:00.000Z","session":"brs_a","file":1,"direction":"upload","origin":"https://shop.example","state":"complete",` +
		`"size":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}` + "\n"
	if got := all(t, dir); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// A file whose line isn't on the disk must not be sent.
func TestFileThatIsNotOnTheDisk(t *testing.T) {
	s := begin(t, open(t, t.TempDir(), clock.NewFake(start)), "brs_a")
	s.file = &counted{File: s.file.(*os.File), err: errors.New("broken disk")}
	if end, err := s.File(true, ""); err == nil || end != nil {
		t.Errorf("the file may be sent: %v", err)
	}
	if _, err := s.Command(mouse); err == nil {
		t.Error("the session goes on")
	}
}

// The commands of two connections of one agent don't get into each other's lines.
func TestTwoConnectionsAtOnce(t *testing.T) {
	dir := t.TempDir()
	j, err := Open(dir, clock.NewFake(start))
	if err != nil {
		t.Fatal(err)
	}
	s := begin(t, j, "brs_a")
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				if _, err := s.Command(mouse); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if got, want := all(t, dir), clicks(200); got != want {
		t.Errorf("%d bytes, want %d", len(got), len(want))
	}
}

// A session that has used up its share writes nothing more, not even a shorter line, so that its agent stops.
func TestShareOfASession(t *testing.T) {
	dir := t.TempDir()
	s := begin(t, open(t, dir, clock.NewFake(start)), "brs_a")
	for range 3 {
		if _, err := s.Command(mouse); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []cdp.Record{mouse, {}} {
		if _, err := s.Command(r); !errors.Is(err, ErrShare) {
			t.Errorf("%+v: %v", r, err)
		}
	}
	if got := all(t, dir); got != clicks(3) {
		t.Errorf("written: %s", got)
	}
}

// A session starts only if there is room for its whole share next to those that run, so none of them ends because of
// another one. A full journal stays as it is until its lines are old enough, also over a restart: otherwise an agent
// could flush out its own traces.
func TestFullJournal(t *testing.T) {
	dir, c := t.TempDir(), clock.NewFake(start)
	j := open(t, dir, c)
	a, b := begin(t, j, "brs_a"), begin(t, j, "brs_b")
	if _, err := j.Start("brs_c"); !errors.Is(err, ErrFull) {
		t.Errorf("a third session: %v", err)
	}
	for _, s := range []*Session{a, b} {
		for range 3 {
			if _, err := s.Command(mouse); err != nil {
				t.Error(err)
			}
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}
	full := all(t, dir)
	pass(t, j, c, Keep)
	j = reopen(t, j, c)
	if _, err := j.Start("brs_c"); !errors.Is(err, ErrFull) || all(t, dir) != full {
		t.Errorf("after a restart: %v, %s", err, all(t, dir))
	}
	pass(t, j, c, length)
	c.Advance(time.Minute)
	begin(t, j, "brs_c")
	if got := all(t, dir); got != "" {
		t.Errorf("still there: %s", got)
	}
}

// What a session didn't use is free for others once it has ended.
func TestUnusedShareIsFree(t *testing.T) {
	j := open(t, t.TempDir(), clock.NewFake(start))
	begin(t, j, "brs_a")
	for _, id := range []string{"brs_b", "brs_c", "brs_d"} {
		s := begin(t, j, id)
		for range 2 { // closing twice frees it once
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	begin(t, j, "brs_e")
	if _, err := j.Start("brs_f"); !errors.Is(err, ErrFull) {
		t.Errorf("a third session at once: %v", err)
	}
}

// Every line is kept for as long as promised, counted from the last moment the session can have written one, and then goes
// without a new session. What isn't the journal's is left alone.
func TestPrune(t *testing.T) {
	dir, c := t.TempDir(), clock.NewFake(start)
	j := open(t, dir, c)
	s := begin(t, j, "brs_a")
	if err := errors.Join(command(s, mouse), s.Close(), os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	pass(t, j, c, Keep+length)
	if err := j.Prune(); err != nil || !strings.Contains(all(t, dir), click) {
		t.Errorf("deleted early: %v", err)
	}
	c.Advance(time.Minute)
	if err := j.Prune(); err != nil || all(t, dir) != "mine\n" {
		t.Errorf("%v, left: %s", err, all(t, dir))
	}
}

// Two prunings at once, of a session that starts and of the host, free the room of each file once.
func TestTwoPrunings(t *testing.T) {
	dir, c := t.TempDir(), clock.NewFake(start)
	j := open(t, dir, c)
	for _, id := range []string{"brs_a", "brs_b"} {
		s := begin(t, j, id)
		if err := errors.Join(command(s, mouse), s.Close()); err != nil {
			t.Fatal(err)
		}
	}
	pass(t, j, c, Keep+length)
	c.Advance(time.Minute)
	remove, second := j.remove, atomic.Bool{}
	j.remove = func(path string) error {
		if second.CompareAndSwap(false, true) {
			if err := j.Prune(); err != nil {
				t.Error(err)
			}
		}
		return remove(path)
	}
	if err := j.Prune(); err != nil || all(t, dir) != "" || j.used != 0 {
		t.Errorf("%v, %d bytes taken, left: %s", err, j.used, all(t, dir))
	}
}

// stuck is a disk that doesn't answer.
type stuck struct{ free chan struct{} }

func (s stuck) Write([]byte) (int, error) { <-s.free; return 0, io.ErrClosedPipe }
func (stuck) Close() error                { return nil }

// Whoever takes control waits for the line that is being written. A disk that hangs must not make a person wait, and
// after a line that may not be there no command goes out.
func TestDiskThatFails(t *testing.T) {
	for name, file := range map[string]func(t *testing.T) io.WriteCloser{
		"hangs": func(t *testing.T) io.WriteCloser {
			s := stuck{make(chan struct{})}
			t.Cleanup(func() { close(s.free) })
			return s
		},
		"is full": func(t *testing.T) io.WriteCloser {
			f, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
			if err != nil {
				t.Skip("no /dev/full here")
			}
			return f
		},
	} {
		t.Run(name, func(t *testing.T) {
			j := open(t, t.TempDir(), clock.NewFake(start))
			s := begin(t, j, "brs_a")
			good := s.file
			s.file, j.patience = file(t), 50*time.Millisecond
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				if _, err := s.Command(mouse); err == nil {
					t.Error("the command may go out")
				}
				s.mu.Lock()
				s.file = good
				s.mu.Unlock()
				if _, err := s.Command(mouse); err == nil {
					t.Error("the next command may go out")
				}
				_ = s.Close()
			}()
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("it waits for the disk")
			}
		})
	}
}

// A session's file is its own: an id that would lead elsewhere is refused, and so is one that was there before.
func TestSessionID(t *testing.T) {
	dir, c := t.TempDir(), clock.NewFake(start)
	j := open(t, dir, c)
	for _, id := range []string{"", "../x", "a/b", ".", "a b", strings.Repeat("a", 65)} {
		if _, err := j.Start(id); err == nil {
			t.Errorf("%q is taken", id)
		}
	}
	if err := begin(t, j, "brs_a").Close(); err != nil {
		t.Fatal(err)
	}
	c.Advance(time.Hour)
	if _, err := reopen(t, j, c).Start("brs_a"); err == nil {
		t.Error("a session starts twice")
	}
}

// TestOtherProcess is not a test: it is the second host that TestOneOwner starts.
func TestOtherProcess(t *testing.T) {
	if os.Getenv("KELSO_TEST_JOURNAL") == "" {
		t.Skip("only for TestOneOwner")
	}
	_, err := Open(".", clock.NewFake(start))
	fmt.Printf("\nowner: %t, refused: %t\n", err == nil, errors.Is(err, ErrOwner))
	_, _ = io.Copy(io.Discard, os.Stdin) // until it is killed
}

// other starts a second process that opens the journal in dir, and returns what it got. kill ends it without a goodbye.
func other(t *testing.T, dir string) (got string, kill func()) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestOtherProcess$") //nolint:gosec // this test itself
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "KELSO_TEST_JOURNAL=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	kill = sync.OnceFunc(func() { _, _, _ = cmd.Process.Kill(), in.Close(), cmd.Wait() })
	t.Cleanup(kill)
	for lines := bufio.NewScanner(out); lines.Scan(); {
		if strings.HasPrefix(lines.Text(), "owner: ") {
			return lines.Text(), kill
		}
	}
	t.Fatal("the other process said nothing")
	return "", nil
}

// Two processes on one folder would each count only their own shares, write a session twice and delete files the other one
// still writes. The second is refused until the first has closed the journal or is dead.
func TestOneOwner(t *testing.T) {
	const owner, refused = "owner: true, refused: false", "owner: false, refused: true"
	dir := t.TempDir()
	j := open(t, dir, clock.NewFake(start))
	s := begin(t, j, "brs_a")
	if got, _ := other(t, dir); got != refused {
		t.Errorf("next to an owner: %s", got)
	}
	if err := j.Close(); err == nil {
		t.Error("closed under a session that runs")
	}
	if err := errors.Join(s.Close(), j.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Start("brs_b"); err == nil {
		t.Error("a session starts in a closed journal")
	}
	got, kill := other(t, dir)
	if got != owner {
		t.Errorf("after the owner: %s", got)
	}
	if _, err := Open(dir, clock.NewFake(start)); !errors.Is(err, ErrOwner) {
		t.Errorf("next to the other process: %v", err)
	}
	kill()
	open(t, dir, clock.NewFake(start))
}

// Two files of one session, however they came about, both take up room and both go by age.
func TestTwoFilesOfASession(t *testing.T) {
	dir, c := t.TempDir(), clock.NewFake(start)
	for _, at := range []string{"20300101T200000Z", "20300101T210000Z"} {
		if err := os.WriteFile(filepath.Join(dir, at+"-brs_a.jsonl"), []byte(strings.Repeat(click, 2)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	j := open(t, dir, c)
	if err := j.ConfirmClock(); err != nil { // no journal without a last time has files
		t.Fatal(err)
	}
	if _, err := j.Start("brs_b"); !errors.Is(err, ErrFull) {
		t.Errorf("four of six lines are taken: %v", err)
	}
	pass(t, j, c, Keep+length)
	if got := all(t, dir); got != "" {
		t.Errorf("left: %s", got)
	}
}

// A folder that hangs while a file is made or deleted holds up only the session that starts. The others write and end,
// and until the outcome is known its room stays taken and nothing starts.
func TestFolderThatHangs(t *testing.T) {
	for _, what := range []string{"create", "remove"} {
		// setup returns a journal with a session that runs and one old enough to go, in which the next what hangs.
		setup := func(t *testing.T) (j *Journal, a *Session, hangs chan struct{}, release func()) {
			c := clock.NewFake(start)
			j = open(t, t.TempDir(), c)
			old := begin(t, j, "brs_o")
			if err := errors.Join(command(old, mouse), old.Close()); err != nil {
				t.Fatal(err)
			}
			pass(t, j, c, Keep+length)
			a = begin(t, j, "brs_a")
			c.Advance(time.Minute)
			free := make(chan struct{})
			release = sync.OnceFunc(func() { close(free) })
			t.Cleanup(release)
			hangs = make(chan struct{}, 10)
			create, remove := j.create, j.remove
			if what == "create" {
				j.create = func(p string) (io.WriteCloser, error) { hangs <- struct{}{}; <-free; return create(p) }
			} else {
				j.remove = func(p string) error { hangs <- struct{}{}; <-free; return remove(p) }
			}
			return j, a, hangs, release
		}
		t.Run(what+" and the others", func(t *testing.T) {
			j, a, hangs, release := setup(t)
			j.patience = time.Minute
			started := make(chan error, 1)
			go func() {
				s, err := j.Start("brs_b")
				if err == nil {
					err = s.Close()
				}
				started <- err
			}()
			<-hangs
			soon(t, "another session", func() {
				if err := errors.Join(command(a, mouse), a.Close()); err != nil {
					t.Error(err)
				}
			})
			release()
			if err := <-started; err != nil {
				t.Errorf("a folder that was only slow: %v", err)
			}
		})
		t.Run(what+" and the next start", func(t *testing.T) {
			j, a, hangs, release := setup(t)
			j.patience = 50 * time.Millisecond
			soon(t, "a start", func() {
				for _, id := range []string{"brs_b", "brs_c"} {
					if _, err := j.Start(id); !errors.Is(err, ErrDisk) {
						t.Errorf("%s: %v", id, err)
					}
				}
			})
			if len(hangs) != 1 {
				t.Errorf("%d operations hang", len(hangs))
			}
			taken := map[string]int64{"create": 2 * j.share, "remove": j.share + int64(len(click))}[what]
			if j.used != taken {
				t.Errorf("%d bytes taken, want %d", j.used, taken)
			}
			if err := a.Close(); err != nil {
				t.Error(err)
			}
			if err := j.Close(); err == nil {
				t.Error("the folder is given away with an operation under way")
			}
			release()
			j.patience = time.Minute // a start that gave up would leave its file, and the same session starts only once
			for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				if s, err := j.Start("brs_d"); err == nil {
					_ = s.Close()
					break
				} else if time.Now().After(end) {
					t.Fatalf("the folder answers again: %v", err)
				}
			}
			if j.used != 0 {
				t.Errorf("%d bytes taken at the end", j.used)
			}
		})
	}
}

// A session whose file can't be closed in time may still have a write under way, so its share stays taken until the
// disk has answered.
func TestShareOfAFileThatHangs(t *testing.T) {
	j := open(t, t.TempDir(), clock.NewFake(start))
	s := begin(t, j, "brs_a")
	good := s.file
	free := make(chan struct{})
	release := sync.OnceFunc(func() { close(free) })
	t.Cleanup(release)
	s.file, j.patience = slow{good, free}, 50*time.Millisecond
	soon(t, "the end", func() {
		if err := s.Close(); !errors.Is(err, ErrDisk) {
			t.Errorf("the end: %v", err)
		}
	})
	j.mu.Lock()
	used := j.used
	j.mu.Unlock()
	if used != j.share {
		t.Errorf("%d bytes taken", used)
	}
	if _, err := j.Start("brs_b"); !errors.Is(err, ErrDisk) {
		t.Errorf("the next start: %v", err)
	}
	release()
	j.patience = time.Minute // a start that gave up would leave its file, and the same session starts only once
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := j.Start("brs_b"); err == nil {
			break
		} else if time.Now().After(end) {
			t.Fatalf("the disk answers again: %v", err)
		}
	}
}

// slow is a file that doesn't close before free.
type slow struct {
	io.WriteCloser
	free chan struct{}
}

func (s slow) Close() error { <-s.free; return s.WriteCloser.Close() }

// A clock that jumps ahead, while the host runs or between two runs, deletes nothing until the operator has confirmed it.
// Sessions go on starting.
func TestClockFarAhead(t *testing.T) {
	const ahead = Keep + 2*length
	for name, jump := range map[string]func(t *testing.T, j *Journal, c *clock.Fake) (*Journal, *clock.Fake){
		"while it runs": func(_ *testing.T, j *Journal, c *clock.Fake) (*Journal, *clock.Fake) {
			c.Advance(ahead)
			return j, c
		},
		"at a restart": func(t *testing.T, j *Journal, _ *clock.Fake) (*Journal, *clock.Fake) {
			c := clock.NewFake(start.Add(ahead))
			return reopen(t, j, c), c
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, c := t.TempDir(), clock.NewFake(start)
			j := open(t, dir, c)
			s := begin(t, j, "brs_a")
			if err := errors.Join(command(s, mouse), s.Close()); err != nil {
				t.Fatal(err)
			}
			j, c = jump(t, j, c)
			for range 2 { // asking again is no confirmation
				if err := begin(t, j, "brs_"+rand.Text()).Close(); err != nil {
					t.Fatal(err)
				}
				if err := j.Prune(); !errors.Is(err, ErrClock) || all(t, dir) != click {
					t.Fatalf("%v, left: %s", err, all(t, dir))
				}
				j = reopen(t, j, c) // and neither is a restart
			}
			if err := errors.Join(j.ConfirmClock(), j.Prune()); err != nil || all(t, dir) != "" {
				t.Errorf("confirmed: %v, left: %s", err, all(t, dir))
			}
			if err := reopen(t, j, c).Prune(); err != nil {
				t.Errorf("confirmed, after a restart: %v", err)
			}
		})
	}
}

// A session that starts while the clock is behind isn't taken for an old one when the clock is right again.
func TestClockBehind(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir, clock.NewFake(start))
	if err := j.Prune(); err != nil {
		t.Fatal(err)
	}
	j = reopen(t, j, clock.NewFake(start.Add(-Keep)))
	s := begin(t, j, "brs_a")
	if err := errors.Join(command(s, mouse), s.Close()); err != nil {
		t.Fatal(err)
	}
	if err := j.Prune(); !errors.Is(err, ErrClock) {
		t.Errorf("nobody hears of it: %v", err)
	}
	c := clock.NewFake(start)
	j = reopen(t, j, c)
	pass(t, j, c, Keep)
	if all(t, dir) == "" {
		t.Error("deleted early")
	}
}

// A session that writes nothing takes up room too, also after a restart. Otherwise files without end would come together.
func TestEmptySessions(t *testing.T) {
	dir, c, small := t.TempDir(), clock.NewFake(start), limits{share: 100, total: 200, least: 10}
	j, err := with(small, dir, c)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 11 {
		if err := begin(t, j, fmt.Sprintf("brs_%d", i)).Close(); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if _, err := j.Start("brs_x"); !errors.Is(err, ErrFull) {
			t.Errorf("110 of 200 are taken: %v", err)
		}
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
		if j, err = with(small, dir, c); err != nil {
			t.Fatal(err)
		}
	}
	_ = j.Close()
}

// clicks are the lines of n commands like mouse, by their numbers.
func clicks(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(strings.Replace(click, `"command":1,`, `"command":`+strconv.Itoa(i+1)+`,`, 1))
	}
	return b.String()
}

func command(s *Session, r cdp.Record) error {
	_, err := s.Command(r)
	return err
}

// At the end of a workspace every line goes, also the lines of a session that ended just now, but nothing while a session
// still writes.
func TestTheEndOfTheWorkspaceDeletesEveryLine(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir, clock.NewFake(start))
	old := begin(t, j, "brs_a")
	if _, err := old.Command(mouse); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	writes := begin(t, j, "brs_b")
	if err := j.Delete(); err == nil {
		t.Error("deleted while a session writes")
	}
	if got := jsonl(t, dir); len(got) != 2 {
		t.Errorf("after a refusal: %v", got)
	}
	if err := writes.Close(); err != nil {
		t.Fatal(err)
	}
	if err := j.Delete(); err != nil {
		t.Fatal(err)
	}
	if got := jsonl(t, dir); len(got) != 0 {
		t.Errorf("left: %v", got)
	}
	if _, err := j.Start("brs_c"); err != nil {
		t.Errorf("after the end: %v", err)
	}
}

func jsonl(t *testing.T, dir string) []string {
	t.Helper()
	got, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return got
}
