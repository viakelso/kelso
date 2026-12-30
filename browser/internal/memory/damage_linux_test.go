//go:build !race

package memory

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"
)

// Only without -race (make test-timing): with it Go checks every pointer and ends the process where bbolt follows a damaged
// page. A build for use doesn't.

// Whatever single thing of the file is damaged or gone, either nothing of value was there, or the host refuses. It never
// goes on with less than it knew.
func TestDamage(t *testing.T) {
	t.Run("small", func(t *testing.T) { damage(t, some(t), 1) })
	t.Run("large", func(t *testing.T) { // its pages point to others
		m := some(t)
		if err := m.change(func(c *change) {
			for i := range 600 {
				c.put(sessions, fmt.Appendf(nil, "session-%020d", i), []byte("p"))
			}
		}, func() {}); err != nil {
			t.Fatal(err)
		}
		damage(t, restart(t, m), 23)
	})
}

// damage tries every step-th byte, and the start of each page.
func damage(t *testing.T, m *Memory, step int) {
	want := all(m)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file(m.dir))
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	try := func(what string, b []byte) {
		if err := os.WriteFile(file(m.dir), b, 0o600); err != nil { //nolint:gosec // a folder of the test
			t.Fatal(err)
		}
		got, err := Open(m.dir)
		if err != nil {
			refused++
			if !errors.Is(err, ErrLost) && !errors.Is(err, errVersion) {
				t.Errorf("%s: %v", what, err)
			}
			return
		}
		if all(got) != want {
			t.Errorf("%s: it knows %s", what, all(got))
		}
		// Some damage shows only once something is written, for example a length that bbolt reads past but doesn't copy past.
		// Then the next process has to refuse the file.
		err = got.Confirm(0)
		_, err2 := got.Add(moved("p"))
		err = errors.Join(err, err2, got.Set(running("p", 2, "b"), true), got.Confirm(2), got.Set(stopped("q", 2), false))
		after := all(got)
		if err := errors.Join(err, got.Close()); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		again, err := Open(m.dir)
		if errors.Is(err, ErrLost) {
			return
		}
		if err != nil {
			t.Errorf("%s: after some changes: %v", what, err)
			return
		}
		if all(again) != after {
			t.Errorf("%s: after some changes it knows %s", what, all(again))
		}
		_ = again.Close()
	}
	try("nothing", b)
	if refused != 0 {
		t.Fatal("a good file is refused")
	}
	page := os.Getpagesize()
	for at := range b {
		if at%page >= 16 && (at%step != 0 || b[at] == 0 && at%512 != 0) { // all of a page's header; most of the rest is empty
			continue
		}
		for i, change := range []byte{0x01, 0x15, 0xff} {
			if at%page >= 16 && at%3 != i {
				continue
			}
			bad := bytes.Clone(b)
			bad[at] ^= change
			try(fmt.Sprintf("byte %d by %#x", at, change), bad)
		}
	}
	if refused < 200 {
		t.Errorf("only %d were noticed", refused)
	}
	for at := 0; at < len(b); at += page {
		bad := bytes.Clone(b)
		clear(bad[at : at+page])
		try(fmt.Sprint("page ", at/page), bad)
		try(fmt.Sprint("cut at page ", at/page), b[:at])
		try(fmt.Sprint("cut in page ", at/page), b[:at+page/2])
	}
}
