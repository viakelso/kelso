package store_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
)

var (
	histories   = flag.Int("histories", 30, "random histories of a pool's store to try")
	historySeed = flag.Uint64("history-seed", 1, "the first history's seed; a failure names its own")
)

// history is one store with all copies ever made of its file and keyring, and what the gateway knows.
type history struct {
	t       *testing.T
	seed    uint64
	choices uint64
	dir     string
	e       store.Enrolment
	kw      *faultyKeys
	s       *store.Store
	files   []string
	rings   []string
	highest uint64
	orders  map[string]uint64
	rows    []sealedRow
}

type sealedRow struct {
	con string
	gen uint64
	raw []byte
}

// Copies, restores of the file and the keyring, broken-off key changes, sign-ins and orders in any order. Two things
// always hold: a confirmed order leaves no key that opens what it named, in any copy of the file, and without the host's
// yes no key goes that the file doesn't explain.
func TestRandomHistories(t *testing.T) {
	for i := range *histories {
		seed := *historySeed + uint64(i)
		dir := t.TempDir()
		h := &history{t: t, seed: seed, dir: dir, e: enrolment(), orders: map[string]uint64{}}
		h.kw = &faultyKeys{Keyring: keyring(t, dir)}
		h.open()
		h.catchUp()
		for step := 0; step < 25 && !t.Failed(); step++ {
			h.step()
		}
		_ = h.s.Close()
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
}

// choose returns a number below n that follows from the seed and the choices before, so that a seed repeats its history.
func (h *history) choose(n uint64) uint64 {
	h.choices++
	sum := sha256.Sum256(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, h.seed), h.choices))
	return binary.BigEndian.Uint64(sum[:]) % n
}

func (h *history) step() {
	h.faults(true)
	con := []string{con1, con2, con3}[h.choose(3)]
	switch h.choose(8) {
	case 0, 1, 2:
		h.signIn(con)
	case 3, 4:
		h.order(con)
	case 5:
		h.copyNow()
	case 6:
		h.restore()
	case 7:
		h.catchUp()
	}
}

// faults lets a key change break off at some step, or none.
func (h *history) faults(on bool) {
	f := uint64(9)
	if on {
		f = h.choose(10)
	}
	h.kw.rotate, h.kw.wrap, h.kw.destroy, h.kw.afterRotate, h.kw.afterDestroy = f == 0, f == 1, f == 2, f == 3, f == 4
}

func (h *history) open() { h.s = mustHeld(h.t, h.dir, h.kw, h.e) }

func (h *history) signIn(con string) {
	if !h.s.Available() {
		return
	}
	n, err := h.s.NewGeneration()
	if err != nil {
		h.t.Errorf("a new number: %v", err)
		return
	}
	h.highest = max(h.highest, n)
	if h.choose(5) == 0 {
		return // given up
	}
	if err := h.s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con)) }); err != nil {
		h.t.Error(err)
	}
	if err := signIn(h.s, con, n, "secret"); err != nil && !errors.Is(err, errKeys) {
		h.t.Errorf("a sign-in: %v", err)
	}
	h.remember()
}

// remember keeps the rows as they are now, which any copy of the file has.
func (h *history) remember() {
	if !h.s.Available() {
		return
	}
	if err := h.s.View(func(tx *store.Tx) error {
		for _, con := range []string{con1, con2, con3} {
			if m, ok, err := tx.CredentialMeta(con, "default"); err != nil {
				return err
			} else if ok {
				h.rows = append(h.rows, sealedRow{con, m.Generation, tx.RawCredential(con, "default")})
			}
		}
		return nil
	}); err != nil {
		h.t.Error(err)
	}
}

func (h *history) order(con string) {
	if h.highest == 0 {
		return
	}
	n := 1 + h.choose(h.highest)
	if h.choose(2) == 0 {
		n = h.highest
	}
	h.orders[con] = max(h.orders[con], n)
	if !h.s.Available() || h.choose(4) == 0 {
		return // the store hears of it with the next word
	}
	if err := h.keys(func() error { return destroy(h.s, con, n) }); err == nil {
		h.confirmed(con, n)
	}
	h.remember()
}

func (h *history) catchUp() {
	word := store.Standing{Highest: h.highest}
	for con, n := range h.orders {
		word.Retired = append(word.Retired, upTo(con, n))
	}
	err := h.keys(func() error { return h.s.CatchUp(context.Background(), word, false) })
	if errors.Is(err, store.ErrKeyUnknown) && h.choose(2) == 0 {
		err = h.s.CatchUp(context.Background(), word, true)
	}
	if err == nil {
		for con, n := range h.orders {
			h.confirmed(con, n)
		}
	}
	h.remember()
}

func (h *history) copyNow() {
	_ = h.s.Close()
	at := h.t.TempDir()
	copyFile(h.t, filepath.Join(h.dir, "state.db"), filepath.Join(at, "state.db"))
	copyFile(h.t, filepath.Join(h.dir, "keyring"), filepath.Join(at, "keyring"))
	h.files, h.rings = append(h.files, filepath.Join(at, "state.db")), append(h.rings, filepath.Join(at, "keyring"))
	h.open()
	h.catchUp()
}

func (h *history) restore() {
	if len(h.files) == 0 {
		return
	}
	_ = h.s.Close()
	if h.choose(2) == 0 { // the one that goes stays as a copy too
		at := filepath.Join(h.t.TempDir(), "state.db")
		copyFile(h.t, filepath.Join(h.dir, "state.db"), at)
		h.files = append(h.files, at)
	}
	copyFile(h.t, h.files[h.choose(uint64(len(h.files)))], filepath.Join(h.dir, "state.db"))
	if h.choose(4) == 0 {
		ring := filepath.Join(h.dir, "keyring")
		if err := os.Remove(ring); err != nil {
			h.t.Fatal(err)
		}
		copyFile(h.t, h.rings[h.choose(uint64(len(h.rings)))], ring)
		h.kw.Keyring = keyring(h.t, h.dir)
	}
	h.open()
	h.catchUp()
}

// keys runs a call without the host's yes and checks what it did to the keys.
func (h *history) keys(call func() error) error {
	before := versions(h.kw, h.e)
	present, planned := h.s.KeyVersions()
	err := call()
	after := versions(h.kw, h.e)
	switch {
	case errors.Is(err, store.ErrKeyUnknown):
		if !slices.Equal(before, after) {
			h.t.Errorf("keys %v, before %v: the file doesn't explain them (%v)", after, before, err)
		}
	case err != nil && !errors.Is(err, errKeys) && !errors.Is(err, store.ErrHeld):
		h.t.Errorf("%v", err)
	}
	for _, r := range before {
		if v := uint64(r.Version); !slices.Contains(after, r) && v > present && v != planned {
			h.t.Errorf("key %d went, but the file has key %d and planned %d", v, present, planned)
		}
	}
	return err
}

func (h *history) confirmed(con string, upTo uint64) {
	h.faults(false)
	for _, r := range h.rows {
		if r.con != con || r.gen > upTo {
			continue
		}
		if opened, err := h.s.Opens(context.Background(), con, "default", r.raw); err != nil {
			h.t.Fatal(err)
		} else if opened {
			h.t.Errorf("%s is confirmed destroyed up to %d, and sign-in %d still opens", con, upTo, r.gen)
			return
		}
	}
}
