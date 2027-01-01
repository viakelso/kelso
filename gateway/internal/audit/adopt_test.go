package audit_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/tlog"
)

// What an operator is asked to decide about is what keeps the gateway from signing, no more and no less. After an adoption it
// signs again, and the record has what the old pin said. An adoption that can't be recorded changes nothing.
func TestAdoptWhatCantBeSigned(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	dir := t.TempDir()
	pins, err := audit.NewFilePins(dir, e.km)
	if err != nil {
		t.Fatal(err)
	}
	e.cfg.Pins = pins
	e.log = e.newLog(t)
	file := filepath.Join(dir, string(e.wsp)+".pin")
	other, secret, _ := ed25519.GenerateKey(rand.Reader)
	foreign, err := tlog.NewSigner(e.log.Origin(e.wsp), other, func(m []byte) ([]byte, error) { return ed25519.Sign(secret, m), nil })
	if err != nil {
		t.Fatal(err)
	}
	var third tlog.Hash // the root of the first three entries
	vk, _ := tlog.VerifierKey(e.log.Origin(e.wsp), other)
	save := func(change func(p *audit.Pin)) {
		t.Helper()
		p, _, err := pins.Load(ctx, e.wsp)
		if err != nil {
			t.Fatal(err)
		}
		change(&p)
		if err := pins.Save(ctx, e.wsp, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		word   string
		signed uint64
		vouch  bool // the pinned checkpoint still counts for the entries up to it
		breaks func()
	}{
		{"pin_lost", 0, false, func() {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}},
		{"pin_unreadable", 0, false, func() {
			if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"rollback", 500, false, func() { save(func(p *audit.Pin) { p.Checkpoint = e.signAs(t, 500, tlog.Hash{7}) }) }},
		{"fork", 1, false, func() { save(func(p *audit.Pin) { p.Checkpoint = e.signAs(t, 1, tlog.Hash{7}) }) }},
		{"unpinned_key", 3, true, func() {
			save(func(p *audit.Pin) {
				var err error
				if p.Checkpoint, err = tlog.Sign(tlog.Checkpoint{Origin: e.log.Origin(e.wsp), Size: 3, Root: third}, foreign); err != nil {
					t.Fatal(err)
				}
				p.Keys = []tlog.KeyPin{{VKey: vk, From: 1}}
			})
		}},
	} {
		t.Run(c.word, func(t *testing.T) {
			e.appendN(t, 3)
			e.settle(t)
			if c.word == "pin_lost" { // the first case: the log has three entries
				o, err := tlog.HashFrom(e.checkpoints(t)[0].RootHash)
				if err != nil {
					t.Fatal(err)
				}
				third = o
			}
			if problem, err := e.log.Problem(ctx, e.wsp); problem != nil || err != nil {
				t.Fatalf("a log that is signed: %v, %v", problem, err)
			}
			if _, err := e.log.AdoptPin(ctx, e.wsp, nil); !errors.Is(err, audit.ErrNoProblem) {
				t.Fatalf("adopted a log that needs it not: %v", err)
			}
			c.breaks()
			broken, err := os.ReadFile(file)
			if err != nil && c.word != "pin_lost" {
				t.Fatal(err)
			}
			e.appendN(t, 2)
			problem, err := e.log.Problem(ctx, e.wsp)
			if err != nil || audit.ProblemWord(problem) != c.word {
				t.Fatalf("the problem is %v, %v", problem, err)
			}
			if err := e.log.Finish(ctx, e.wsp); audit.ProblemWord(err) != c.word {
				t.Fatalf("signing says %v", err)
			}

			want := uint64(1)
			if c.vouch {
				want = c.signed + 1
			}
			if from, err := e.log.UnsignedFrom(ctx, e.wsp); err != nil || from != want {
				t.Errorf("no checkpoint vouches from entry %d on, want %d: %v", from, want, err)
			}
			no := errors.New("no record")
			if _, err := e.log.AdoptPin(ctx, e.wsp, func(audit.Adoption) error { return no }); !errors.Is(err, no) {
				t.Fatalf("without a record: %v", err)
			}
			if now, _ := os.ReadFile(file); string(now) != string(broken) {
				t.Fatal("the pin changed without a record")
			}
			var was audit.Adoption
			if _, err := e.log.AdoptPin(ctx, e.wsp, func(a audit.Adoption) error { was = a; return nil }); err != nil {
				t.Fatal(err)
			}
			if audit.ProblemWord(was.Problem) != c.word || was.Signed != c.signed || was.Size < 5 {
				t.Errorf("recorded %+v", was)
			}
			if err := e.log.Finish(ctx, e.wsp); err != nil {
				t.Fatalf("after the adoption: %v", err)
			}
			if rep := e.verify(t); !rep.OK() {
				t.Fatalf("after the adoption: %v", codes(rep))
			}
		})
	}
}

// While nothing can be signed, no checkpoint comes on time. That is no reason against the adoption that ends it, and the record
// says from which entry on nothing signed vouches for the log. The ordinary verification still reports such a log.
func TestAdoptWhatGotNoCheckpointInTime(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		signed, tail int
		later        time.Duration
		from         uint64
	}{
		"an old tail":        {3, 1, time.Hour, 4},
		"a long tail":        {3, 20, 0, 4},
		"no tail":            {3, 0, time.Hour, 0},
		"never a checkpoint": {0, 20, time.Hour, 1},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, func(c *audit.Config) { c.CheckpointEvery = 10; c.Pins = audit.NewMemoryPins() })
			if c.signed > 0 {
				e.appendN(t, c.signed)
				if err := e.log.Finish(ctx, e.wsp); err != nil {
					t.Fatal(err)
				}
			}
			e.appendN(t, c.tail)
			if _, err := e.log.Sequence(ctx, e.wsp); err != nil {
				t.Fatal(err)
			}
			e.clock.Advance(c.later)
			if rep := e.verify(t); hasCode(rep, tlog.ProblemCheckpointMissing) != (c.tail > 0) {
				t.Fatalf("the ordinary verification: %v", codes(rep))
			}
			e.cfg.Pins = audit.NewMemoryPins() // lost
			if c.signed == 0 {                 // the pin is newer than the database
				if err := e.cfg.Pins.Save(ctx, e.wsp, audit.Pin{Keys: pinnedKeys(t, e), Checkpoint: e.signAs(t, 500, tlog.Hash{7})}); err != nil {
					t.Fatal(err)
				}
			}
			e.log = e.newLog(t)
			var was audit.Adoption
			if _, err := e.log.AdoptPin(ctx, e.wsp, func(a audit.Adoption) error { was = a; return nil }); err != nil {
				t.Fatal(err)
			}
			said, ok := was.Fields(e.wsp, "Olive")["unsigned_from"]
			if was.Size != uint64(c.signed+c.tail) || was.UnsignedFrom != c.from || ok != (c.from > 0) || ok && said != c.from { // #nosec G115 -- small
				t.Errorf("recorded %+v, unsigned from %v, want %d", was, said, c.from)
			}
			if err := e.log.Finish(ctx, e.wsp); err != nil {
				t.Fatal(err)
			}
			if rep := e.verify(t); !rep.OK() {
				t.Errorf("after the adoption: %v", codes(rep))
			}
		})
	}
}

// pinnedKeys is the log key of the workspace, pinned from the first entry on.
func pinnedKeys(t *testing.T, e *env) []tlog.KeyPin {
	t.Helper()
	k, err := e.km.Current(context.Background(), e.wsp, keywrap.PurposeLogSign)
	if err != nil {
		t.Fatal(err)
	}
	vk, err := tlog.VerifierKey(e.log.Origin(e.wsp), k.PublicKey.(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return []tlog.KeyPin{{VKey: vk, From: 1}}
}

// A log that contradicts itself isn't taken for the true one: an entry was changed, or the tree lost a part. That holds too for
// the entries that got no checkpoint while nothing could be signed.
func TestABrokenLogIsntAdopted(t *testing.T) {
	ctx := context.Background()
	for name, breaks := range map[string]func(*env){
		"an entry was changed":         func(e *env) { storetest.ChangeAuditEntry(t, e.db, 2) },
		"one without a checkpoint was": func(e *env) { storetest.ChangeAuditEntry(t, e.db, 5) },
		"the tree lost its parts":      func(e *env) { storetest.LoseTreeHashes(t, e.db, false) },
		"the tree lost its end":        func(e *env) { storetest.LoseTreeHashes(t, e.db, true) },
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.cfg.Pins = audit.NewMemoryPins()
			e.log = e.newLog(t)
			e.appendN(t, 3)
			e.settle(t)
			e.appendN(t, 2)
			if _, err := e.log.Sequence(ctx, e.wsp); err != nil {
				t.Fatal(err)
			}
			e.clock.Advance(time.Hour)
			breaks(e)
			e.cfg.Pins = audit.NewMemoryPins() // lost
			e.log = e.newLog(t)
			recorded := false
			if _, err := e.log.AdoptPin(ctx, e.wsp, func(audit.Adoption) error { recorded = true; return nil }); err == nil || recorded || strings.Contains(err.Error(), tlog.ProblemCheckpointMissing) {
				t.Errorf("adopted (%v), recorded: %v", err, recorded)
			}
			if _, ok, _ := e.cfg.Pins.Load(ctx, e.wsp); ok {
				t.Error("it has a pin")
			}
		})
	}
}
