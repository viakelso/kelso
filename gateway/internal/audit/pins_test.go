package audit_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/tlog"
)

// signAs signs a checkpoint with the workspace's current log key, as the gateway would.
func (e *env) signAs(t *testing.T, size uint64, root tlog.Hash) string {
	t.Helper()
	ctx := context.Background()
	k, err := e.km.Current(ctx, e.wsp, keywrap.PurposeLogSign)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := tlog.NewSigner(e.log.Origin(e.wsp), k.PublicKey.(ed25519.PublicKey), func(m []byte) ([]byte, error) {
		sig, _, err := e.km.Sign(ctx, e.wsp, keywrap.PurposeLogSign, m)
		return sig, err
	})
	n, err := tlog.Sign(tlog.Checkpoint{Origin: e.log.Origin(e.wsp), Size: size, Root: root}, s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

type alarms struct {
	mu   sync.Mutex
	errs []error
}

func (a *alarms) add(err error) { a.mu.Lock(); a.errs = append(a.errs, err); a.mu.Unlock() }

func (a *alarms) has(target error) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.errs {
		if errors.Is(e, target) {
			return true
		}
	}
	return false
}

// The gateway signs only what extends the checkpoint it last signed (its pin, outside the database). The
// database's view is simulated by rewriting the pin: a pinned checkpoint the stored log doesn't extend is what a
// rewritten or rolled-back database looks like from the gateway.
func TestAnchorAlarms(t *testing.T) {
	ctx := context.Background()
	var al alarms
	e := setup(t, func(c *audit.Config) { c.CheckpointEvery = 1; c.OnError = al.add })
	e.appendN(t, 5)
	e.settle(t)
	pin, ok, err := e.cfg.Pins.Load(ctx, e.wsp)
	if err != nil || !ok || pin.Checkpoint == "" || len(pin.Keys) != 1 {
		t.Fatalf("%+v %v %v", pin, ok, err)
	}
	restore := func() {
		if err := e.cfg.Pins.Save(ctx, e.wsp, pin); err != nil {
			t.Fatal(err)
		}
	}
	try := func(p audit.Pin, want error) {
		t.Helper()
		if err := e.cfg.Pins.Save(ctx, e.wsp, p); err != nil {
			t.Fatal(err)
		}
		e.appendN(t, 1)
		for n, _ := e.log.Sequence(ctx, e.wsp); n > 0; n, _ = e.log.Sequence(ctx, e.wsp) {
		}
		if _, err := e.log.CheckpointNow(ctx, e.wsp); !errors.Is(err, want) {
			t.Fatalf("want %v, got %v", want, err)
		}
		if !al.has(want) {
			t.Fatalf("no alarm for %v", want)
		}
		if rep := e.verify(t); rep.OK() {
			t.Fatal("verifies against a pin it contradicts")
		}
		restore()
	}
	// Rollback: the gateway signed a larger tree than the database now holds.
	try(audit.Pin{Keys: pin.Keys, Checkpoint: e.signAs(t, 50, tlog.Hash{7})}, audit.ErrRollback)
	// Fork: the gateway signed a tree (of the first pinned size) the stored log doesn't extend.
	try(audit.Pin{Keys: pin.Keys, Checkpoint: e.signAs(t, pin.Keys[0].From, tlog.Hash{7})}, audit.ErrFork)
	// The database's log key isn't pinned: no signature with a key only the database vouches for.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	vk, _ := tlog.VerifierKey(e.log.Origin(e.wsp), other)
	try(audit.Pin{Keys: []tlog.KeyPin{{VKey: vk, From: 1}}}, audit.ErrUnpinnedKey)
	// Back to the real pin: the log goes on.
	if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	if rep := e.verify(t); !rep.OK() {
		t.Fatalf("%v", codes(rep))
	}
}

// A log with checkpoints and no pin is refused until an operator adopts it, after a verification.
func TestAdoptPin(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.appendN(t, 3)
	e.settle(t)
	e.cfg.Pins = audit.NewMemoryPins()
	e.log = e.newLog(t)
	e.appendN(t, 2)
	for n, _ := e.log.Sequence(ctx, e.wsp); n > 0; n, _ = e.log.Sequence(ctx, e.wsp) {
	}
	if _, err := e.log.CheckpointNow(ctx, e.wsp); !errors.Is(err, audit.ErrNotAdopted) {
		t.Fatal(err)
	}
	if rep := e.verify(t); !hasCode(rep, tlog.ProblemCheckpointInvalid) {
		t.Fatalf("unpinned log keys verify: %v", codes(rep))
	}
	pin, err := e.log.AdoptPin(ctx, e.wsp, nil)
	if err != nil || len(pin.Keys) != 1 || pin.Checkpoint == "" {
		t.Fatalf("%+v %v", pin, err)
	}
	if _, err := e.log.AdoptPin(ctx, e.wsp, nil); err == nil {
		t.Fatal("adopted twice")
	}
	if wrote, err := e.log.CheckpointNow(ctx, e.wsp); !wrote || err != nil {
		t.Fatal(wrote, err)
	}
	if rep := e.verify(t); !rep.OK() {
		t.Fatalf("%v", codes(rep))
	}
	keys, _ := e.log.PinnedKeys(ctx, e.wsp)
	if len(keys) != 1 {
		t.Fatal(keys)
	}
}

// A pin resealed in a transaction that rolls back stays readable: the file is no part of the transaction, and the key
// it is sealed under was committed before.
func TestResealedPinOutlivesARollback(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	fp, err := audit.NewFilePins(t.TempDir(), e.km)
	if err != nil {
		t.Fatal(err)
	}
	if err := fp.Save(ctx, e.wsp, audit.Pin{Checkpoint: "note"}); err != nil {
		t.Fatal(err)
	}
	k, err := e.km.Rotate(ctx, e.wsp, keywrap.PurposeData)
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
		if err := fp.Reseal(store.Join(ctx, q), e.wsp); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if now, err := fp.Current(ctx, e.wsp, keys.FormatRef(k.Ref)); err != nil || !now {
		t.Fatalf("sealed under the new key: %v, %v", now, err)
	}
	if got, ok, err := fp.Load(ctx, e.wsp); err != nil || !ok || got.Checkpoint != "note" {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
}

// The pin file can't be edited, swapped between workspaces or read as another workspace's.
func TestFilePins(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	dir := t.TempDir()
	fp, err := audit.NewFilePins(dir, e.km)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := fp.Load(ctx, e.wsp); ok || err != nil {
		t.Fatal(ok, err)
	}
	want := audit.Pin{Keys: []tlog.KeyPin{{VKey: "k", From: 3}}, Checkpoint: "note"}
	if err := fp.Save(ctx, e.wsp, want); err != nil {
		t.Fatal(err)
	}
	got, ok, err := fp.Load(ctx, e.wsp)
	if err != nil || !ok || got.Checkpoint != "note" || got.Keys[0].From != 3 {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	// Shutting down cancels the context: that is not a tampered pin.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := fp.Load(cctx, e.wsp); err == nil || errors.Is(err, audit.ErrBadPin) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled load: %v", err)
	}
	path := filepath.Join(dir, string(e.wsp)+".pin")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	for i := range raw {
		mut := append([]byte(nil), raw...)
		mut[i] ^= 0x01
		if err := os.WriteFile(path, mut, 0o600); err != nil { // #nosec G703 -- a test temp dir
			t.Fatal(err)
		}
		if p, ok, err := fp.Load(ctx, e.wsp); err == nil && ok && (p.Checkpoint != "note" || p.Keys[0].From != 3) {
			t.Fatalf("byte %d: an edited pin loaded as %+v", i, p)
		}
	}
	// Another workspace's file under this workspace's name.
	e2 := setup(t)
	fp2, _ := audit.NewFilePins(dir, e2.km)
	if err := fp2.Save(ctx, e2.wsp, want); err != nil {
		t.Fatal(err)
	}
	other, _ := os.ReadFile(filepath.Join(dir, string(e2.wsp)+".pin"))
	if err := os.WriteFile(path, other, 0o600); err != nil { // #nosec G703 -- a test temp dir
		t.Fatal(err)
	}
	if _, _, err := fp.Load(ctx, e.wsp); !errors.Is(err, audit.ErrBadPin) {
		t.Fatalf("swapped: %v", err)
	}
	if _, _, err := fp.Load(ctx, core.WorkspaceID("../../etc/passwd")); !errors.Is(err, audit.ErrBadPin) {
		t.Fatalf("path: %v", err)
	}
	if _, err := audit.NewFilePins("", e.km); !errors.Is(err, audit.ErrNoPins) {
		t.Fatal(err)
	}
}

// The end of a deleted workspace's log is signed also when a gateway ended after it had moved its pin and before it stored the
// checkpoint: no later entry brings a new one, and without it the deletion would never go on.
func TestFinishStoresWhatOnlyThePinHas(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.appendN(t, 3)
	if err := e.log.Finish(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	want := e.checkpoints(t)
	if len(want) != 1 || want[0].TreeSize != 3 {
		t.Fatalf("checkpoints: %+v", want)
	}
	storetest.LoseCheckpoints(t, e.db)
	if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil || len(e.checkpoints(t)) != 0 {
		t.Fatalf("the usual round stores it by itself now (%v): Finish needn't", err)
	}
	for range 2 {
		if err := e.log.Finish(ctx, e.wsp); err != nil {
			t.Fatal(err)
		}
	}
	got := e.checkpoints(t)
	if len(got) != 1 || got[0].SignedNote != want[0].SignedNote || !bytes.Equal(got[0].RootHash, want[0].RootHash) {
		t.Errorf("checkpoints: %+v, want %+v", got, want)
	}
	end, err := e.log.End(ctx, e.wsp)
	if err != nil || end.Size != 3 || end.Checkpoint != want[0].SignedNote || len(end.Keys) != 1 {
		t.Errorf("the end: %+v, %v", end, err)
	}
	pin, _, err := e.cfg.Pins.Load(ctx, e.wsp)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.cfg.Pins.Save(ctx, e.wsp, audit.Pin{Keys: pin.Keys, Checkpoint: e.signAs(t, 3, tlog.Hash{7})}); err != nil {
		t.Fatal(err)
	}
	if end, err := e.log.End(ctx, e.wsp); !errors.Is(err, audit.ErrFork) {
		t.Errorf("the end of another log of the same size: %+v, %v", end, err)
	}
	if err := e.cfg.Pins.Save(ctx, e.wsp, pin); err != nil {
		t.Fatal(err)
	}
	e.appendN(t, 1)
	for _, what := range []string{"without a number", "with one"} {
		if end, err := e.log.End(ctx, e.wsp); err == nil {
			t.Errorf("a checkpoint that doesn't cover the last entry, %s, is taken for the end: %+v", what, end)
		}
		if _, err := e.log.Sequence(ctx, e.wsp); err != nil {
			t.Fatal(err)
		}
	}
}

// A pin from an older backup moves to the stored checkpoint at the end of a log, but only to one that a pinned key signed and the
// log agrees with. Otherwise whoever can write to the database could move it.
func TestFinishMovesAnOlderPin(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	pinned := func() audit.Pin {
		t.Helper()
		p, ok, err := e.cfg.Pins.Load(ctx, e.wsp)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		return p
	}
	pin := func(p audit.Pin) {
		t.Helper()
		if err := e.cfg.Pins.Save(ctx, e.wsp, p); err != nil {
			t.Fatal(err)
		}
	}
	e.appendN(t, 3)
	if err := e.log.Finish(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	older := pinned()
	e.appendN(t, 1)
	if err := e.log.Finish(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	newer := pinned()
	refused := func(what string, p audit.Pin, want error) {
		t.Helper()
		pin(p)
		if err := e.log.Finish(ctx, e.wsp); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
		if got := pinned(); got.Checkpoint != p.Checkpoint {
			t.Errorf("%s: the pin moved", what)
		}
	}
	for what, p := range map[string]audit.Pin{"older": older, "no checkpoint yet": {Keys: older.Keys}} {
		pin(p)
		if err := e.log.Finish(ctx, e.wsp); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if end, err := e.log.End(ctx, e.wsp); err != nil || end.Size != 4 || end.Checkpoint != newer.Checkpoint {
			t.Errorf("%s: the end is %+v, %v", what, end, err)
		}
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	vk, _ := tlog.VerifierKey(e.log.Origin(e.wsp), other)
	refused("signed by a key that isn't pinned", audit.Pin{Keys: []tlog.KeyPin{{VKey: vk, From: 1}}}, audit.ErrUnpinnedKey)
	refused("an older tree that isn't the log's", audit.Pin{Keys: older.Keys, Checkpoint: e.signAs(t, 3, tlog.Hash{7})}, audit.ErrFork)
	refused("another tree of the same size", audit.Pin{Keys: older.Keys, Checkpoint: e.signAs(t, 4, tlog.Hash{7})}, audit.ErrFork)

	// A stored checkpoint of another tree than the log's.
	pin(newer)
	e.appendN(t, 1)
	if _, err := e.log.Sequence(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	signed := e.signAs(t, 5, tlog.Hash{7}) // opens a transaction of its own
	if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
		_, err := q.InsertAuditCheckpoint(ctx, store.InsertAuditCheckpointParams{WorkspaceID: string(e.wsp), ID: ids.New(ids.PrefixCheckpoint),
			TreeSize: 5, RootHash: make([]byte, 32), SignedNote: signed, CreatedAt: time.Now()})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	refused("a stored checkpoint of another tree", newer, audit.ErrFork)
	refused("a stored checkpoint of another tree, and none pinned", audit.Pin{Keys: older.Keys}, audit.ErrFork)
}

// The pins of deleted workspaces go, and the files of a write that a gateway didn't finish. Every other file stays: without its
// pin a log can't be signed any more.
func TestPinSweep(t *testing.T) {
	e := setup(t)
	ctx, dir := context.Background(), t.TempDir()
	pins, err := audit.NewFilePins(dir, e.km)
	if err != nil {
		t.Fatal(err)
	}
	const gone, stays = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, name := range []string{gone + ".pin", stays + ".pin", ".pin-torn", ".pin-fresh", "other"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, ".pin-torn"), old, old); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("the database is away")
	if err := pins.Sweep(ctx, func(context.Context, []core.WorkspaceID) ([]core.WorkspaceID, error) { return nil, refused }); !errors.Is(err, refused) {
		t.Errorf("not said: %v", err)
	}
	if err := pins.Sweep(ctx, func(_ context.Context, asked []core.WorkspaceID) ([]core.WorkspaceID, error) {
		if !slices.Equal(asked, []core.WorkspaceID{gone, stays}) {
			t.Errorf("asked about %v", asked)
		}
		return []core.WorkspaceID{gone}, nil
	}); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, f := range files {
		left = append(left, f.Name())
	}
	if want := []string{".pin-fresh", "other", stays + ".pin"}; !slices.Equal(left, slices.Sorted(slices.Values(want))) {
		t.Errorf("left: %v, want %v", left, want)
	}
}
