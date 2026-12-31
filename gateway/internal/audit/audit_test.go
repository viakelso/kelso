package audit_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"pgregory.net/rapid"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/tlog"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type env struct {
	db    *testkit.DB
	st    *store.Store
	km    *keys.Manager
	clock *testkit.Clock
	log   *audit.Log
	wsp   ids.WorkspaceID
	cfg   audit.Config
}

func setup(t *testing.T, mod ...func(*audit.Config)) *env {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(context.Background(), db.AppDSN, store.Options{MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	e := &env{db: db, st: st, clock: testkit.NewClock(t0)}
	e.km = keys.New(st, fakes.NewKeyWrapper(), keys.WithClock(e.clock.Now))
	res, err := st.Bootstrap(context.Background(), store.BootstrapParams{
		WorkspaceName: "Home", OwnerHandle: "alice",
		Provision: e.km.Provision,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.wsp = res.WorkspaceID
	pins, err := audit.NewFilePins(t.TempDir(), e.km)
	if err != nil {
		t.Fatal(err)
	}
	e.cfg = audit.Config{Host: "kelso.test", Now: e.clock.Now, CheckpointEvery: 1000, CheckpointInterval: time.Minute, Pins: pins}
	for _, m := range mod {
		m(&e.cfg)
	}
	e.log = e.newLog(t)
	return e
}

// newLog is a fresh Log over the same database, as after a restart.
func (e *env) newLog(t *testing.T) *audit.Log {
	t.Helper()
	l, err := audit.New(e.st, e.km, e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (e *env) entry(i int) core.AuditEntry {
	return core.AuditEntry{Workspace: e.wsp, Kind: core.AuditCall, Event: "call.completed", Time: e.clock.Now(), Fields: map[string]any{
		"chain":      map[string]any{"root": "usr_alice", "leaf": "agt_bot"},
		"connection": "con_one",
		"op":         "github.issue.comment.create@1",
		"summary":    fmt.Sprintf("Comment %d", i),
		"result":     map[string]any{"status": "ok", "http": 201},
	}}
}

// append writes entries, each in its own transaction, as callers do.
func (e *env) append(t testing.TB, entries ...core.AuditEntry) {
	t.Helper()
	ctx := context.Background()
	for _, en := range entries {
		if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error { return e.log.Append(ctx, q, en) }); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *env) appendN(t testing.TB, n int) {
	t.Helper()
	for i := range n {
		e.append(t, e.entry(i))
	}
}

// settle sequences everything and runs the checkpoint schedule once.
func (e *env) settle(t testing.TB) {
	t.Helper()
	ctx := context.Background()
	for {
		n, err := e.log.Sequence(ctx, e.wsp)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			break
		}
	}
	if _, err := e.log.MaybeCheckpoint(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
}

func (e *env) verify(t testing.TB, trusted ...string) tlog.Report {
	t.Helper()
	rep, _, err := e.log.VerifyLog(context.Background(), e.wsp, audit.VerifyOptions{Trusted: trusted})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func (e *env) checkpoints(t testing.TB) []store.AuditCheckpoint {
	t.Helper()
	var out []store.AuditCheckpoint
	err := e.st.WithWorkspace(context.Background(), e.wsp, func(q *store.Queries) error {
		var err error
		out, err = q.ListAuditCheckpoints(context.Background(), string(e.wsp), 0, 1<<50, 1000)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func hasCode(r tlog.Report, code string) bool {
	for _, p := range r.Problems {
		if p.Code == code {
			return true
		}
	}
	return false
}

func codes(r tlog.Report) []string {
	var out []string
	for _, p := range r.Problems {
		out = append(out, p.String())
	}
	return out
}

// Every row is chained; the chain verifies.
func TestEveryEntryIsChained(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.appendN(t, 5)
	page, err := e.log.List(ctx, e.wsp, core.AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 0 || page.Pending != 5 {
		t.Fatalf("before sequencing: %d items, %d pending", len(page.Items), page.Pending)
	}
	e.settle(t)
	page, err = e.log.List(ctx, e.wsp, core.AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 5 || page.Pending != 0 || !page.Complete {
		t.Fatalf("%+v", page)
	}
	chain := tlog.Genesis
	for i, r := range page.Items {
		if r.Seq != uint64(i+1) || r.State != "present" {
			t.Fatalf("item %d: seq %d state %s", i, r.Seq, r.State)
		}
		// Insertion order is sequence order.
		if !strings.Contains(string(r.Content), fmt.Sprintf(`"Comment %d"`, i)) {
			t.Fatalf("item %d out of order: %s", i, r.Content)
		}
		commit, _ := tlog.Commit(r.Salt, r.Entry)
		chain = tlog.Chain(chain, commit)
		if !bytes.Equal(r.Prev, chain[:]) || !bytes.Equal(r.Commit, commit[:]) {
			t.Fatalf("item %d: chain or commitment", i)
		}
		if !r.Time.Equal(t0) {
			t.Fatalf("item %d time %s", i, r.Time)
		}
	}
	rep := e.verify(t)
	if !rep.OK() || rep.Entries != 5 || rep.Checkpoints != 1 {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
	vr, err := e.log.Verify(ctx, e.wsp, 0, 0)
	if err != nil || !vr.OK || vr.To != 5 {
		t.Fatalf("%+v %v", vr, err)
	}
	// Paging.
	p1, _ := e.log.List(ctx, e.wsp, core.AuditQuery{Limit: 2})
	p2, _ := e.log.List(ctx, e.wsp, core.AuditQuery{Limit: 2, SinceSeq: p1.NextSeq})
	if len(p1.Items) != 2 || p1.Complete || p2.Items[0].Seq != 3 {
		t.Fatalf("paging: %+v %+v", p1, p2)
	}
	// Filters.
	e.append(t, core.AuditEntry{Workspace: e.wsp, Kind: core.AuditAdmin, Event: "policy.activated", Fields: map[string]any{
		"chain": map[string]any{"root": "usr_bob"}}})
	e.settle(t)
	for q, want := range map[core.AuditQuery]int{
		{Kind: core.AuditAdmin}:     1,
		{Kind: core.AuditCall}:      5,
		{Connection: "con_one"}:     5,
		{Connection: "con_two"}:     0,
		{Principal: "agt_bot"}:      5,
		{Principal: "usr_bob"}:      1,
		{Principal: "usr_alice"}:    5,
		{SinceSeq: 5}:               1,
		{SinceSeq: 6, Limit: 10000}: 0,
	} {
		p, err := e.log.List(ctx, e.wsp, q)
		if err != nil || len(p.Items) != want {
			t.Errorf("%+v: %d items, want %d (%v)", q, len(p.Items), want, err)
		}
	}
	if _, err := e.log.List(ctx, e.wsp, core.AuditQuery{Kind: "bogus"}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("bad kind: %v", err)
	}
}

func TestAppendValidation(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	base := e.entry(0)
	for name, mod := range map[string]func(*core.AuditEntry){
		"bad workspace": func(en *core.AuditEntry) { en.Workspace = "nope" },
		"bad kind":      func(en *core.AuditEntry) { en.Kind = "gossip" },
		"no event":      func(en *core.AuditEntry) { en.Event = "" },
		"reserved":      func(en *core.AuditEntry) { en.Fields = map[string]any{"seq": 1} },
		"reserved2":     func(en *core.AuditEntry) { en.Fields = map[string]any{"tenant": "wsp_other"} },
	} {
		en := base
		mod(&en)
		err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error { return e.log.Append(ctx, q, en) })
		if !errors.Is(err, audit.ErrBadEntry) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "xxxx") {
			t.Errorf("%s: error quotes the entry", name)
		}
	}
	if err := e.log.Append(ctx, nil, base); !errors.Is(err, audit.ErrNoQueries) {
		t.Fatal(err)
	}
	// Another workspace's entry can't be written in this workspace's transaction (row-level security).
	other := base
	other.Workspace = ids.WorkspaceID(ids.New(ids.PrefixWorkspace))
	if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error { return e.log.Append(ctx, q, other) }); err == nil {
		t.Fatal("cross-workspace append accepted")
	}
	// A rolled-back transaction leaves no entry: durable exactly when the state change is.
	_ = e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
		if err := e.log.Append(ctx, q, base); err != nil {
			t.Fatal(err)
		}
		return errors.New("roll back")
	})
	e.settle(t)
	if p, _ := e.log.List(ctx, e.wsp, core.AuditQuery{}); len(p.Items) != 0 || p.Pending != 0 {
		t.Fatalf("rolled-back entry visible: %+v", p)
	}
	if _, err := audit.New(e.st, e.km, audit.Config{}); !errors.Is(err, audit.ErrNoHost) {
		t.Fatal(err)
	}
	if _, err := audit.New(e.st, e.km, audit.Config{Host: "kelso.test"}); !errors.Is(err, audit.ErrNoPins) {
		t.Fatal(err)
	}
}

// Append is total in the field values (an executed call is never left unlogged), and what it stores reads back
// as exactly the committed bytes: U+0000, numbers JSON can't carry exactly, values that don't encode, oversized
// values. Property: random field values go through Postgres and verify.
func TestAppendRoundTrip(t *testing.T) {
	ctx := context.Background()
	e := setup(t, func(c *audit.Config) { c.CheckpointEvery = 1 << 20 })
	fixed := []map[string]any{
		{"summary": "issue title with a NUL \x00 inside", "k\x00": "key with NUL"},
		{"n": 1.5e300, "max": math.MaxFloat64, "tiny": math.SmallestNonzeroFloat64, "neg": math.Copysign(0, -1)},
		{"nano": int64(1764590400123456789), "big": uint64(math.MaxUint64), "exact": int64(1 << 53)},
		{"f": func() {}, "nan": math.NaN(), "ch": make(chan int)},
		{"summary": strings.Repeat("x", tlog.MaxEntryBytes), "keep": "small"},
		{"nested": map[string]any{"a": []any{"\u2028", "\x00", 1e21, -1e-7, map[string]any{"": nil}}}},
	}
	for _, f := range fixed {
		e.append(t, core.AuditEntry{Workspace: e.wsp, Kind: core.AuditCall, Event: "call.completed", Fields: f})
	}
	rapid.Check(t, func(rt *rapid.T) {
		f := map[string]any{}
		for i, v := range rapid.SliceOfN(jsonValue(), 1, 6).Draw(rt, "fields") {
			f[fmt.Sprintf("f%d", i)] = v
		}
		if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
			return e.log.Append(ctx, q, core.AuditEntry{Workspace: e.wsp, Kind: core.AuditCall, Event: "call.completed", Fields: f})
		}); err != nil {
			rt.Fatalf("append refused: %v", err)
		}
	})
	e.settle(t)
	if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	if rep := e.verify(t); !rep.OK() {
		t.Fatalf("%v", codes(rep))
	}
	page, _ := e.log.List(ctx, e.wsp, core.AuditQuery{Limit: 6})
	want := []string{`"k\u0000":"key with NUL"`, `"n":1.5e+300`, `"big":"18446744073709551615"`, `"f":"‹unencodable›"`, `"summary":"‹truncated:`, `"\u0000"`}
	for i, w := range want {
		if !strings.Contains(string(page.Items[i].Content), w) {
			t.Errorf("entry %d lacks %s: %s", i+1, w, page.Items[i].Content)
		}
	}
	if !strings.Contains(string(page.Items[4].Content), `"keep":"small"`) {
		t.Errorf("truncation dropped a small field: %s", page.Items[4].Content)
	}
}

// jsonValue draws JSON-like Go values, with the strings and numbers that trouble jsonb and JCS.
func jsonValue() *rapid.Generator[any] {
	leaf := rapid.OneOf(
		rapid.Map(rapid.String(), func(s string) any { return s }),
		rapid.Map(rapid.SampledFrom([]string{"\x00", "a\x00b", "\u2028", "\ufffd", "\\u0000", "\xff"}), func(s string) any { return s }),
		rapid.Map(rapid.Int64(), func(n int64) any { return n }),
		rapid.Map(rapid.Uint64(), func(n uint64) any { return n }),
		rapid.Map(rapid.Float64(), func(f float64) any { return f }),
		rapid.Map(rapid.Bool(), func(b bool) any { return b }),
		rapid.Just[any](nil),
	)
	return rapid.OneOf(leaf,
		rapid.Map(rapid.SliceOfN(leaf, 0, 4), func(v []any) any { return v }),
		rapid.Map(rapid.MapOfN(rapid.String(), leaf, 0, 4), func(m map[string]any) any { return m }),
	)
}

// Sensitive input fields never reach a log row or the sink, and are redacted before hashing.
func TestSensitiveNeverStored(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	secret := canary.New("audit-password")
	en := e.entry(0)
	en.Fields["input"] = map[string]any{"name": "db", "password": audit.Sensitive(secret)}
	e.append(t, en)
	e.settle(t)
	page, err := e.log.List(ctx, e.wsp, core.AuditQuery{})
	if err != nil || len(page.Items) != 1 {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`"password":"‹redacted:%d›"`, len(secret))
	if !strings.Contains(string(page.Items[0].Content), want) {
		t.Fatalf("content %s lacks %s", page.Items[0].Content, want)
	}
	// Nowhere in the audit tables, in an export, or in a printed Sensitive.
	rows, err := e.log.View(e.wsp).Entries(ctx, 1, 100)
	if err != nil {
		t.Fatal(err)
	}
	dump := fmt.Sprintf("%+v %s %s", rows, rows[0].Entry, rows[0].Content)
	var buf bytes.Buffer
	if _, err := e.log.Export(ctx, e.wsp, &buf, 0); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{"stored row": dump, "export": buf.String(), "print": fmt.Sprint(audit.Sensitive(secret))} {
		if strings.Contains(s, canary.Marker) {
			t.Errorf("canary in %s", name)
		}
	}
	// The keyed hash of query text: length and MAC, never the text.
	d, err := e.log.KeyedHash(ctx, e.wsp, "from:alice@example.com")
	if err != nil || d.Len != 22 || len(d.MAC) != 64 {
		t.Fatalf("%+v %v", d, err)
	}
	d2, _ := e.log.KeyedHash(ctx, e.wsp, "from:alice@example.com")
	if d2 != d {
		t.Fatal("keyed hash not deterministic")
	}
}

// Editing, deleting or reordering a row is detected, plus the head and the stored tree. The edits are what an attacker
// with write access to the database could make.
func TestTamperingDetected(t *testing.T) {
	jsonEdit := func(r *store.AuditEntry) {
		r.Body = bytes.Replace(r.Body, []byte("con_one"), []byte("con_two"), 1)
	}
	contentEdit := func(r *store.AuditEntry) {
		r.Content = bytes.Replace(r.Content, []byte("Comment 2"), []byte("Comment X"), 1)
	}
	for name, tc := range map[string]struct {
		view *tamperView
		want string
	}{
		"edited body":     {&tamperView{entries: edit(3, jsonEdit)}, tlog.ProblemEntryEdited},
		"edited content":  {&tamperView{entries: edit(3, contentEdit)}, tlog.ProblemContentMismatch},
		"content dropped": {&tamperView{entries: edit(3, func(r *store.AuditEntry) { r.Content, r.ContentSalt = nil, nil })}, tlog.ProblemContentUnrecorded},
		"edited salt":     {&tamperView{entries: edit(3, func(r *store.AuditEntry) { r.Salt[0] ^= 1 })}, tlog.ProblemEntryEdited},
		"deleted":         {&tamperView{entries: drop(func(s int64) bool { return s != 3 })}, tlog.ProblemEntryMissing},
		"kind relabelled": {&tamperView{entries: edit(2, func(r *store.AuditEntry) { r.Kind = "admin" })}, tlog.ProblemEntryMismatch},
		"body dropped":    {&tamperView{entries: edit(2, func(r *store.AuditEntry) { r.Entry, r.Salt = nil, nil })}, tlog.ProblemBodyMissing},
		"reordered": {&tamperView{entries: func(rows []store.AuditEntry) []store.AuditEntry {
			two, three := int64(3), int64(2)
			rows[1].Seq, rows[2].Seq = &two, &three
			return rows
		}}, tlog.ProblemChainBroken},
		"head moved":     {&tamperView{head: func(h store.AuditHead) store.AuditHead { h.PrevHash = []byte{0}; return h }}, tlog.ProblemHeadMismatch},
		"tree edited":    {&tamperView{zero: true}, tlog.ProblemTreeMismatch},
		"checkpoint row": {&tamperView{cps: func(c []store.AuditCheckpoint) []store.AuditCheckpoint { c[0].RootHash = make([]byte, 32); return c }}, tlog.ProblemCheckpointInvalid},
		"tail removed":   {&tamperView{entries: drop(func(s int64) bool { return s < 5 })}, tlog.ProblemCheckpointBeyondLog},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.appendN(t, 6)
			e.settle(t)
			if rep := e.verify(t); !rep.OK() {
				t.Fatalf("before: %v", codes(rep))
			}
			rep := e.tampered(t, tc.view)
			if rep.OK() || !hasCode(rep, tc.want) {
				t.Fatalf("want %s, got %v", tc.want, codes(rep))
			}
		})
	}
}

// Checkpoints sign the head …; another key fails; removing the tail is caught by them.
func TestCheckpoints(t *testing.T) {
	ctx := context.Background()
	e := setup(t, func(c *audit.Config) { c.CheckpointEvery = 3; c.CheckpointInterval = time.Hour })
	for i := range 7 {
		e.append(t, e.entry(i))
		e.settle(t)
	}
	cps := e.checkpoints(t)
	if len(cps) < 2 {
		t.Fatalf("%d checkpoints", len(cps))
	}
	// Sizes follow the schedule: the first entry, then every 3.
	var sizes []int64
	for _, c := range cps {
		sizes = append(sizes, c.TreeSize)
	}
	if fmt.Sprint(sizes) != "[1 4 7]" {
		t.Fatalf("sizes %v", sizes)
	}
	rep := e.verify(t)
	if !rep.OK() || rep.Checkpoints != 3 || rep.Covered != 7 {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
	// The latest checkpoint verifies with the published log key, as an outside verifier would check it.
	cp, err := e.log.Checkpoint(ctx, e.wsp)
	if err != nil || cp.TreeSize != 7 || cp.Origin != "kelso.test/t/"+string(e.wsp) {
		t.Fatalf("%+v %v", cp, err)
	}
	ks, err := e.log.LogKeys(ctx, e.wsp)
	if err != nil || len(ks.Pins()) != 1 || ks.Pins()[0].From != 1 || ks.Pins()[0].Until != 0 {
		t.Fatal(ks, err)
	}
	if o, err := tlog.Open(cp.SignedNote, cp.Origin, ks); err != nil || o.Root != cp.RootHash {
		t.Fatalf("open: %v", err)
	}
	// A checkpoint signed by a key that isn't the workspace's log key fails.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := tlog.NewSigner(cp.Origin, pub, func(m []byte) ([]byte, error) { return ed25519.Sign(priv, m), nil })
	forged, _ := tlog.Sign(tlog.Checkpoint{Origin: cp.Origin, Size: 8, Root: cp.RootHash}, s)
	forgedRow := store.AuditCheckpoint{WorkspaceID: string(e.wsp), ID: ids.New(ids.PrefixCheckpoint), TreeSize: 8, RootHash: cp.RootHash[:], SignedNote: forged}
	if rep := e.tampered(t, &tamperView{cps: func(c []store.AuditCheckpoint) []store.AuditCheckpoint { return append(c, forgedRow) }}); !hasCode(rep, tlog.ProblemCheckpointInvalid) {
		t.Fatalf("forged checkpoint: %v", codes(rep))
	}
	// Removing the tail after a checkpoint, head included: the checkpoint names entries that are gone.
	five, _, _ := e.log.View(e.wsp).Entry(ctx, 5)
	rep = e.tampered(t, &tamperView{
		entries: drop(func(s int64) bool { return s < 6 }),
		head: func(h store.AuditHead) store.AuditHead {
			h.Seq, h.TreeSize, h.PrevHash = 5, 5, five.PrevHash
			return h
		},
	})
	if !hasCode(rep, tlog.ProblemCheckpointBeyondLog) || hasCode(rep, tlog.ProblemHeadMismatch) {
		t.Fatalf("truncation: %v", codes(rep))
	}
	// No checkpoint before the first entry.
	e2 := setup(t)
	if _, err := e2.log.Checkpoint(ctx, e2.wsp); kelso.CodeOf(err) != problem.NotFound {
		t.Fatal(err)
	}
	if wrote, err := e2.log.MaybeCheckpoint(ctx, e2.wsp); wrote || err != nil {
		t.Fatal(wrote, err)
	}
}

// The checkpoint schedule survives a restart and time-based checkpoints.
func TestScheduleSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	e := setup(t, func(c *audit.Config) { c.CheckpointEvery = 4; c.CheckpointInterval = 10 * time.Minute })
	e.appendN(t, 3)
	e.settle(t) // first checkpoint at 3
	e.log = e.newLog(t)
	e.clock.Advance(11 * time.Minute)
	e.appendN(t, 1)
	e.settle(t) // time-based: 4
	e.appendN(t, 2)
	e.settle(t) // not due
	if wrote, err := e.log.MaybeCheckpoint(ctx, e.wsp); wrote || err != nil {
		t.Fatalf("not due: %v %v", wrote, err)
	}
	e.appendN(t, 2)
	e.settle(t) // 8 = 4 + 4: count-based
	var sizes []int64
	for _, c := range e.checkpoints(t) {
		sizes = append(sizes, c.TreeSize)
	}
	if fmt.Sprint(sizes) != "[3 4 8]" {
		t.Fatalf("sizes %v", sizes)
	}
	if rep := e.verify(t); !rep.OK() || rep.Checkpoints != 3 {
		t.Fatalf("%v", codes(rep))
	}
	// CheckpointNow covers the tail early; nothing to do when nothing grew.
	e.appendN(t, 1)
	e.settle(t)
	if wrote, err := e.log.CheckpointNow(ctx, e.wsp); !wrote || err != nil {
		t.Fatal(wrote, err)
	}
	if wrote, err := e.log.CheckpointNow(ctx, e.wsp); wrote || err != nil {
		t.Fatal(wrote, err)
	}
}

// Deleting checkpoints is detected: an edited and re-chained log does not verify, and the residual its head anchor
// closed, here closed by a checkpoint held outside the database.
func TestRechainedLog(t *testing.T) {
	ctx := context.Background()
	e := setup(t, func(c *audit.Config) { c.CheckpointEvery = 3; c.CheckpointInterval = time.Hour })
	for i := range 8 {
		e.append(t, e.entry(i))
		e.settle(t)
	}
	// Rechained with the checkpoints left in place: the signed roots don't match.
	v := rechainView(t, e, 2)
	if rep := e.tampered(t, v); !hasCode(rep, tlog.ProblemCheckpointRoot) {
		t.Fatalf("rechained: %v", codes(rep))
	}
	// All checkpoints deleted too: the pinned checkpoint, held outside the database, doesn't match, and isn't stored.
	v.cps = func([]store.AuditCheckpoint) []store.AuditCheckpoint { return nil }
	if rep := e.tampered(t, v); !hasCode(rep, tlog.ProblemCheckpointMissing) || !hasCode(rep, tlog.ProblemCheckpointRoot) {
		t.Fatalf("checkpoints deleted: %v", codes(rep))
	}
	// Only the last one deleted: the pin shows it at once, no grace period.
	f := setup(t, func(c *audit.Config) { c.CheckpointEvery = 1000; c.CheckpointInterval = time.Minute })
	f.appendN(t, 3)
	f.settle(t)
	f.clock.Advance(2 * time.Minute)
	f.appendN(t, 2)
	f.settle(t)
	if n := len(f.checkpoints(t)); n != 2 {
		t.Fatalf("%d checkpoints", n)
	}
	hide := &tamperView{cps: func(c []store.AuditCheckpoint) []store.AuditCheckpoint { return c[:1] }}
	if rep := f.tampered(t, hide); !hasCode(rep, tlog.ProblemCheckpointMissing) {
		t.Fatalf("last checkpoint deleted: %v", codes(rep))
	}
	// Without a pin (a gateway that lost it), the schedule is the only check: within the grace period it can't
	// tell a deleted checkpoint from one not yet due. This is why the pin is required.
	// Someone holding both the database and the log key can re-sign a rewritten log; the gateway's pinned
	// checkpoint (and a verifier's last one, a witness's) catches that.
	g := setup(t)
	g.appendN(t, 5)
	g.settle(t)
	held, _ := g.log.Checkpoint(ctx, g.wsp)
	gv := rechainView(t, g, 2)
	root, err := tlog.TreeRoot(5, gv.Hashes(ctx))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := g.km.Current(ctx, g.wsp, keywrap.PurposeLogSign)
	s, _ := tlog.NewSigner(held.Origin, k.PublicKey.(ed25519.PublicKey), func(m []byte) ([]byte, error) {
		sig, _, err := g.km.Sign(ctx, g.wsp, keywrap.PurposeLogSign, m)
		return sig, err
	})
	resigned, err := tlog.Sign(tlog.Checkpoint{Origin: held.Origin, Size: 5, Root: root}, s)
	if err != nil {
		t.Fatal(err)
	}
	gv.cps = func([]store.AuditCheckpoint) []store.AuditCheckpoint {
		return []store.AuditCheckpoint{{WorkspaceID: string(g.wsp), ID: "ckp_x", TreeSize: 5, RootHash: root[:], SignedNote: resigned}}
	}
	if rep := g.tampered(t, gv); !hasCode(rep, tlog.ProblemCheckpointFork) {
		t.Fatalf("self-consistent rewrite against the pin: %v", codes(rep))
	}
	if rep := g.tampered(t, gv, held.SignedNote); !hasCode(rep, tlog.ProblemCheckpointFork) {
		t.Fatalf("held checkpoint: %v", codes(rep))
	}
}

// A forked checkpoint: the log key signed two roots for one size.
func TestForkedCheckpoint(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.appendN(t, 4)
	e.settle(t)
	cp, _ := e.log.Checkpoint(ctx, e.wsp)
	k, _ := e.km.Current(ctx, e.wsp, keywrap.PurposeLogSign)
	s, _ := tlog.NewSigner(cp.Origin, k.PublicKey.(ed25519.PublicKey), func(m []byte) ([]byte, error) {
		sig, _, err := e.km.Sign(ctx, e.wsp, keywrap.PurposeLogSign, m)
		return sig, err
	})
	other := cp.RootHash
	other[0] ^= 1
	fork, err := tlog.Sign(tlog.Checkpoint{Origin: cp.Origin, Size: cp.TreeSize, Root: other}, s)
	if err != nil {
		t.Fatal(err)
	}
	if rep := e.verify(t, fork); !hasCode(rep, tlog.ProblemCheckpointFork) {
		t.Fatalf("%v", codes(rep))
	}
}

// Concurrent appends from many transactions and concurrent sequencers yield a gapless sequence (run under -race).
func TestConcurrentAppendsGapless(t *testing.T) {
	ctx := context.Background()
	e := setup(t, func(c *audit.Config) { c.BatchSize = 7 })
	const writers, each = 8, 25
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var seqWG sync.WaitGroup
	for range 2 {
		seqWG.Go(func() {
			l := e.newLog(t)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := l.Sequence(ctx, e.wsp); err != nil {
					t.Error(err)
					return
				}
				if _, err := l.MaybeCheckpoint(ctx, e.wsp); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	for w := range writers {
		wg.Go(func() {
			for i := range each {
				en := e.entry(w*1000 + i)
				// Two entries in one transaction, as a state change with two events.
				if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
					if err := e.log.Append(ctx, q, en); err != nil {
						return err
					}
					return e.log.Append(ctx, q, en)
				}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	close(stop)
	seqWG.Wait()
	e.settle(t)
	if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	var seqs []uint64
	for since := uint64(0); ; {
		p, err := e.log.List(ctx, e.wsp, core.AuditQuery{SinceSeq: since, Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p.Items {
			seqs = append(seqs, r.Seq)
		}
		if p.Complete {
			break
		}
		since = p.NextSeq
	}
	if len(seqs) != 2*writers*each {
		t.Fatalf("%d entries", len(seqs))
	}
	for i, s := range seqs {
		if s != uint64(i+1) {
			t.Fatalf("gap at %d: %d", i+1, s)
		}
	}
	if rep := e.verify(t); !rep.OK() || rep.Covered != uint64(len(seqs)) {
		t.Fatalf("%v", codes(rep))
	}
}

// Log key rotation: the announcing checkpoint carries both signatures and activates the staged key, later ones carry
// the new key's, and every checkpoint stays verifiable.
func TestLogKeyRotation(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.appendN(t, 2)
	e.settle(t)
	old, _ := e.km.Current(ctx, e.wsp, keywrap.PurposeLogSign)
	origin := e.log.Origin(e.wsp)
	// What someone who later steals the old key could sign: a checkpoint of a size it never reached.
	oldSigner, _ := tlog.NewSigner(origin, old.PublicKey.(ed25519.PublicKey), func(m []byte) ([]byte, error) {
		sig, _, err := e.km.SignWith(ctx, e.wsp, keywrap.PurposeLogSign, old.Version, m)
		return sig, err
	})
	stolen, err := tlog.Sign(tlog.Checkpoint{Origin: origin, Size: 6, Root: tlog.Hash{1}}, oldSigner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.km.Stage(ctx, e.wsp, keywrap.PurposeLogSign); err != nil {
		t.Fatal(err)
	}
	e.appendN(t, 2)
	e.settle(t)
	if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	cp, _ := e.log.Checkpoint(ctx, e.wsp)
	if n := strings.Count(cp.SignedNote, "\n— "); n != 2 {
		t.Fatalf("announcing checkpoint has %d signatures:\n%s", n, cp.SignedNote)
	}
	// The checkpoint both keys signed activated the staged key (ADR-0047: keys rotate-signing --purpose log-sign).
	if k, err := e.km.Current(ctx, e.wsp, keywrap.PurposeLogSign); err != nil || k.Version != old.Version+1 {
		t.Fatalf("after the announcing checkpoint the active log key is %+v, %v; want the staged one", k, err)
	}
	e.appendN(t, 2)
	e.settle(t)
	if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	cp2, _ := e.log.Checkpoint(ctx, e.wsp)
	if n := strings.Count(cp2.SignedNote, "\n— "); n != 1 {
		t.Fatalf("after activation %d signatures", n)
	}
	newKey, _ := e.km.Current(ctx, e.wsp, keywrap.PurposeLogSign)
	nv, _ := tlog.KeyVerifiers(cp2.Origin, newKey.PublicKey.(ed25519.PublicKey))
	if _, err := tlog.Open(cp2.SignedNote, cp2.Origin, nv); err != nil {
		t.Fatalf("new key: %v", err)
	}
	if _, err := tlog.Open(cp.SignedNote, cp.Origin, nv); err != nil {
		t.Fatalf("announcing checkpoint under the new key: %v", err)
	}
	if rep := e.verify(t); !rep.OK() || rep.Checkpoints != 3 {
		t.Fatalf("%v", codes(rep))
	}
	// The pin: the old key's window closed at the announcing checkpoint, the new key's opened there.
	ks, err := e.log.LogKeys(ctx, e.wsp)
	if err != nil {
		t.Fatal(err)
	}
	pins := ks.Pins()
	if len(pins) != 2 || pins[0].From != 2 || pins[0].Until != 4 || pins[1].From != 4 || pins[1].Until != 0 {
		t.Fatalf("pins %+v", pins)
	}
	if rep := e.verify(t, stolen); !hasCode(rep, tlog.ProblemKeyWindow) {
		t.Fatalf("old key beyond its window: %v", codes(rep))
	}
	// Disabling the old version changes nothing for checkpoints it signed in its window.
	if err := e.km.DisableVersion(ctx, e.wsp, keywrap.PurposeLogSign, old.Version); err != nil {
		t.Fatal(err)
	}
	if rep := e.verify(t); !rep.OK() {
		t.Fatalf("after disabling: %v", codes(rep))
	}
}

// Proofs from the log check with the transparency-dev verifier against the signed checkpoint.
func TestProofs(t *testing.T) {
	ctx := context.Background()
	e := setup(t, func(c *audit.Config) { c.CheckpointEvery = 5 })
	for i := range 23 {
		e.append(t, e.entry(i))
		e.settle(t)
	}
	cps := e.checkpoints(t)
	page, _ := e.log.List(ctx, e.wsp, core.AuditQuery{Limit: 100})
	ks, _ := e.log.LogKeys(ctx, e.wsp)
	for _, c := range cps {
		o, err := tlog.Open(c.SignedNote, e.log.Origin(e.wsp), ks)
		if err != nil {
			t.Fatal(err)
		}
		size := o.Size
		for seq := uint64(1); seq <= size; seq++ {
			p, err := e.log.InclusionProof(ctx, e.wsp, seq, size)
			if err != nil {
				t.Fatal(err)
			}
			if p.LeafIndex != seq-1 || p.TreeSize != size {
				t.Fatalf("%+v", p)
			}
			leaf := page.Items[seq-1].Leaf
			if err := proof.VerifyInclusion(rfc6962.DefaultHasher, seq-1, size, leaf, p.Hashes, o.Root[:]); err != nil {
				t.Fatalf("inclusion %d in %d: %v", seq, size, err)
			}
		}
		for _, c2 := range cps {
			o2, _ := tlog.Open(c2.SignedNote, e.log.Origin(e.wsp), ks)
			if o2.Size < size {
				continue
			}
			p, err := e.log.ConsistencyProof(ctx, e.wsp, size, o2.Size)
			if err != nil {
				t.Fatal(err)
			}
			if err := proof.VerifyConsistency(rfc6962.DefaultHasher, size, o2.Size, p.Hashes, o.Root[:], o2.Root[:]); err != nil {
				t.Fatalf("consistency %d→%d: %v", size, o2.Size, err)
			}
		}
	}
	for name, err := range map[string]error{
		"seq 0":           func() error { _, err := e.log.InclusionProof(ctx, e.wsp, 0, 5); return err }(),
		"seq > size":      func() error { _, err := e.log.InclusionProof(ctx, e.wsp, 6, 5); return err }(),
		"size > log":      func() error { _, err := e.log.InclusionProof(ctx, e.wsp, 1, 24); return err }(),
		"from 0":          func() error { _, err := e.log.ConsistencyProof(ctx, e.wsp, 0, 5); return err }(),
		"from > to":       func() error { _, err := e.log.ConsistencyProof(ctx, e.wsp, 6, 5); return err }(),
		"to > log":        func() error { _, err := e.log.ConsistencyProof(ctx, e.wsp, 1, 99); return err }(),
		"empty workspace": func() error { e2 := setup(t); _, err := e2.log.InclusionProof(ctx, e2.wsp, 1, 1); return err }(),
		"huge size":       func() error { _, err := e.log.InclusionProof(ctx, e.wsp, 1, 1<<62); return err }(),
		"huge from/to":    func() error { _, err := e.log.ConsistencyProof(ctx, e.wsp, 1<<62, 1<<63); return err }(),
		"seq unbounded":   func() error { _, err := e.log.InclusionProof(ctx, e.wsp, 1<<63, 1<<63); return err }(),
	} {
		if kelso.CodeOf(err) != problem.InvalidInput {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Pruning keeps the chain verifiable.
func TestPruneAndErase(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.appendN(t, 4)
	e.settle(t)
	time.Sleep(20 * time.Millisecond)
	cut := time.Now()
	time.Sleep(20 * time.Millisecond)
	e.appendN(t, 1)
	e.settle(t)
	// Only checkpointed entries are pruned: nothing covers entry 5 yet besides the first checkpoint of size 4.
	n, err := e.log.Prune(ctx, e.wsp, cut)
	if err != nil || n != 4 {
		t.Fatalf("pruned %d: %v", n, err)
	}
	e.settle(t)
	if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	rep := e.verify(t)
	if !rep.OK() || rep.NPruned != 4 {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
	// Erasure (12 Erasure): body and salt go, the entry shows as erased, an admin entry records it.
	if err := e.log.Erase(ctx, e.wsp, 5, "usr_admin", "data-subject request"); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		seq    uint64
		reason string
		want   problem.Code
	}{
		"twice":     {5, "again", problem.Conflict},
		"pruned":    {1, "x", problem.Conflict},
		"unknown":   {99, "x", problem.NotFound},
		"zero":      {0, "x", problem.InvalidInput},
		"no reason": {5, "", problem.InvalidInput},
		"long":      {5, strings.Repeat("r", 501), problem.InvalidInput},
	} {
		if err := e.log.Erase(ctx, e.wsp, tc.seq, "usr_admin", tc.reason); kelso.CodeOf(err) != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.settle(t)
	if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	page, _ := e.log.List(ctx, e.wsp, core.AuditQuery{})
	if page.Items[4].State != "erased" || page.Items[4].Entry != nil || page.Items[4].Content != nil || page.Items[4].ContentSalt != nil || page.Items[0].State != "pruned" {
		t.Fatalf("%+v", page.Items[4])
	}
	last := page.Items[len(page.Items)-1]
	if !strings.Contains(string(last.Entry), `"event":"audit.erased"`) || !strings.Contains(string(last.Entry), `"erased_seq":5`) {
		t.Fatalf("no erasure entry: %s", last.Entry)
	}
	rep = e.verify(t)
	if !rep.OK() || rep.NErased != 1 || rep.NPruned != 4 {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
	// Records and evidence can't be erased.
	e.append(t, audit.PasskeyRegistered(e.wsp, "usr_alice", []byte{1}, []byte("k"), -8, "kelso.test", "https://kelso.test", e.clock.Now()))
	e.settle(t)
	page, _ = e.log.List(ctx, e.wsp, core.AuditQuery{})
	for _, it := range page.Items {
		ev := tlog.EntryField(it.Entry, "event")
		if it.Entry == nil || (ev != audit.EventErased && ev != audit.EventPruned && ev != audit.EventPasskeyRegistered) {
			continue
		}
		if err := e.log.Erase(ctx, e.wsp, it.Seq, "usr_admin", "x"); kelso.CodeOf(err) != problem.Conflict {
			t.Errorf("erased %s: %v", ev, err)
		}
	}
}

// A body dropped without the record design 12 requires (an attacker with UPDATE on the table) is a finding, for
// erasure and for pruning alike, and a range ending before the record finds it by reading ahead.
func TestSilentErasure(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.appendN(t, 6)
	e.settle(t)
	now := e.clock.Now()
	silent := func(state string, seqs ...int64) *tamperView {
		return &tamperView{entries: func(rows []store.AuditEntry) []store.AuditEntry {
			for i := range rows {
				for _, s := range seqs {
					if *rows[i].Seq == s {
						rows[i].Body, rows[i].Entry, rows[i].Salt = nil, nil, nil
						if state == "erased" {
							rows[i].ErasedAt = &now
						} else {
							rows[i].PrunedAt = &now
						}
					}
				}
			}
			return rows
		}}
	}
	if rep := e.tampered(t, silent("erased", 3)); !hasCode(rep, tlog.ProblemErasureUnrecorded) {
		t.Fatalf("silent erase: %v", codes(rep))
	}
	if rep := e.tampered(t, silent("pruned", 1, 2)); !hasCode(rep, tlog.ProblemPruneUnrecorded) {
		t.Fatalf("silent prune: %v", codes(rep))
	}
	// A real erasure with its record verifies, also for a range that ends before the record.
	if err := e.log.Erase(ctx, e.wsp, 3, "usr_admin", "request"); err != nil {
		t.Fatal(err)
	}
	if rep := e.verify(t); !rep.OK() {
		t.Fatalf("recorded erasure: %v", codes(rep))
	}
	rep, _, err := e.log.VerifyLog(ctx, e.wsp, audit.VerifyOptions{From: 2, To: 4})
	if err != nil || !rep.OK() {
		t.Fatalf("range before the record: %v %v", codes(rep), err)
	}
}

// The export sink receives every row and checkpoint; a gap or mismatch shows in verify, with the open verifier in
// pkg/tlog.
func TestExport(t *testing.T) {
	ctx := context.Background()
	e := setup(t, func(c *audit.Config) { c.CheckpointEvery = 4 })
	for i := range 10 {
		e.append(t, e.entry(i))
		e.settle(t)
	}
	ks, _ := e.log.LogKeys(ctx, e.wsp)
	opts := tlog.VerifierOptions{Origin: e.log.Origin(e.wsp), Keys: ks, Workspace: string(e.wsp)}
	var buf bytes.Buffer
	last, err := e.log.Export(ctx, e.wsp, &buf, 0)
	if err != nil || last != 9 {
		t.Fatalf("last %d: %v", last, err) // checkpoints at 1, 5, 9: entry 10 is not covered yet
	}
	rep, err := tlog.VerifyExport(bytes.NewReader(buf.Bytes()), opts)
	if err != nil || !rep.OK() || rep.Entries != 9 || rep.Checkpoints != 3 {
		t.Fatalf("%v %+v %v", codes(rep), rep, err)
	}
	// From the middle.
	var part bytes.Buffer
	if _, err := e.log.Export(ctx, e.wsp, &part, 4); err != nil {
		t.Fatal(err)
	}
	rep, err = tlog.VerifyExport(&part, opts)
	if err != nil || !rep.OK() || rep.From != 4 || rep.Checkpoints != 2 {
		t.Fatalf("partial: %v %+v %v", codes(rep), rep, err)
	}
	// An entry removed from the export, or the log's last entries withheld from it.
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	cut := strings.Join(append(append([]string{}, lines[:3]...), lines[4:]...), "\n") + "\n"
	if rep, _ := tlog.VerifyExport(strings.NewReader(cut), opts); rep.OK() {
		t.Fatal("gap in the export verifies")
	}
	// Empty log: empty export.
	e2 := setup(t)
	var empty bytes.Buffer
	if last, err := e2.log.Export(ctx, e2.wsp, &empty, 0); err != nil || last != 0 || empty.Len() != 0 {
		t.Fatal(last, err, empty.Len())
	}
	// A partial verification range in the database.
	rep, _, err = e.log.VerifyLog(ctx, e.wsp, audit.VerifyOptions{From: 3, To: 7})
	if err != nil || !rep.OK() || rep.From != 3 || rep.To != 7 {
		t.Fatalf("range: %v %+v %v", codes(rep), rep, err)
	}
}

// jobOf is the log's job as the gateway runs it, with a search for unannounced work every find.
func jobOf(l *audit.Log, find time.Duration) jobs.Job {
	return jobs.Job{Name: "log", Run: l.Round, Delay: audit.DefaultSequenceInterval, Find: l.Waiting, FindEvery: find}
}

// background runs the job of l for home and the workspaces of the directory until stop, or the end of the test.
func (e *env) background(t *testing.T, job jobs.Job, logs io.Writer) (r *jobs.Runner, stop func()) {
	t.Helper()
	idn, err := store.OpenIdentity(context.Background(), e.db.IdentityDSN, e.db.IdentitySchema, store.Options{MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	r, err = jobs.New(jobs.Config{Home: e.wsp, Directory: idn, Exists: e.st.WorkspaceExists,
		Log: slog.New(slog.NewTextHandler(logs, nil))}, job)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return r, stop
}

// sequenced waits until wsp's log lists n entries and has a checkpoint.
func (e *env) sequenced(t *testing.T, wsp core.WorkspaceID, n int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		p, err := e.log.List(context.Background(), wsp, core.AuditQuery{})
		_, cerr := e.log.Checkpoint(context.Background(), wsp)
		if err == nil && cerr == nil && len(p.Items) == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not sequenced and checkpointed: %d entries, want %d: %v %v", wsp, len(p.Items), n, err, cerr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (e *env) appendTo(t *testing.T, l *audit.Log, wsp core.WorkspaceID) {
	t.Helper()
	if err := e.st.WithWorkspace(context.Background(), wsp, func(q *store.Queries) error {
		return l.Append(context.Background(), q, core.AuditEntry{Workspace: wsp, Kind: core.AuditSystem, Event: "test.entry", Time: t0})
	}); err != nil {
		t.Fatal(err)
	}
}

// Every workspace's entries are numbered and get a checkpoint once they are committed, without a search for them.
func TestLogOfEveryWorkspace(t *testing.T) {
	var r atomic.Pointer[jobs.Runner]
	e := setup(t, func(c *audit.Config) { c.Appended = func(w core.WorkspaceID) { r.Load().Wake("log", w) } })
	other := storetest.NewWorkspace(t, e.db, e.st, "bob", e.km.Provision).ID
	run, stop := e.background(t, jobOf(e.log, time.Hour), io.Discard)
	r.Store(run)
	for run.Ready(e.wsp) != nil || run.Ready(other) != nil {
		time.Sleep(5 * time.Millisecond)
	}
	e.appendN(t, 3)
	e.appendTo(t, e.log, other)
	e.sequenced(t, e.wsp, 3)
	e.sequenced(t, other, 1)
	stop()
	if f := run.Failing(); len(f) != 0 {
		t.Errorf("failing: %+v", f)
	}
}

// A process that dies between its commit and the wake-up, and one without background work, leave entries that are found.
func TestEntryNobodyAnnouncedIsFound(t *testing.T) {
	e := setup(t)
	other := storetest.NewWorkspace(t, e.db, e.st, "bob", e.km.Provision).ID
	run, _ := e.background(t, jobOf(e.log, 100*time.Millisecond), io.Discard)
	for run.Ready(e.wsp) != nil || run.Ready(other) != nil {
		time.Sleep(5 * time.Millisecond)
	}
	dead := e.newLog(t) // its Appended is never called
	e.appendTo(t, dead, other)
	e.appendTo(t, dead, e.wsp)
	e.sequenced(t, other, 1)
	e.sequenced(t, e.wsp, 1)
}

// A gateway that numbered an entry and ended before its checkpoint was due leaves nothing without a number. Another one,
// whose own rounds are long done, still signs the checkpoint when it is due.
func TestCheckpointOfADeadGatewayIsFound(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	run, _ := e.background(t, jobOf(e.log, 100*time.Millisecond), io.Discard)
	e.appendN(t, 1)
	e.sequenced(t, e.wsp, 1)
	for run.Ready(e.wsp) != nil {
		time.Sleep(5 * time.Millisecond)
	}
	dead := e.newLog(t)
	e.appendTo(t, dead, e.wsp)
	if _, err := dead.Round(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	signed := func() uint64 {
		t.Helper()
		var n int64
		if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
			c, err := q.GetLatestAuditCheckpoint(ctx, string(e.wsp))
			n = c.TreeSize
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return uint64(n) // #nosec G115 -- a small count
	}
	time.Sleep(300 * time.Millisecond)
	if n := signed(); n != 1 {
		t.Fatalf("a checkpoint of %d entries before it was due", n)
	}
	e.clock.Advance(audit.DefaultCheckpointInterval)
	for deadline := time.Now().Add(30 * time.Second); signed() != 2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("nobody signed the checkpoint")
		}
	}
}

// Appended hears of an entry once it is committed, and of none that was rolled back.
func TestAppendedAfterTheCommit(t *testing.T) {
	ctx := context.Background()
	var heard []core.WorkspaceID
	e := setup(t, func(c *audit.Config) { c.Appended = func(w core.WorkspaceID) { heard = append(heard, w) } })
	entry := core.AuditEntry{Workspace: e.wsp, Kind: core.AuditSystem, Event: "test.entry", Time: t0}
	boom := errors.New("boom")
	if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
		return errors.Join(e.log.Append(ctx, q, entry), boom)
	}); !errors.Is(err, boom) || len(heard) != 0 {
		t.Errorf("rolled back: heard %v, %v", heard, err)
	}
	if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
		if err := e.log.Append(ctx, q, entry); err != nil || len(heard) != 0 {
			t.Errorf("before the commit: heard %v, %v", heard, err)
		}
		return nil
	}); err != nil || !slices.Equal(heard, []core.WorkspaceID{e.wsp}) {
		t.Errorf("committed: heard %v, %v", heard, err)
	}
}

// Two gateways that number one log at the same time number each entry once, without a gap.
func TestTwoGatewaysNumberOneLog(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.appendN(t, 40)
	var wg sync.WaitGroup
	for range 4 {
		l := e.newLog(t)
		wg.Go(func() {
			if _, err := l.Round(ctx, e.wsp); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if rep, _, err := e.log.VerifyLog(ctx, e.wsp, audit.VerifyOptions{}); err != nil || !rep.OK() || rep.To != 40 {
		t.Errorf("%+v %v", rep, err)
	}
}

// A round says when the next checkpoint falls due, and nothing once the log stands still.
func TestRoundSaysWhenTheCheckpointIsDue(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	round := func(want time.Duration) {
		t.Helper()
		if next, err := e.log.Round(ctx, e.wsp); err != nil || next != want {
			t.Errorf("due in %v, want %v: %v", next, want, err)
		}
	}
	round(0)
	e.appendN(t, 1)
	round(0) // the first checkpoint is signed at once
	e.appendN(t, 1)
	e.clock.Advance(20 * time.Second)
	round(40 * time.Second)
	e.clock.Advance(40 * time.Second)
	round(0)
	if ok, err := e.log.CheckpointNow(ctx, e.wsp); err != nil || ok {
		t.Errorf("the due checkpoint wasn't signed: %v %v", ok, err)
	}
}

// Work is due when the gateway stops: the cancelled context is reported neither as a failure nor as a tampered pin.
func TestShutdownIsNoFailure(t *testing.T) {
	var errs []error
	e := setup(t, func(c *audit.Config) { c.OnError = func(err error) { errs = append(errs, err) } })
	e.appendN(t, 3)
	if _, err := e.log.Round(context.Background(), e.wsp); err != nil {
		t.Fatal(err)
	}
	e.appendN(t, 2)
	e.clock.Advance(2 * time.Minute)
	started, stopping := make(chan struct{}), make(chan struct{})
	var logs strings.Builder
	run, stop := e.background(t, jobs.Job{Name: "log", Run: func(ctx context.Context, w core.WorkspaceID) (time.Duration, error) {
		close(started)
		<-stopping
		<-ctx.Done()
		return e.log.Round(ctx, w)
	}}, &logs)
	<-started
	close(stopping)
	stop()
	if len(errs) != 0 || len(run.Failing()) != 0 || logs.Len() != 0 {
		t.Errorf("alarms %v, failing %+v, log %q", errs, run.Failing(), logs.String())
	}
}

// An entry written while a change set or setup mode applies an admin change names it (30 Agent-driven setup).
func TestAppendNamesAdminVia(t *testing.T) {
	ctx := context.Background()
	e := setup(t, func(c *audit.Config) { c.CheckpointEvery = 1 << 20 })
	via := core.WithAdminVia(ctx, core.AdminVia{ChangeSet: "chs_test", Agent: "agt_test"})
	for _, c := range []context.Context{ctx, via} {
		if err := e.st.WithWorkspace(c, e.wsp, func(q *store.Queries) error {
			return e.log.Append(c, q, core.AuditEntry{Workspace: e.wsp, Kind: core.AuditAdmin, Event: "policy.activated",
				Fields: map[string]any{"version": 2}})
		}); err != nil {
			t.Fatal(err)
		}
	}
	e.settle(t)
	page, _ := e.log.List(ctx, e.wsp, core.AuditQuery{Limit: 2})
	if len(page.Items) != 2 {
		t.Fatalf("entries: %d", len(page.Items))
	}
	var named int
	for _, it := range page.Items {
		if strings.Contains(string(it.Content), `"via":{"agent":"agt_test","change_set":"chs_test"}`) {
			named++
		} else if strings.Contains(string(audit.Body(it)), `"via"`) {
			t.Fatalf("an entry outside the set names it: %s", audit.Body(it))
		}
	}
	if named != 1 {
		t.Fatalf("named %d", named)
	}
}

// An app's key set stays in the log while a decision within retention may rest on it (35 Audit): pruning keeps an
// app's newest app.keys_seen entry, and an older one until the set that replaced it was logged at least
// AppKeysGrace before the cut-off (a fetched set stays in use that long). app.keys_seen can't be erased.
func TestPruneKeepsAppKeySets(t *testing.T) {
	ctx := context.Background()
	keys := func(app, jkt string) core.AuditEntry {
		return core.AuditEntry{Workspace: "", Kind: core.AuditAdmin, Event: core.EventAppKeysSeen,
			Fields: map[string]any{"app": app, "source": "jwks", "keys": []map[string]any{{"kid": "k1", "jkt": jkt}}}}
	}
	for name, tc := range map[string]struct {
		grace time.Duration
		want  []string // the app.keys_seen entries left, by jkt
	}{
		"replaced before the grace": {time.Millisecond, []string{"a2", "b1"}},
		"replaced within the grace": {time.Hour, []string{"a1", "a2", "b1"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, func(c *audit.Config) { c.AppKeysGrace = tc.grace })
			a1, a2, b1 := keys("app_a", "a1"), keys("app_a", "a2"), keys("app_b", "b1")
			for _, k := range []*core.AuditEntry{&a1, &a2, &b1} {
				k.Workspace = e.wsp
			}
			e.append(t, a1)
			time.Sleep(20 * time.Millisecond)
			e.append(t, a2, b1)
			e.appendN(t, 2)
			e.settle(t)
			time.Sleep(20 * time.Millisecond)
			if _, err := e.log.Prune(ctx, e.wsp, time.Now()); err != nil {
				t.Fatal(err)
			}
			page, _ := e.log.List(ctx, e.wsp, core.AuditQuery{})
			var left []string
			for _, it := range page.Items {
				if tlog.EntryField(it.Entry, "event") == core.EventAppKeysSeen {
					var f struct{ Keys []struct{ JKT string } }
					_ = json.Unmarshal(audit.Body(it), &f)
					left = append(left, f.Keys[0].JKT)
					if err := e.log.Erase(ctx, e.wsp, it.Seq, "usr_admin", "x"); kelso.CodeOf(err) != problem.Conflict {
						t.Errorf("erased app.keys_seen: %v", err)
					}
				}
			}
			slices.Sort(left)
			if !slices.Equal(left, tc.want) {
				t.Fatalf("left %v, want %v", left, tc.want)
			}
			e.settle(t)
			if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil {
				t.Fatal(err)
			}
			if rep := e.verify(t); !rep.OK() {
				t.Fatalf("%v", codes(rep))
			}
		})
	}
}

// checkpoint gives every entry its number and signs for all of them.
func (e *env) checkpoint(t *testing.T) {
	t.Helper()
	e.settle(t)
	if _, err := e.log.CheckpointNow(context.Background(), e.wsp); err != nil {
		t.Fatal(err)
	}
}

// An approval within retention is verified with the public key in its passkey's passkey.registered entry, however old that
// is: pruning keeps the entry.
func TestPruneKeepsPasskeys(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.append(t, audit.PasskeyRegistered(e.wsp, "usr_alice", []byte{1}, []byte("k"), -8, "kelso.test", "https://kelso.test", e.clock.Now()))
	e.appendN(t, 2)
	e.checkpoint(t)
	if n, err := e.log.Prune(ctx, e.wsp, time.Now().Add(time.Minute)); err != nil || n != 2 {
		t.Fatalf("pruned %d: %v", n, err)
	}
	page, err := e.log.List(ctx, e.wsp, core.AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if got := tlog.EntryField(page.Items[0].Entry, "event"); got != audit.EventPasskeyRegistered {
		t.Fatalf("the passkey's entry is %s, its event %q", page.Items[0].State, got)
	}
}

// A long log is pruned in several transactions. Each has its record, so a gateway that ends between two leaves a log that
// verifies. The records themselves are pruned only together with something else, or a quiet log would get a new one for ever.
func TestPruneInBatches(t *testing.T) {
	ctx := context.Background()
	defer audit.SetPruneBatch(4)()
	e := setup(t)
	e.appendN(t, 9)
	e.checkpoint(t)
	records := func() (n int) {
		t.Helper()
		page, err := e.log.List(ctx, e.wsp, core.AuditQuery{})
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range page.Items {
			if tlog.EntryField(it.Entry, "event") == audit.EventPruned {
				n++
			}
		}
		return n
	}
	later := func() time.Time { return time.Now().Add(time.Minute) }
	if n, err := e.log.Prune(ctx, e.wsp, later()); err != nil || n != 9 {
		t.Fatalf("pruned %d: %v", n, err)
	}
	e.checkpoint(t)
	if n := records(); n != 3 {
		t.Fatalf("%d records for 3 batches", n)
	}
	if rep := e.verify(t); !rep.OK() || rep.NPruned != 9 {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
	if n, err := e.log.Prune(ctx, e.wsp, later()); err != nil || n != 0 {
		t.Fatalf("pruned %d records alone: %v", n, err)
	}
	e.appendN(t, 1)
	e.checkpoint(t)
	if n, err := e.log.Prune(ctx, e.wsp, later()); err != nil || n != 4 {
		t.Fatalf("pruned %d, want the entry and the three records: %v", n, err)
	}
	e.checkpoint(t)
	if rep := e.verify(t); !rep.OK() {
		t.Fatalf("%v", codes(rep))
	}
}

// What is pruned is gone, so a gateway whose clock is ahead must not prune early.
func TestPruneBeforeTakesTheEarlierClock(t *testing.T) {
	day := func(at time.Time) time.Time { return at.UTC().Truncate(24*time.Hour).AddDate(0, 0, -400) }
	for name, off := range map[string]time.Duration{"ahead": 1000 * 24 * time.Hour, "behind": -1000 * 24 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			now := time.Now()
			e.clock.Set(now.Add(off))
			got, err := e.log.PruneBefore(context.Background(), e.wsp, audit.DefaultRetentionDays)
			if err != nil {
				t.Fatal(err)
			}
			first, last := day(now), day(time.Now()) // midnight may pass meanwhile
			if off < 0 {
				first, last = day(now.Add(off)), day(now.Add(off))
			}
			if !got.Equal(first) && !got.Equal(last) {
				t.Fatalf("cut-off %s, want %s", got, first)
			}
		})
	}
}

// exported exports the log to w and verifies what buf then holds, as somebody who has only the file does.
func (e *env) exported(t *testing.T, w io.Writer, buf *bytes.Buffer) tlog.Report {
	t.Helper()
	ctx := context.Background()
	if _, err := e.log.Export(ctx, e.wsp, w, 0); err != nil {
		t.Fatal(err)
	}
	ks, err := e.log.LogKeys(ctx, e.wsp)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := tlog.VerifyExport(buf, tlog.VerifierOptions{Origin: e.log.Origin(e.wsp), Keys: ks, Workspace: string(e.wsp)})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// An export that runs right after entries were pruned or erased goes on to the checkpoint that covers the record of it.
// Without the record it would look like a log somebody removed entries from.
func TestExportAfterPruning(t *testing.T) {
	ctx := context.Background()
	defer audit.SetExportWait(20 * time.Second)()
	e := setup(t)
	e.appendN(t, 3)
	e.checkpoint(t)
	if n, err := e.log.Prune(ctx, e.wsp, time.Now().Add(time.Minute)); err != nil || n != 3 {
		t.Fatalf("pruned %d: %v", n, err)
	}
	signed := make(chan struct{})
	go func() {
		defer close(signed)
		time.Sleep(200 * time.Millisecond) // the export waits by now, or comes later: both must do
		if _, err := e.log.Sequence(ctx, e.wsp); err != nil {
			t.Error(err)
		}
		if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil {
			t.Error(err)
		}
	}()
	var buf bytes.Buffer
	rep := e.exported(t, &buf, &buf)
	<-signed
	if !rep.OK() || rep.NPruned != 3 || rep.To != 4 {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
}

// Nobody signs: the export fails, rather than succeed with a log that doesn't verify.
func TestExportWithoutTheRecord(t *testing.T) {
	ctx := context.Background()
	defer audit.SetExportWait(100 * time.Millisecond)()
	e := setup(t)
	e.appendN(t, 3)
	e.checkpoint(t)
	if _, err := e.log.Prune(ctx, e.wsp, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.log.Export(ctx, e.wsp, io.Discard, 0); !errors.Is(err, audit.ErrRemovalUncovered) {
		t.Fatalf("%v; want ErrRemovalUncovered", err)
	}
}

// hooked runs do before a write that at accepts, and waits for it. It runs in a goroutine of its own, as another request
// does: the export writes inside its transaction.
type hooked struct {
	io.Writer
	at func(p []byte) bool
	do func()
}

func (h *hooked) Write(p []byte) (int, error) {
	if h.at(p) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.do()
		}()
		<-done
	}
	return h.Writer.Write(p)
}

// removeAndSign prunes what a checkpoint covers, and signs a checkpoint that covers one more entry. With again that entry
// is pruned as well, so the record of it is after the checkpoint.
func (e *env) removeAndSign(ctx context.Context, again bool) error {
	before := time.Now().Add(time.Minute)
	if _, err := e.log.Prune(ctx, e.wsp, before); err != nil {
		return err
	}
	if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error { return e.log.Append(ctx, q, e.entry(0)) }); err != nil {
		return err
	}
	if _, err := e.log.Sequence(ctx, e.wsp); err != nil {
		return err
	}
	if _, err := e.log.CheckpointNow(ctx, e.wsp); err != nil || !again {
		return err
	}
	_, err := e.log.Prune(ctx, e.wsp, before)
	return err
}

// The log is pruned in batches, and signed, while a slow export is under way: it has served the first page with its
// content and finds the next one without.
func TestExportWhilePruning(t *testing.T) {
	ctx := context.Background()
	defer audit.SetPruneBatch(500)()
	defer audit.SetExportWait(20 * time.Second)()
	e := setup(t)
	const n = 1100 // more than a page
	e.appendN(t, n)
	e.checkpoint(t)
	var buf bytes.Buffer
	first := true
	rep := e.exported(t, &hooked{Writer: &buf, at: func([]byte) bool { was := first; first = false; return was }, do: func() {
		if err := e.removeAndSign(ctx, false); err != nil {
			t.Error(err)
		}
	}}, &buf)
	if !rep.OK() || rep.NPruned == 0 || rep.NPruned == n || rep.To <= n {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
}

// Every checkpoint an export goes on to covers another entry that was pruned, and not the record of it. The export ends all
// the same, with an error.
func TestExportWhilePruningNeverStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	defer audit.SetExportWait(500 * time.Millisecond)()
	e := setup(t)
	e.appendN(t, 3)
	e.checkpoint(t)
	if err := e.removeAndSign(ctx, true); err != nil {
		t.Fatal(err)
	}
	rounds := 0
	_, err := e.log.Export(ctx, e.wsp, &hooked{Writer: io.Discard, at: func(p []byte) bool { return bytes.Contains(p, []byte(`"signed_note"`)) }, do: func() {
		rounds++
		if err := e.removeAndSign(ctx, true); err != nil && ctx.Err() == nil {
			t.Error(err)
		}
	}}, 0)
	if !errors.Is(err, audit.ErrRemovalUncovered) || rounds < 3 {
		t.Fatalf("%v after %d checkpoints; want ErrRemovalUncovered", err, rounds)
	}
}

// pruning is a view of the log that is pruned right after its head was read.
type pruning struct {
	audit.View
	do func()
}

func (p *pruning) Entries(ctx context.Context, from, to uint64) ([]store.AuditEntry, error) {
	if do := p.do; do != nil {
		p.do = nil
		do()
	}
	return p.View.Entries(ctx, from, to)
}

// The gateway's own verification reads on to the record too, or it would report a manipulation that is none.
func TestVerifyWhilePruning(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.appendN(t, 3)
	e.checkpoint(t)
	rep, _, err := e.log.VerifyView(ctx, e.wsp, &pruning{View: e.log.View(e.wsp), do: func() {
		if n, err := e.log.Prune(ctx, e.wsp, time.Now().Add(time.Minute)); err != nil || n != 3 {
			t.Errorf("pruned %d: %v", n, err)
		}
	}}, audit.VerifyOptions{})
	if err != nil || !rep.OK() || rep.NPruned != 3 || rep.To != 4 {
		t.Fatalf("%v %+v %v", codes(rep), rep, err)
	}
}
