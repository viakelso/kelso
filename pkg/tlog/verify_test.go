package tlog_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/tlog"
)

func TestVerifyCleanLog(t *testing.T) {
	l := newMemLog(t)
	l.appendN(3)
	l.checkpoint()
	l.appendN(4)
	l.checkpoint()
	rep := l.verify()
	if !rep.OK() || rep.Entries != 7 || rep.Checkpoints != 2 || rep.Covered != 7 || rep.From != 1 || rep.To != 7 {
		t.Fatalf("%+v", rep)
	}
	if rep.Root == nil || *rep.Root != l.root(7) {
		t.Fatal("root")
	}
}

// Editing, deleting or reordering an entry is detected.
func TestVerifyDetectsTampering(t *testing.T) {
	for name, tc := range map[string]struct {
		tamper func(l *memLog)
		want   string
	}{
		"edited body": {func(l *memLog) {
			l.recs[2].Entry = []byte(strings.Replace(string(l.recs[2].Entry), "entry 2", "entry X", 1))
		}, tlog.ProblemEntryEdited},
		"edited salt": {func(l *memLog) { l.recs[2].Salt[0] ^= 1 }, tlog.ProblemEntryEdited},
		"removed entry": {func(l *memLog) {
			l.recs = slices.Delete(l.recs, 3, 4)
		}, tlog.ProblemEntryMissing},
		"reordered entries": {func(l *memLog) {
			l.recs[2], l.recs[3] = l.recs[3], l.recs[2]
			l.recs[2].Seq, l.recs[3].Seq = 3, 4
		}, tlog.ProblemChainBroken},
		"edited leaf":  {func(l *memLog) { l.recs[1].Leaf[5] ^= 1 }, tlog.ProblemLeafMismatch},
		"edited chain": {func(l *memLog) { l.recs[1].Prev[5] ^= 1 }, tlog.ProblemChainBroken},
		"body removed silently": {func(l *memLog) {
			l.recs[1].Entry, l.recs[1].Salt = nil, nil
		}, tlog.ProblemBodyMissing},
		"pruned but body kept": {func(l *memLog) { l.recs[1].State = tlog.StatePruned }, tlog.ProblemBodyMissing},
		"kind relabelled":      {func(l *memLog) { l.recs[1].Kind = "admin" }, tlog.ProblemEntryMismatch},
		"removed tail":         {func(l *memLog) { l.recs = l.recs[:5] }, tlog.ProblemCheckpointBeyondLog},
		// An attacker with database access but no log key rewrites an entry and recomputes everything after it:
		// the chain verifies, the signed checkpoint doesn't.
		"edited and rechained": {func(l *memLog) { rewrite(t, l, 2) }, tlog.ProblemCheckpointRoot},
	} {
		t.Run(name, func(t *testing.T) {
			l := newMemLog(t)
			l.appendN(4)
			l.checkpoint()
			l.appendN(4)
			l.checkpoint()
			tc.tamper(l)
			rep := l.verify()
			if rep.OK() || !hasCode(rep, tc.want) {
				t.Fatalf("want %s, got %v", tc.want, codes(rep))
			}
		})
	}
}

// rewrite changes entry i (0-based) and recomputes commitments, leaves, the chain and the stored tree from there.
func rewrite(t *testing.T, l *memLog, i int) {
	t.Helper()
	recs := l.recs
	l.recs, l.stored, l.chain = nil, map[int64]tlog.Hash{}, tlog.Genesis
	for j, r := range recs {
		fields := map[string]any{}
		var body map[string]any
		if err := json.Unmarshal(r.Entry, &body); err != nil {
			t.Fatal(err)
		}
		for k, v := range body {
			if k != "v" && k != "kind" && k != "tenant" && k != "time" {
				fields[k] = v
			}
		}
		if j == i {
			fields["summary"] = "rewritten"
		}
		l.append(fields)
	}
}

func TestVerifyErasedAndPruned(t *testing.T) {
	l := newMemLog(t)
	l.appendN(6)
	l.checkpoint()
	for _, i := range []int{0, 1} {
		l.recs[i].Entry, l.recs[i].Salt, l.recs[i].State = nil, nil, tlog.StatePruned
	}
	l.recs[3].Entry, l.recs[3].Salt, l.recs[3].State = nil, nil, tlog.StateErased
	// Bodies dropped with no record: silent suppression.
	rep := l.verify()
	if !hasCode(rep, tlog.ProblemPruneUnrecorded) || !hasCode(rep, tlog.ProblemErasureUnrecorded) || len(rep.Problems) != 2 {
		t.Fatalf("unrecorded: %v", codes(rep))
	}
	// The records the gateway writes account for them.
	l.append(map[string]any{"kind": tlog.KindAdmin, "event": tlog.EventErased, tlog.MemberErasedSeq: 4, "by": "usr_x", "reason": "r"})
	l.append(map[string]any{"kind": tlog.KindSystem, "event": tlog.EventPruned, tlog.MemberUpToSeq: 2})
	l.checkpoint()
	rep = l.verify()
	if !rep.OK() || rep.NPruned != 2 || rep.NErased != 1 || !slices.Equal(rep.Erased, []uint64{4}) || rep.Checkpoints != 2 {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
	// A record must come after the entry it names, and a prune record covers only up to its up_to_seq.
	m := newMemLog(t)
	m.appendN(3)
	m.append(map[string]any{"kind": tlog.KindAdmin, "event": tlog.EventErased, tlog.MemberErasedSeq: 6})
	m.append(map[string]any{"kind": tlog.KindSystem, "event": tlog.EventPruned, tlog.MemberUpToSeq: 1})
	m.appendN(1)
	m.checkpoint()
	m.recs[1].Entry, m.recs[1].Salt, m.recs[1].State = nil, nil, tlog.StatePruned
	m.recs[5].Entry, m.recs[5].Salt, m.recs[5].State = nil, nil, tlog.StateErased
	if rep := m.verify(); !hasCode(rep, tlog.ProblemPruneUnrecorded) || !hasCode(rep, tlog.ProblemErasureUnrecorded) {
		t.Fatalf("records out of order: %v", codes(rep))
	}
	// An erased entry under a prune record's cover is accepted: its own record may have been pruned.
	m2 := newMemLog(t)
	m2.appendN(2)
	m2.append(map[string]any{"kind": tlog.KindSystem, "event": tlog.EventPruned, tlog.MemberUpToSeq: 2})
	m2.checkpoint()
	m2.recs[0].Entry, m2.recs[0].Salt, m2.recs[0].State = nil, nil, tlog.StateErased
	m2.recs[1].Entry, m2.recs[1].Salt, m2.recs[1].State = nil, nil, tlog.StatePruned
	if rep := m2.verify(); !rep.OK() {
		t.Fatalf("covered by pruning: %v", codes(rep))
	}
}

func TestTrustedCheckpoints(t *testing.T) {
	l := newMemLog(t)
	l.appendN(5)
	cp5 := l.checkpoint()
	l.appendN(5)
	l.checkpoint()
	partial := func(from uint64, opts tlog.VerifierOptions) tlog.Report {
		t.Helper()
		var buf bytes.Buffer
		l.export(&buf, from)
		opts.Origin, opts.Keys = origin, l.keys()
		rep, err := tlog.VerifyExport(&buf, opts)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	trust := func(note string, proof []tlog.Hash) []tlog.TrustedCheckpoint {
		return []tlog.TrustedCheckpoint{{SignedNote: note, Proof: proof}}
	}
	proof, err := tlog.ProveConsistency(5, 7, l.reader())
	if err != nil {
		t.Fatal(err)
	}
	// Before the range: checked with a consistency proof to Start-1.
	if rep := partial(8, tlog.VerifierOptions{Trusted: trust(cp5, proof)}); !rep.OK() || rep.Trusted != 1 {
		t.Fatalf("consistent: %v", codes(rep))
	}
	if rep := partial(8, tlog.VerifierOptions{Trusted: trust(cp5, nil)}); !hasCode(rep, tlog.ProblemTrustedUnchecked) {
		t.Fatalf("no proof: %v", codes(rep))
	}
	bad := slices.Clone(proof)
	bad[0][0] ^= 1
	if rep := partial(8, tlog.VerifierOptions{Trusted: trust(cp5, bad)}); !hasCode(rep, tlog.ProblemCheckpointFork) {
		t.Fatalf("bad proof: %v", codes(rep))
	}
	// At Start-1: compared with the frontier.
	if rep := partial(6, tlog.VerifierOptions{Trusted: trust(cp5, nil)}); !rep.OK() {
		t.Fatalf("at start: %v", codes(rep))
	}
	forged, err := tlog.Sign(tlog.Checkpoint{Origin: origin, Size: 5, Root: sha256.Sum256([]byte("x"))}, l.signers...)
	if err != nil {
		t.Fatal(err)
	}
	if rep := partial(6, tlog.VerifierOptions{Trusted: trust(forged, nil)}); !hasCode(rep, tlog.ProblemCheckpointFork) {
		t.Fatalf("forked at start: %v", codes(rep))
	}
	// Beyond the end: only Complete makes it a problem.
	short := newMemLog(t)
	short.signers, short.pubs = l.signers, l.pubs
	short.appendN(5)
	short.checkpoint()
	l10 := l.notes[len(l.notes)-1]
	var buf bytes.Buffer
	short.export(&buf, 1)
	opts := tlog.VerifierOptions{Origin: origin, Keys: l.keys(), Trusted: trust(l10, nil)}
	if rep, _ := tlog.VerifyExport(bytes.NewReader(buf.Bytes()), opts); !rep.OK() {
		t.Fatalf("partial: %v", codes(rep))
	}
	opts.Complete = true
	if rep, _ := tlog.VerifyExport(bytes.NewReader(buf.Bytes()), opts); !hasCode(rep, tlog.ProblemCheckpointBeyondLog) {
		t.Fatalf("complete: %v", codes(rep))
	}
}

func TestKeyPins(t *testing.T) {
	l := newMemLog(t)
	l.appendN(3)
	l.checkpoint()
	vk, err := tlog.VerifierKey(origin, l.pubs[0])
	if err != nil {
		t.Fatal(err)
	}
	verify := func(pins []tlog.KeyPin) tlog.Report {
		t.Helper()
		ks, err := tlog.NewKeyPins(origin, pins)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		l.export(&buf, 1)
		rep, err := tlog.VerifyExport(&buf, tlog.VerifierOptions{Origin: origin, Keys: ks})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if rep := verify([]tlog.KeyPin{{VKey: vk, From: 1}}); !rep.OK() {
		t.Fatalf("pinned: %v", codes(rep))
	}
	if rep := verify([]tlog.KeyPin{{VKey: vk, From: 1, Until: 2}}); !hasCode(rep, tlog.ProblemKeyWindow) {
		t.Fatalf("after its window: %v", codes(rep))
	}
	// A key the verifier never pinned (planted in the database) verifies nothing.
	other, _ := newKey(t)
	ovk, _ := tlog.VerifierKey(origin, other)
	if rep := verify([]tlog.KeyPin{{VKey: ovk, From: 1}}); !hasCode(rep, tlog.ProblemCheckpointInvalid) {
		t.Fatalf("unpinned: %v", codes(rep))
	}
	ks, _ := tlog.NewKeyPins(origin, []tlog.KeyPin{{VKey: vk, From: 4}})
	if _, err := tlog.OpenPinned(l.notes[0], ks); !errors.Is(err, tlog.ErrKeyWindow) {
		t.Fatal(err)
	}
	for _, bad := range [][]tlog.KeyPin{{{VKey: "nonsense"}}, {{VKey: ovk, From: 5, Until: 4}}} {
		if _, err := tlog.NewKeyPins(origin, bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if _, err := tlog.NewKeyPins("other.test/t/x", []tlog.KeyPin{{VKey: vk}}); err == nil {
		t.Fatal("origin")
	}
}

func TestVerifyForks(t *testing.T) {
	l := newMemLog(t)
	l.appendN(5)
	l.checkpoint()
	// A second, validly signed checkpoint for size 5 with another root: a split view.
	fork, err := tlog.Sign(tlog.Checkpoint{Origin: origin, Size: 5, Root: sha256.Sum256([]byte("fork"))}, l.signers...)
	if err != nil {
		t.Fatal(err)
	}
	l.notes = append(l.notes, fork)
	rep := l.verify()
	if !hasCode(rep, tlog.ProblemCheckpointFork) {
		t.Fatalf("fork not detected: %v", codes(rep))
	}

	// A verifier holding a checkpoint of the original log catches a log whose checkpoints were all deleted and
	// whose entries were rewritten: a witness or the verifier's own
	// last checkpoint closes that gap.
	m := newMemLog(t)
	m.appendN(6)
	held := m.checkpoint()
	m.appendN(2)
	rewrite(t, m, 1)
	m.notes = nil
	if rep := m.verify(); !hasCode(rep, tlog.ProblemNoCheckpoint) {
		t.Fatalf("no checkpoint: %v", codes(rep))
	}
	m.checkpoint() // re-signed by a gateway that holds the key: only an outside checkpoint catches this
	if rep := m.verify(); !rep.OK() {
		t.Fatalf("self-consistent rewrite: %v", codes(rep))
	}
	if rep := m.verify(held); !hasCode(rep, tlog.ProblemCheckpointRoot) {
		t.Fatalf("held checkpoint: %v", codes(rep))
	}
	// A trusted checkpoint beyond the log means truncation.
	n := newMemLog(t)
	n.appendN(4)
	big := n.checkpoint()
	n.recs = n.recs[:2]
	n.notes = nil
	n.checkpoint()
	if rep := n.verify(big); !hasCode(rep, tlog.ProblemCheckpointBeyondLog) {
		t.Fatalf("truncation: %v", codes(rep))
	}
}

func TestVerifyWrongKey(t *testing.T) {
	l := newMemLog(t)
	l.appendN(3)
	l.checkpoint()
	otherPub, _ := newKey(t)
	l.pubs = l.pubs[:0]
	l.pubs = append(l.pubs, otherPub)
	rep := l.verify()
	if !hasCode(rep, tlog.ProblemCheckpointInvalid) || !hasCode(rep, tlog.ProblemNoCheckpoint) {
		t.Fatalf("%v", codes(rep))
	}
}

func TestExportPartialAndCoverage(t *testing.T) {
	l := newMemLog(t)
	l.appendN(9)
	l.checkpoint()
	l.appendN(4)
	l.checkpoint()
	keys := l.keys()
	opts := tlog.VerifierOptions{Origin: origin, Keys: keys}
	// From the middle, with the start record's frontier.
	var buf bytes.Buffer
	l.export(&buf, 7)
	rep, err := tlog.VerifyExport(bytes.NewReader(buf.Bytes()), opts)
	if err != nil || !rep.OK() || rep.From != 7 || rep.To != 13 || rep.Checkpoints != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
	// A lying frontier shows at the checkpoint.
	lines := strings.SplitN(buf.String(), "\n", 2)
	var st map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &st)
	fr := st["frontier"].([]any)
	fr[0] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	b, _ := json.Marshal(st)
	rep, err = tlog.VerifyExport(strings.NewReader(string(b)+"\n"+lines[1]), opts)
	if err != nil || !hasCode(rep, tlog.ProblemCheckpointRoot) {
		t.Fatalf("lying frontier: %v %v", codes(rep), err)
	}
	// Entries after the last checkpoint are not covered.
	l.appendN(2)
	rep = l.verify()
	if !hasCode(rep, tlog.ProblemNotCovered) {
		t.Fatalf("coverage: %v", codes(rep))
	}
}

// A torn line of the sink is reported, not thrown.
func TestExportTornLine(t *testing.T) {
	l := newMemLog(t)
	l.appendN(2)
	var buf bytes.Buffer
	l.export(&buf, 1)
	buf.WriteString(`{"type":"entry","seq":3,"ti`) // the writer stopped in the middle of a line
	more := newMemLog(t)
	more.recs, more.stored, more.chain, more.signers, more.pubs = l.recs, l.stored, l.chain, l.signers, l.pubs
	more.appendN(2)
	more.checkpoint()
	var tail bytes.Buffer
	more.export(&tail, 3)
	// The restarted writer starts on a new line (no start record: it continues the same file).
	rest := tail.String()[strings.Index(tail.String(), "\n")+1:]
	buf.WriteString("\n" + rest)
	rep, err := tlog.VerifyExport(&buf, tlog.VerifierOptions{Origin: origin, Keys: l.keys()})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Entries != 4 || len(rep.Problems) != 1 || rep.Problems[0].Code != tlog.ProblemUnreadable ||
		!strings.Contains(rep.Problems[0].Detail, "line 3") {
		t.Fatalf("%+v", rep)
	}
	// Unknown members and types are unreadable too, not ignored.
	for _, bad := range []string{`{"type":"entry","seq":1,"extra":1}`, `{"type":"nope"}`, `{"type":"entry"} {}`, strings.Repeat("x", tlog.MaxLineBytes+10)} {
		rep, err := tlog.VerifyExport(strings.NewReader(bad+"\n"), tlog.VerifierOptions{Origin: origin, Keys: l.keys()})
		if err != nil || !hasCode(rep, tlog.ProblemUnreadable) {
			t.Fatalf("%.40s: %v %v", bad, codes(rep), err)
		}
	}
}

// Property: any single-byte change to an exported entry line is reported, never accepted, never a panic.
func TestExportMutationProperty(t *testing.T) {
	l := newMemLog(t)
	l.appendN(6)
	l.checkpoint()
	var buf bytes.Buffer
	l.export(&buf, 1)
	orig := buf.Bytes()
	keys := l.keys()
	rapid.Check(t, func(rt *rapid.T) {
		b := bytes.Clone(orig)
		i := rapid.IntRange(0, len(b)-1).Draw(rt, "i")
		c := rapid.Byte().Draw(rt, "c")
		if b[i] == c {
			return
		}
		b[i] = c
		rep, err := tlog.VerifyExport(bytes.NewReader(b), tlog.VerifierOptions{Origin: origin, Keys: keys})
		if err != nil {
			rt.Fatal(err)
		}
		if rep.OK() {
			// Only changes that decode to the same values may pass (e.g. JSON escapes in the note).
			if !equivalentExport(orig, b) {
				rt.Fatalf("mutation at %d accepted", i)
			}
		}
	})
}

// equivalentExport reports whether two exports decode to the same lines.
func equivalentExport(a, b []byte) bool {
	la, lb := bytes.Split(bytes.TrimSpace(a), []byte("\n")), bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	if len(la) != len(lb) {
		return false
	}
	for i := range la {
		var x, y any
		ex, ey := json.Unmarshal(la[i], &x), json.Unmarshal(lb[i], &y)
		if (ex == nil) != (ey == nil) {
			return false
		}
		xb, _ := json.Marshal(normLine(x))
		yb, _ := json.Marshal(normLine(y))
		if !bytes.Equal(xb, yb) {
			return false
		}
	}
	return true
}

// normLine replaces a line's "time" by its parsed value and its base64 members by their canonical form: RFC 3339 has more than one spelling of one instant (Go
// accepts a comma before the fraction), and only the instant is checked against the committed body.
func normLine(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	if s, ok := m["time"].(string); ok {
		if tm, err := time.Parse(time.RFC3339Nano, s); err == nil {
			m["time"] = tm.UTC().Format(time.RFC3339Nano)
		}
	}
	// encoding/json decodes base64 leniently (non-zero padding bits); compare the bytes.
	norm := func(v any) any {
		if s, ok := v.(string); ok {
			if b, err := base64.StdEncoding.DecodeString(s); err == nil {
				return base64.StdEncoding.EncodeToString(b)
			}
		}
		return v
	}
	for _, k := range []string{"salt", "commit", "leaf", "prev", "chain"} {
		if v, ok := m[k]; ok {
			m[k] = norm(v)
		}
	}
	if fr, ok := m["frontier"].([]any); ok {
		for i := range fr {
			fr[i] = norm(fr[i])
		}
	}
	return m
}

func FuzzVerifyExport(f *testing.F) {
	l := newMemLog(f)
	l.appendN(3)
	l.checkpoint()
	var buf bytes.Buffer
	l.export(&buf, 2)
	f.Add(buf.Bytes())
	f.Add([]byte(`{"type":"start","seq":2,"chain":"","frontier":[]}` + "\n"))
	f.Add([]byte("\n\n"))
	keys := l.keys()
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = tlog.VerifyExport(bytes.NewReader(b), tlog.VerifierOptions{Origin: origin, Keys: keys})
	})
}

func TestVerifierOptions(t *testing.T) {
	l := newMemLog(t)
	if _, err := tlog.NewVerifier(tlog.VerifierOptions{Origin: "bad origin", Keys: l.keys()}); err == nil {
		t.Fatal("bad origin")
	}
	if _, err := tlog.NewVerifier(tlog.VerifierOptions{Origin: origin}); err == nil {
		t.Fatal("no keys")
	}
	if _, err := tlog.NewVerifier(tlog.VerifierOptions{Origin: origin, Keys: l.keys(), Chain: tlog.Hash{1}}); err == nil {
		t.Fatal("non-genesis chain at 1")
	}
	// Partial without a frontier: commitments and chain only.
	l.appendN(4)
	v, err := tlog.NewVerifier(tlog.VerifierOptions{Origin: origin, Keys: l.keys(), Start: 3, Chain: [32]byte(l.recs[1].Prev)})
	if err != nil {
		t.Fatal(err)
	}
	v.Entry(l.recs[2])
	v.Entry(l.recs[3])
	if _, ok := v.Root(); ok {
		t.Fatal("root without the tree")
	}
	// …and says so: no root was checked.
	if rep := v.Finish(); len(rep.Problems) != 1 || rep.Problems[0].Code != tlog.ProblemFrontierMissing || rep.Entries != 2 {
		t.Fatalf("%+v", rep)
	}
}

// redactView makes record i (0-based) what a reader who may not see its body is shown: metadata, no salt.
func redactView(l *memLog, i int) {
	r := &l.recs[i]
	r.Entry, r.Salt, r.Redacted = []byte(`{"kind":"`+r.Kind+`","redacted":true}`), nil, true
}

// A reader's view: redacted bodies are listed, not failures, and everything the commitments prove is still checked.
func TestVerifyRedactedView(t *testing.T) {
	verify := func(l *memLog, view bool) tlog.Report {
		t.Helper()
		var buf bytes.Buffer
		l.export(&buf, 1)
		rep, err := tlog.VerifyExport(&buf, tlog.VerifierOptions{Origin: origin, Keys: l.keys(), Complete: true, View: view})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	newView := func() *memLog {
		l := newMemLog(t)
		l.appendN(6)
		l.checkpoint()
		redactView(l, 1)
		redactView(l, 4)
		return l
	}
	rep := verify(newView(), true)
	if !rep.OK() || rep.NRedacted != 2 || !slices.Equal(rep.Redacted, []uint64{2, 5}) || rep.Entries != 6 || rep.Covered != 6 {
		t.Fatalf("%v %+v", codes(rep), rep)
	}
	// The log itself and an export hold every body: there the mark excuses nothing.
	if rep := verify(newView(), false); !slices.Equal(codes(rep), []string{tlog.ProblemBodyMissing, tlog.ProblemBodyMissing}) || rep.NRedacted != 0 {
		t.Fatalf("an export with redacted entries: %v", codes(rep))
	}
	for name, tc := range map[string]struct {
		tamper func(l *memLog)
		want   string
	}{
		"redacted entry replaced":       {func(l *memLog) { l.recs[1].Commit = bytes.Clone(l.recs[2].Commit) }, tlog.ProblemLeafMismatch},
		"redacted entry's leaf changed": {func(l *memLog) { l.recs[1].Leaf[5] ^= 1 }, tlog.ProblemLeafMismatch},
		"redacted entry rechained":      {func(l *memLog) { l.recs[1].Prev[5] ^= 1 }, tlog.ProblemChainBroken},
		"redacted entry dropped":        {func(l *memLog) { l.recs = slices.Delete(l.recs, 1, 2) }, tlog.ProblemEntryMissing},
		"unmarked body missing":         {func(l *memLog) { l.recs[2].Entry, l.recs[2].Salt = nil, nil }, tlog.ProblemBodyMissing},
		"unmarked salt missing":         {func(l *memLog) { l.recs[2].Salt = nil }, tlog.ProblemBodyMissing},
		"marked but its salt is shown":  {func(l *memLog) { l.recs[2].Redacted, l.recs[2].Entry = true, l.recs[3].Entry }, tlog.ProblemEntryEdited},
		// The database is rewritten and rechained, and the rewritten entry shown as redacted: the signed root differs.
		"rewritten then redacted": {func(l *memLog) { rewrite(t, l, 2); redactView(l, 2) }, tlog.ProblemCheckpointRoot},
	} {
		t.Run(name, func(t *testing.T) {
			l := newMemLog(t)
			l.appendN(6)
			l.checkpoint()
			if name != "rewritten then redacted" { // rewrite reads every body
				redactView(l, 1)
			}
			tc.tamper(l)
			if rep := verify(l, true); rep.OK() || !hasCode(rep, tc.want) {
				t.Fatalf("want %s, got %v", tc.want, codes(rep))
			}
		})
	}
	// What a redacted body says is the server's word: it accounts for no erased or pruned entry.
	l := newMemLog(t)
	l.appendN(3)
	l.append(map[string]any{"kind": tlog.KindAdmin, "event": tlog.EventErased, tlog.MemberErasedSeq: 1})
	l.append(map[string]any{"kind": tlog.KindSystem, "event": tlog.EventPruned, tlog.MemberUpToSeq: 2})
	l.checkpoint()
	l.recs[0].Entry, l.recs[0].Salt, l.recs[0].State = nil, nil, tlog.StateErased
	l.recs[1].Entry, l.recs[1].Salt, l.recs[1].State = nil, nil, tlog.StatePruned
	if rep := verify(l, true); !rep.OK() {
		t.Fatalf("recorded: %v", codes(rep))
	}
	for _, i := range []int{3, 4} {
		l.recs[i].Salt, l.recs[i].Redacted = nil, true
	}
	if rep := verify(l, true); !hasCode(rep, tlog.ProblemErasureUnrecorded) || !hasCode(rep, tlog.ProblemPruneUnrecorded) {
		t.Fatalf("records redacted: %v", codes(rep))
	}
}
