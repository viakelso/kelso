package tlog_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"viakelso.com/kelso/pkg/tlog"
)

const origin = "kelso.test/t/wsp_testwspace0000000000000"

// memLog is an in-memory log written the way the gateway writes one: entries with salted commitments, the chain,
// stored tree hashes, and signed checkpoints.
type memLog struct {
	t       testing.TB
	recs    []tlog.Record
	stored  map[int64]tlog.Hash
	chain   tlog.Hash
	notes   []string // signed checkpoints, in size order
	signers []note.Signer
	pubs    []ed25519.PublicKey
}

func newKey(t testing.TB) (ed25519.PublicKey, note.Signer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := tlog.NewSigner(origin, pub, func(m []byte) ([]byte, error) { return ed25519.Sign(priv, m), nil })
	if err != nil {
		t.Fatal(err)
	}
	return pub, s
}

func newMemLog(t testing.TB) *memLog {
	pub, s := newKey(t)
	return &memLog{t: t, stored: map[int64]tlog.Hash{}, signers: []note.Signer{s}, pubs: []ed25519.PublicKey{pub}}
}

func (l *memLog) reader() tlog.HashReader {
	return tlog.HashReaderFunc(func(idx []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, len(idx))
		for i, x := range idx {
			h, ok := l.stored[x]
			if !ok {
				return nil, fmt.Errorf("no stored hash %d", x)
			}
			out[i] = h
		}
		return out, nil
	})
}

func (l *memLog) keys() note.Verifiers {
	v, err := tlog.KeyVerifiers(origin, l.pubs...)
	if err != nil {
		l.t.Fatal(err)
	}
	return v
}

func (l *memLog) append(fields map[string]any) tlog.Record {
	l.t.Helper()
	body := map[string]any{"v": 1, "kind": "call", "tenant": "wsp_testwspace0000000000000", "time": "2026-12-05T10:41:07.123Z"}
	for k, v := range fields {
		body[k] = v
	}
	entry, err := json.Marshal(body)
	if err != nil {
		l.t.Fatal(err)
	}
	salt := make([]byte, tlog.SaltSize)
	_, _ = rand.Read(salt)
	commit, err := tlog.Commit(salt, entry)
	if err != nil {
		l.t.Fatal(err)
	}
	seq := uint64(len(l.recs) + 1)
	leaf := tlog.Leaf(commit)
	first, hs, err := tlog.StoredHashes(seq, leaf, l.reader())
	if err != nil {
		l.t.Fatal(err)
	}
	for i, h := range hs {
		l.stored[first+int64(i)] = h
	}
	l.chain = tlog.Chain(l.chain, commit)
	r := tlog.Record{
		Seq: seq, Kind: body["kind"].(string), Time: time.Date(2026, 12, 5, 10, 41, 7, 123e6, time.UTC),
		Entry: entry, Salt: salt, Commit: commit[:], Leaf: leaf[:], Prev: bytes.Clone(l.chain[:]), State: tlog.StatePresent,
	}
	l.recs = append(l.recs, r)
	return r
}

func (l *memLog) appendN(n int) {
	for i := range n {
		l.append(map[string]any{"summary": fmt.Sprintf("entry %d", i)})
	}
}

func (l *memLog) root(size uint64) tlog.Hash {
	l.t.Helper()
	r, err := tlog.TreeRoot(size, l.reader())
	if err != nil {
		l.t.Fatal(err)
	}
	return r
}

func (l *memLog) checkpoint() string {
	l.t.Helper()
	size := uint64(len(l.recs))
	n, err := tlog.Sign(tlog.Checkpoint{Origin: origin, Size: size, Root: l.root(size)}, l.signers...)
	if err != nil {
		l.t.Fatal(err)
	}
	l.notes = append(l.notes, n)
	return n
}

// verify runs a full verification of the log as it is.
func (l *memLog) verify(trusted ...string) tlog.Report {
	l.t.Helper()
	return l.verifyWith(func(*tlog.VerifierOptions) {}, trusted...)
}

func (l *memLog) verifyWith(set func(*tlog.VerifierOptions), trusted ...string) tlog.Report {
	l.t.Helper()
	var buf bytes.Buffer
	l.export(&buf, 1)
	opts := tlog.VerifierOptions{Origin: origin, Keys: l.keys(), Workspace: "wsp_testwspace0000000000000", Complete: true}
	for _, t := range trusted {
		opts.Trusted = append(opts.Trusted, tlog.TrustedCheckpoint{SignedNote: t})
	}
	set(&opts)
	rep, err := tlog.VerifyExport(&buf, opts)
	if err != nil {
		l.t.Fatal(err)
	}
	return rep
}

// export writes entries from seq on, with each checkpoint right after the entry it covers.
func (l *memLog) export(buf *bytes.Buffer, from uint64) {
	l.t.Helper()
	w := tlog.NewExportWriter(buf)
	if from > 1 {
		var r tlog.Range
		var chain tlog.Hash
		for _, rec := range l.recs[:from-1] {
			leaf, _ := tlog.HashFrom(rec.Leaf)
			r.Append(leaf)
			chain, _ = tlog.HashFrom(rec.Prev)
		}
		if err := w.Start(from, chain, r.Frontier()); err != nil {
			l.t.Fatal(err)
		}
	}
	bySize := map[uint64][]string{}
	for _, n := range l.notes {
		o, err := tlog.Open(n, origin, l.keys())
		if err != nil {
			bySize[^uint64(0)] = append(bySize[^uint64(0)], n)
			continue
		}
		bySize[o.Size] = append(bySize[o.Size], n)
	}
	for _, rec := range l.recs {
		if rec.Seq < from {
			continue
		}
		if err := w.Entry(rec); err != nil {
			l.t.Fatal(err)
		}
		for _, n := range bySize[rec.Seq] {
			if err := w.Checkpoint(tlog.CheckpointLine{SignedNote: n}); err != nil {
				l.t.Fatal(err)
			}
		}
	}
	// Checkpoints beyond the last entry, and notes that don't open, go at the end, where the verifier reports them.
	for s, ns := range bySize {
		if s > uint64(len(l.recs)) {
			for _, n := range ns {
				_ = w.Checkpoint(tlog.CheckpointLine{SignedNote: n})
			}
		}
	}
}

func codes(r tlog.Report) []string {
	out := make([]string, len(r.Problems))
	for i, p := range r.Problems {
		out[i] = p.Code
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
