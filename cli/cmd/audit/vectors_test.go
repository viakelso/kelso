package audit_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"
	xtlog "golang.org/x/mod/sumdb/tlog"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/tlog"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const tlogVectorFile = "../../../api/testvectors/tlog.json"

const vectorOrigin = "gw.test/t/ten_vectorvectorvectorvectorv"

func vectorSeed(label string) []byte {
	h := sha256.Sum256([]byte("kelso-testvector\x00" + label))
	return h[:]
}

type vkey struct {
	name   string
	priv   ed25519.PrivateKey
	vkey   string
	signer note.Signer
}

func newVKey(t *testing.T, name, origin string) vkey {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(vectorSeed("tlog-key-" + name))
	pub := priv.Public().(ed25519.PublicKey)
	s, err := tlog.NewSigner(origin, pub, func(m []byte) ([]byte, error) { return ed25519.Sign(priv, m), nil })
	if err != nil {
		t.Fatal(err)
	}
	v, err := tlog.VerifierKey(origin, pub)
	if err != nil {
		t.Fatal(err)
	}
	return vkey{name: name, priv: priv, vkey: v, signer: s}
}

// tree is an in-memory RFC 6962 tree over the leaves "entry-<i>" (or "fork-<i>" from a fork point).
type tree struct{ hashes []xtlog.Hash }

func (tr *tree) ReadHashes(idx []int64) ([]xtlog.Hash, error) {
	out := make([]xtlog.Hash, len(idx))
	for i, x := range idx {
		if x < 0 || x >= int64(len(tr.hashes)) {
			return nil, errors.New("no hash")
		}
		out[i] = tr.hashes[x]
	}
	return out, nil
}

func newTree(t *testing.T, n int, forkAt int) *tree {
	t.Helper()
	tr := &tree{}
	for i := range n {
		data := fmt.Sprintf("entry-%d", i)
		if forkAt >= 0 && i >= forkAt {
			data = fmt.Sprintf("fork-%d", i)
		}
		hs, err := xtlog.StoredHashes(int64(i), []byte(data), tr)
		if err != nil {
			t.Fatal(err)
		}
		tr.hashes = append(tr.hashes, hs...)
	}
	return tr
}

func (tr *tree) root(t *testing.T, size int) tlog.Hash {
	t.Helper()
	if size == 0 {
		return tlog.EmptyRoot
	}
	h, err := xtlog.TreeHash(int64(size), tr)
	if err != nil {
		t.Fatal(err)
	}
	return tlog.Hash(h)
}

func (tr *tree) proof(t *testing.T, from, to int) []string {
	t.Helper()
	p, err := xtlog.ProveTree(int64(to), int64(from), tr)
	if err != nil {
		t.Fatal(err)
	}
	return b64s(p)
}

func b64s(p []xtlog.Hash) []string {
	out := make([]string, len(p))
	for i, h := range p {
		out[i] = base64.RawURLEncoding.EncodeToString(h[:])
	}
	return out
}

func sign(t *testing.T, origin string, size int, root tlog.Hash, keys ...vkey) string {
	t.Helper()
	var ss []note.Signer
	for _, k := range keys {
		ss = append(ss, k.signer)
	}
	s, err := tlog.Sign(tlog.Checkpoint{Origin: origin, Size: uint64(size), Root: root}, ss...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// signText signs arbitrary note text (malformed checkpoints) with note.Sign directly.
func signText(t *testing.T, text string, keys ...vkey) string {
	t.Helper()
	var ss []note.Signer
	for _, k := range keys {
		ss = append(ss, k.signer)
	}
	b, err := note.Sign(&note.Note{Text: text}, ss...)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type noteVector struct {
	Name    string        `json:"name"`
	Origin  string        `json:"origin"`
	Pins    []tlog.KeyPin `json:"pins"`
	Signed  string        `json:"signed"`
	OK      bool          `json:"ok"`
	Size    uint64        `json:"size,omitempty"`
	Root    string        `json:"root,omitempty"`
	Signers []string      `json:"signers,omitempty"` // key hashes (hex) of the pinned keys that signed
	Other   int           `json:"other,omitempty"`   // signatures of keys not pinned
}

type consistencyVector struct {
	Name     string   `json:"name"`
	From     uint64   `json:"from"`
	To       uint64   `json:"to"`
	FromRoot string   `json:"from_root"`
	ToRoot   string   `json:"to_root"`
	Hashes   []string `json:"hashes"`
	OK       bool     `json:"ok"`
}

type mergeVector struct {
	Name         string            `json:"name"`
	PinnedOrigin string            `json:"pinned_origin"`
	Pinned       []tlog.KeyPin     `json:"pinned"`
	Origin       string            `json:"origin"`
	Served       []audit.ServedKey `json:"served"`
	Stored       string            `json:"stored"`
	OK           bool              `json:"ok"`
	Pins         []tlog.KeyPin     `json:"pins,omitempty"`
	First        bool              `json:"first,omitempty"`
	Added        int               `json:"added,omitempty"`
	Narrowed     int               `json:"narrowed,omitempty"`
}

type advanceVector struct {
	Name    string        `json:"name"`
	Pins    []tlog.KeyPin `json:"pins"`
	Stored  string        `json:"stored"`
	Fetched string        `json:"fetched"`
	// Proof is the consistency proof the gateway serves from the stored size to the fetched one, when one is asked.
	Proof  []string `json:"proof,omitempty"`
	OK     bool     `json:"ok"`
	Proven bool     `json:"proven,omitempty"`
	// Error: "checkpoint" (doesn't open under the pins), "state" (the stored one doesn't), "rollback" or "fork".
	Error string `json:"error,omitempty"`
	// Next is the stored checkpoint afterwards.
	Next string `json:"next"`
}

type tlogFile struct {
	Description string              `json:"description"`
	Origin      string              `json:"origin"`
	Keys        map[string]string   `json:"keys"` // name -> vkey
	Notes       []noteVector        `json:"notes"`
	Consistency []consistencyVector `json:"consistency"`
	Merge       []mergeVector       `json:"merge"`
	Advance     []advanceVector     `json:"advance"`
}

type proofSource struct {
	audit.Source
	proof []tlog.Hash
	asked bool
}

func (s *proofSource) AuditConsistencyProof(context.Context, uint64, uint64) ([]tlog.Hash, error) {
	s.asked = true
	return s.proof, nil
}

func hashesOf(t *testing.T, p []string) []tlog.Hash {
	t.Helper()
	out := make([]tlog.Hash, len(p))
	for i, s := range p {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatal("bad hash")
		}
		copy(out[i][:], b)
	}
	return out
}

func errorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, audit.ErrRollback):
		return "rollback"
	case errors.Is(err, audit.ErrFork):
		return "fork"
	case errors.Is(err, audit.ErrState):
		return "state"
	case errors.Is(err, audit.ErrCheckpoint):
		return "checkpoint"
	}
	return "other"
}

func buildTlogVectors(t *testing.T) tlogFile {
	t.Helper()
	o := vectorOrigin
	a, b, c := newVKey(t, "a", o), newVKey(t, "b", o), newVKey(t, "c", o)
	stranger := newVKey(t, "stranger", "gw.other/t/ten_vectorvectorvectorvectorv")
	f := tlogFile{
		Description: "Audit log checkpoints and key pins (12 Verification, 11 Rotation), as the CLI checks them " +
			"(cli/cmd/audit: tlog.OpenPinned, tlog.VerifyConsistency, MergePins, Advance). notes: C2SP signed notes " +
			"opened under pins (KeyPin windows: from <= size <= until, until 0 = open); a signature by a pinned key " +
			"that fails refuses the note, signatures of other keys are ignored. consistency: RFC 6962 proofs " +
			"(hashes base64url). merge: discovery's keys merged into the pins. advance: a fetched checkpoint against " +
			"the stored one, with the gateway's consistency proof. Ed25519 signatures are deterministic: match exactly.",
		Origin: o,
		Keys:   map[string]string{"a": a.vkey, "b": b.vkey, "c": c.vkey},
	}
	main := newTree(t, 12, -1)
	fork := newTree(t, 12, 5) // diverges from leaf 5: the same first 5 entries
	r := func(tr *tree, n int) tlog.Hash { return tr.root(t, n) }
	enc := func(h tlog.Hash) string { return base64.RawURLEncoding.EncodeToString(h[:]) }
	pinA := []tlog.KeyPin{{VKey: a.vkey, From: 0}}
	rotated := []tlog.KeyPin{{VKey: a.vkey, From: 0, Until: 8}, {VKey: b.vkey, From: 8}}

	// Notes.
	cp7 := sign(t, o, 7, r(main, 7), a)
	text7, _ := tlog.Checkpoint{Origin: o, Size: 7, Root: r(main, 7)}.Text()
	badSig := func() string { // a's signature over other text: a pinned key's signature fails
		other := sign(t, o, 7, r(fork, 7), a)
		return text7 + other[len(text7):]
	}()
	notes := []struct {
		name   string
		origin string
		pins   []tlog.KeyPin
		signed string
	}{
		{"one-key", o, pinA, cp7},
		{"two-keys-rotation", o, rotated, sign(t, o, 8, r(main, 8), a, b)},
		{"new-key-only-in-its-window", o, rotated, sign(t, o, 10, r(main, 10), b)},
		{"retired-key-after-its-window", o, rotated, sign(t, o, 10, r(main, 10), a)},
		{"before-the-window", o, []tlog.KeyPin{{VKey: a.vkey, From: 8}}, cp7},
		{"unpinned-key-ignored", o, pinA, sign(t, o, 7, r(main, 7), a, c)},
		{"only-an-unpinned-key", o, pinA, sign(t, o, 7, r(main, 7), c)},
		{"pinned-signature-invalid", o, pinA, badSig},
		{"pinned-and-invalid-pinned", o, []tlog.KeyPin{{VKey: a.vkey}, {VKey: b.vkey}}, func() string {
			s := sign(t, o, 7, r(main, 7), a, b)
			other := sign(t, o, 7, r(fork, 7), b)
			lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
			olines := strings.Split(strings.TrimSuffix(other, "\n"), "\n")
			lines[len(lines)-1] = olines[len(olines)-1] // b's line: a signature over other text
			return strings.Join(lines, "\n") + "\n"
		}()},
		{"other-origin", o, pinA, sign(t, stranger.signer.Name(), 7, r(main, 7), stranger)},
		{"empty-tree", o, pinA, sign(t, o, 0, tlog.EmptyRoot, a)},
		{"extension-line", o, pinA, signText(t, text7+"ext line\n", a)},
		{"non-canonical-size", o, pinA, signText(t, strings.Replace(text7, "\n7\n", "\n07\n", 1), a)},
		{"empty-line", o, pinA, signText(t, text7+"\n", a)},
		{"short-root", o, pinA, signText(t, o+"\n7\nAAAA\n", a)},
		{"two-lines", o, pinA, signText(t, o+"\n7\n", a)},
		{"no-signature", o, pinA, text7 + "\n"},
		{"truncated", o, pinA, cp7[:len(cp7)-10]},
	}
	for _, n := range notes {
		v := noteVector{Name: n.name, Origin: n.origin, Pins: n.pins, Signed: n.signed}
		ks, err := tlog.NewKeyPins(n.origin, n.pins)
		if err != nil {
			t.Fatal(err)
		}
		op, err := tlog.OpenPinned(n.signed, ks)
		if err == nil {
			v.OK, v.Size, v.Root, v.Other = true, op.Size, enc(op.Root), len(op.Other)
			for _, h := range op.Signers {
				v.Signers = append(v.Signers, fmt.Sprintf("%08x", h))
			}
		}
		f.Notes = append(f.Notes, v)
	}

	// Consistency.
	cons := []struct {
		name     string
		from, to int
		tr       *tree
		mutate   func([]string) []string
		fromRoot *tlog.Hash
	}{
		{"1-to-2", 1, 2, main, nil, nil},
		{"3-to-7", 3, 7, main, nil, nil},
		{"4-to-8", 4, 8, main, nil, nil},
		{"5-to-12", 5, 12, main, nil, nil},
		{"7-to-11", 7, 11, main, nil, nil},
		{"1-to-12", 1, 12, main, nil, nil},
		{"same-size", 7, 7, main, func([]string) []string { return []string{} }, nil},
		{"same-size-with-proof", 7, 7, main, func([]string) []string { return []string{enc(r(main, 1))} }, nil},
		{"tampered", 3, 7, main, func(p []string) []string {
			q := append([]string{}, p...)
			q[0] = enc(r(fork, 9))
			return q
		}, nil},
		{"truncated", 3, 7, main, func(p []string) []string { return p[:len(p)-1] }, nil},
		{"extra-hash", 3, 7, main, func(p []string) []string { return append(append([]string{}, p...), p[0]) }, nil},
		{"fork", 7, 11, fork, nil, ptr(r(main, 7))},
		{"from-zero", 0, 7, main, func([]string) []string { return []string{} }, nil},
		{"from-after-to", 8, 7, main, func([]string) []string { return []string{} }, nil},
	}
	for _, c := range cons {
		var p []string
		if c.mutate == nil || (c.from > 0 && c.from < c.to) {
			p = c.tr.proof(t, c.from, c.to)
		}
		if c.mutate != nil {
			p = c.mutate(p)
		}
		fr := r(c.tr, max(c.from, 0))
		if c.fromRoot != nil {
			fr = *c.fromRoot
		}
		tr := r(c.tr, c.to)
		v := consistencyVector{Name: c.name, From: uint64(c.from), To: uint64(c.to), FromRoot: enc(fr), ToRoot: enc(tr), Hashes: p}
		v.OK = tlog.VerifyConsistency(v.From, v.To, fr, tr, hashesOf(t, p)) == nil
		f.Consistency = append(f.Consistency, v)
	}

	// Merge: a's checkpoint 5 stored; b joins at 8 through the checkpoint a and b signed.
	cp5 := sign(t, o, 5, r(main, 5), a)
	cp8ab := sign(t, o, 8, r(main, 8), a, b)
	servedA := []audit.ServedKey{{KeyPin: tlog.KeyPin{VKey: a.vkey}}}
	servedRot := []audit.ServedKey{{KeyPin: tlog.KeyPin{VKey: a.vkey, Until: 8}}, {KeyPin: tlog.KeyPin{VKey: b.vkey, From: 8}, Checkpoint: cp8ab}}
	merges := []mergeVector{
		{Name: "first-pin", Origin: o, Served: servedA},
		{Name: "unchanged", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: servedA, Stored: cp5},
		{Name: "rotation", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: servedRot, Stored: cp5},
		{Name: "narrowed", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: []audit.ServedKey{{KeyPin: tlog.KeyPin{VKey: a.vkey, Until: 6}}}, Stored: cp5},
		{Name: "narrowed-below-stored", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: []audit.ServedKey{{KeyPin: tlog.KeyPin{VKey: a.vkey, Until: 4}}}, Stored: cp5},
		{Name: "window-grows", PinnedOrigin: o, Pinned: []tlog.KeyPin{{VKey: a.vkey, Until: 8}}, Origin: o, Served: servedA, Stored: cp5},
		{Name: "window-moves", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: []audit.ServedKey{{KeyPin: tlog.KeyPin{VKey: a.vkey, From: 1}}}, Stored: cp5},
		{Name: "pinned-key-gone", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: []audit.ServedKey{{KeyPin: tlog.KeyPin{VKey: b.vkey, From: 8}, Checkpoint: cp8ab}}, Stored: cp5},
		{Name: "new-key-without-checkpoint", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: []audit.ServedKey{servedA[0], {KeyPin: tlog.KeyPin{VKey: b.vkey, From: 8}}}, Stored: cp5},
		{Name: "new-key-before-stored", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: []audit.ServedKey{servedA[0], {KeyPin: tlog.KeyPin{VKey: b.vkey, From: 5}, Checkpoint: sign(t, o, 5, r(main, 5), a, b)}}, Stored: sign(t, o, 7, r(main, 7), a)},
		{Name: "rotation-checkpoint-without-new-key", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: []audit.ServedKey{servedA[0], {KeyPin: tlog.KeyPin{VKey: b.vkey, From: 8}, Checkpoint: sign(t, o, 8, r(main, 8), a)}}, Stored: cp5},
		{Name: "rotation-checkpoint-without-pinned-key", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: []audit.ServedKey{servedA[0], {KeyPin: tlog.KeyPin{VKey: b.vkey, From: 8}, Checkpoint: sign(t, o, 8, r(main, 8), b, c)}}, Stored: cp5},
		{Name: "rotation-checkpoint-other-size", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: []audit.ServedKey{servedA[0], {KeyPin: tlog.KeyPin{VKey: b.vkey, From: 9}, Checkpoint: cp8ab}}, Stored: cp5},
		{Name: "origin-changed", PinnedOrigin: "gw.other/t/ten_vectorvectorvectorvectorv", Pinned: []tlog.KeyPin{{VKey: stranger.vkey}}, Origin: o, Served: servedA, Stored: ""},
		{Name: "served-key-of-another-origin", PinnedOrigin: o, Pinned: pinA, Origin: o, Served: []audit.ServedKey{servedA[0], {KeyPin: tlog.KeyPin{VKey: stranger.vkey, From: 8}, Checkpoint: cp8ab}}, Stored: cp5},
	}
	for i := range merges {
		m := &merges[i]
		pins, ch, err := audit.MergePins(m.PinnedOrigin, m.Pinned, m.Origin, m.Served, m.Stored)
		if err == nil {
			m.OK, m.Pins, m.First, m.Added, m.Narrowed = true, pins, ch.First, len(ch.Added), len(ch.Narrowed)
		}
	}
	f.Merge = merges

	// Advance.
	advances := []struct {
		name            string
		pins            []tlog.KeyPin
		stored, fetched string
		proof           []string
	}{
		{"first", pinA, "", cp7, nil},
		{"same", pinA, cp7, sign(t, o, 7, r(main, 7), a, c), nil},
		{"proven", pinA, cp5, cp7, main.proof(t, 5, 7)},
		{"proven-across-rotation", rotated, cp5, sign(t, o, 11, r(main, 11), b), main.proof(t, 5, 11)},
		{"from-empty-tree", pinA, sign(t, o, 0, tlog.EmptyRoot, a), cp7, nil},
		{"rollback", pinA, cp7, cp5, nil},
		{"fork-same-size", pinA, cp7, sign(t, o, 7, r(fork, 7), a), nil},
		{"fork-proof-fails", pinA, cp7, sign(t, o, 11, r(fork, 11), a), main.proof(t, 7, 11)},
		{"fork-forged-proof", pinA, cp7, sign(t, o, 11, r(fork, 11), a), fork.proof(t, 7, 11)},
		{"fetched-not-pinned", pinA, cp5, sign(t, o, 7, r(main, 7), c), nil},
		{"stored-not-pinned", pinA, sign(t, o, 5, r(main, 5), c), cp7, nil},
	}
	for _, x := range advances {
		v := advanceVector{Name: x.name, Pins: x.pins, Stored: x.stored, Fetched: x.fetched, Proof: x.proof}
		ks, err := tlog.NewKeyPins(o, x.pins)
		if err != nil {
			t.Fatal(err)
		}
		src := &proofSource{proof: hashesOf(t, x.proof)}
		st := &config.AuditState{Origin: o, Checkpoint: x.stored}
		ad, err := audit.Advance(context.Background(), src, audit.Log{Origin: o, Keys: ks}, st, x.fetched)
		if x.proof != nil && !src.asked {
			t.Fatalf("%s: a proof is given but Advance asked for none", x.name)
		}
		v.OK, v.Proven, v.Error, v.Next = err == nil, ad.Proven, errorCode(err), st.Checkpoint
		if v.Error == "other" {
			t.Fatalf("%s: %v", x.name, err)
		}
		f.Advance = append(f.Advance, v)
	}
	return f
}

func ptr[T any](v T) *T { return &v }

// TestTlogVectors pins the CLI's checkpoint, pin and consistency checks in api/testvectors/tlog.json, which the web
// admin reproduces: the browser trusts the audit log exactly as far as the CLI does.
func TestTlogVectors(t *testing.T) {
	got, err := json.MarshalIndent(buildTlogVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *updateVectors {
		if err := os.WriteFile(filepath.Clean(tlogVectorFile), got, 0o644); err != nil { //nolint:gosec // shared test data
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(tlogVectorFile)
	if err != nil {
		t.Fatalf("read vectors (run go test -update-vectors once): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from what cli/cmd/audit computes; the checks changed", tlogVectorFile)
	}
}
