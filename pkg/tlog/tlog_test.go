package tlog_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/tlog"
)

func TestCommitLeafChain(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, 16)
	// Key order and whitespace don't change the commitment: it is over JCS.
	a, err := tlog.Commit(salt, []byte(`{"b":1,"a":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := tlog.Commit(salt, []byte(` { "a" : "x", "b" : 1.0 } `))
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("commitment depends on the JSON encoding")
	}
	want := sha256.Sum256(append(bytes.Clone(salt), `{"a":"x","b":1}`...))
	if a != want {
		t.Fatalf("commit = %x, want %x", a, want)
	}
	// Another salt, another commitment.
	c, _ := tlog.Commit(bytes.Repeat([]byte{8}, 16), []byte(`{"a":"x","b":1}`))
	if c == a {
		t.Fatal("salt not committed")
	}
	// The leaf is the RFC 6962 leaf hash of the commitment.
	if got, want := tlog.Leaf(a), rfc6962.DefaultHasher.HashLeaf(a[:]); !bytes.Equal(got[:], want) {
		t.Fatalf("leaf %x, want %x", got, want)
	}
	// The chain is domain-separated.
	h := sha256.New()
	h.Write([]byte("kelso-chain-v1"))
	h.Write(make([]byte, 32))
	h.Write(a[:])
	if got := tlog.Chain(tlog.Genesis, a); !bytes.Equal(got[:], h.Sum(nil)) {
		t.Fatal("chain hash")
	}
}

func TestCommitRejects(t *testing.T) {
	salt := make([]byte, 16)
	for name, tc := range map[string]struct {
		salt  []byte
		entry string
		want  error
	}{
		"short salt":     {salt[:15], `{}`, tlog.ErrBadSalt},
		"no salt":        {nil, `{}`, tlog.ErrBadSalt},
		"not json":       {salt, `{`, nil},
		"duplicate keys": {salt, `{"a":1,"a":2}`, nil},
		"too large":      {salt, `{"s":"` + strings.Repeat("x", tlog.MaxEntryBytes) + `"}`, tlog.ErrEntryTooLarge},
	} {
		_, err := tlog.Commit(tc.salt, []byte(tc.entry))
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "xxxx") {
			t.Errorf("%s: error quotes the entry", name)
		}
	}
}

// The compact range, the stored hashes and the transparency-dev reference agree on every root, and every proof
// the log produces verifies with the transparency-dev verifier.
func TestTreeAgainstTransparencyDev(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(1, 300).Draw(rt, "n")
		l := newMemLog(t)
		var rng tlog.Range
		leaves := make([][]byte, 0, n)
		for range n {
			rec := l.append(map[string]any{"summary": rapid.String().Draw(rt, "summary")})
			leaf, _ := tlog.HashFrom(rec.Leaf)
			rng.Append(leaf)
			leaves = append(leaves, rec.Leaf)
		}
		size := uint64(n)
		root := l.root(size)
		if root != rng.Root() {
			rt.Fatalf("stored root %x, range root %x", root, rng.Root())
		}
		if want := refRoot(leaves); !bytes.Equal(root[:], want) {
			rt.Fatalf("root %x, reference %x", root, want)
		}
		// Inclusion.
		seq := rapid.Uint64Range(1, size).Draw(rt, "seq")
		p, err := tlog.ProveInclusion(seq, size, l.reader())
		if err != nil {
			rt.Fatal(err)
		}
		if err := proof.VerifyInclusion(rfc6962.DefaultHasher, seq-1, size, leaves[seq-1], raw(p), root[:]); err != nil {
			rt.Fatalf("transparency-dev rejects inclusion of %d in %d: %v", seq, size, err)
		}
		leaf, _ := tlog.HashFrom(leaves[seq-1])
		if err := tlog.VerifyInclusion(seq, size, leaf, p, root); err != nil {
			rt.Fatal(err)
		}
		// Consistency.
		from := rapid.Uint64Range(1, size).Draw(rt, "from")
		cp, err := tlog.ProveConsistency(from, size, l.reader())
		if err != nil {
			rt.Fatal(err)
		}
		fromRoot := l.root(from)
		if err := proof.VerifyConsistency(rfc6962.DefaultHasher, from, size, raw(cp), fromRoot[:], root[:]); err != nil {
			rt.Fatalf("transparency-dev rejects consistency %d→%d: %v", from, size, err)
		}
		if err := tlog.VerifyConsistency(from, size, fromRoot, root, cp); err != nil {
			rt.Fatal(err)
		}
		// A flipped bit in either proof fails.
		if len(p) > 0 {
			i := rapid.IntRange(0, len(p)-1).Draw(rt, "i")
			p[i][0] ^= 1
			if tlog.VerifyInclusion(seq, size, leaf, p, root) == nil {
				rt.Fatal("tampered inclusion proof verifies")
			}
		}
		if len(cp) > 0 {
			i := rapid.IntRange(0, len(cp)-1).Draw(rt, "j")
			cp[i][0] ^= 1
			if tlog.VerifyConsistency(from, size, fromRoot, root, cp) == nil {
				rt.Fatal("tampered consistency proof verifies")
			}
		}
		// The stored hashes give the same range at any size.
		at := rapid.Uint64Range(0, size).Draw(rt, "at")
		ra, err := tlog.RangeAt(at, l.reader())
		if err != nil || ra.Root() != l.root(at) {
			rt.Fatalf("range at %d: %v", at, err)
		}
		// A frontier restores the range.
		r2, err := tlog.NewRange(size, rng.Frontier())
		if err != nil || r2.Root() != root {
			rt.Fatalf("restored range: %v", err)
		}
	})
}

func TestProofInputs(t *testing.T) {
	l := newMemLog(t)
	l.appendN(5)
	r := l.reader()
	for name, err := range map[string]error{
		"seq 0":          func() error { _, err := tlog.ProveInclusion(0, 5, r); return err }(),
		"seq > size":     func() error { _, err := tlog.ProveInclusion(6, 5, r); return err }(),
		"size too big":   func() error { _, err := tlog.ProveInclusion(1, tlog.MaxTreeSize+1, r); return err }(),
		"from 0":         func() error { _, err := tlog.ProveConsistency(0, 5, r); return err }(),
		"from > to":      func() error { _, err := tlog.ProveConsistency(5, 4, r); return err }(),
		"missing hashes": func() error { _, err := tlog.ProveInclusion(1, 9, r); return err }(),
		"verify seq 0":   tlog.VerifyInclusion(0, 5, tlog.Hash{}, nil, tlog.Hash{}),
		"verify bad":     tlog.VerifyInclusion(1, 5, tlog.Hash{}, nil, tlog.Hash{}),
		"consist equal":  tlog.VerifyConsistency(5, 5, tlog.Hash{1}, tlog.Hash{2}, nil),
	} {
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if err := tlog.VerifyConsistency(5, 5, l.root(5), l.root(5), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := tlog.NewRange(5, make([]tlog.Hash, 1)); err == nil {
		t.Fatal("frontier of the wrong length accepted")
	}
	if tlog.EmptyRoot != sha256.Sum256(nil) || l.root(0) != tlog.EmptyRoot {
		t.Fatal("empty root")
	}
	var empty tlog.Range
	if empty.Root() != tlog.EmptyRoot {
		t.Fatal("empty range root")
	}
}

func refRoot(leaves [][]byte) []byte {
	h := rfc6962.DefaultHasher
	var rec func(ls [][]byte) []byte
	rec = func(ls [][]byte) []byte {
		if len(ls) == 1 {
			return ls[0]
		}
		k := 1
		for k*2 < len(ls) {
			k *= 2
		}
		return h.HashChildren(rec(ls[:k]), rec(ls[k:]))
	}
	return rec(leaves)
}

func raw(p []tlog.Hash) [][]byte {
	out := make([][]byte, len(p))
	for i := range p {
		out[i] = bytes.Clone(p[i][:])
	}
	return out
}

func TestEntryField(t *testing.T) {
	for in, want := range map[string]string{
		`{"kind":"call"}`:  "call",
		`{"kind":1}`:       "",
		`{"other":"call"}`: "",
		`not json`:         "",
		`["kind","call"]`:  "",
		`{"kind":"ab"}`:    "ab",
	} {
		if got := tlog.EntryField([]byte(in), "kind"); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
