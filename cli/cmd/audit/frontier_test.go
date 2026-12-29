package audit

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/tlog"
)

// TestFrontierFromProof: the left siblings of the inclusion proof of leaf index n are the compact range of the
// first n leaves, for every n and size; a proof of the wrong length is refused.
func TestFrontierFromProof(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		size := rapid.Uint64Range(1, 300).Draw(rt, "size")
		n := rapid.Uint64Range(0, size-1).Draw(rt, "n")
		stored := map[int64]tlog.Hash{}
		r := tlog.HashReaderFunc(func(idx []int64) ([]tlog.Hash, error) {
			out := make([]tlog.Hash, len(idx))
			for i, x := range idx {
				h, ok := stored[x]
				if !ok {
					return nil, fmt.Errorf("no hash %d", x)
				}
				out[i] = h
			}
			return out, nil
		})
		want, err := tlog.NewRange(0, nil)
		if err != nil {
			rt.Fatal(err)
		}
		for seq := uint64(1); seq <= size; seq++ {
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], seq)
			leaf := tlog.Hash(sha256.Sum256(b[:]))
			first, hs, err := tlog.StoredHashes(seq, leaf, r)
			if err != nil {
				rt.Fatal(err)
			}
			for i, h := range hs {
				stored[first+int64(i)] = h
			}
			if seq <= n {
				want.Append(leaf)
			}
		}
		proof, err := tlog.ProveInclusion(n+1, size, r)
		if err != nil {
			rt.Fatal(err)
		}
		got, err := frontierFromProof(n, size, proof)
		if err != nil {
			rt.Fatal(err)
		}
		if fmt.Sprint(got) != fmt.Sprint(want.Frontier()) {
			rt.Fatalf("n %d size %d: %x, want %x", n, size, got, want.Frontier())
		}
		if _, err := frontierFromProof(n, size, append(proof, tlog.Hash{})); err == nil {
			rt.Fatal("a proof too long accepted")
		}
		if len(proof) > 0 {
			if _, err := frontierFromProof(n, size, proof[:len(proof)-1]); err == nil {
				rt.Fatal("a proof too short accepted")
			}
		}
	})
	if _, err := frontierFromProof(5, 5, nil); err == nil {
		t.Fatal("n beyond the tree accepted")
	}
}
