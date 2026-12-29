package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

type testEntry struct {
	Seq  uint64 `cbor:"seq"`
	Data string `cbor:"data"`
	Prev []byte `cbor:"prev"`
}

func testSpec(segment int64, keep int, every uint64) store.ChainSpec {
	return store.ChainSpec{Log: store.ChangeLog, Tag: "test-chain-v1", CheckpointType: "application/test-checkpoint+cbor",
		SegmentBytes: segment, KeepSegments: keep, CheckpointEvery: every,
		Link: func(b []byte, _ ed25519.PublicKey) (uint64, []byte, error) {
			var e testEntry
			if err := dcbor.Unmarshal(b, &e); err != nil {
				return 0, nil, err
			}
			return e.Seq, e.Prev, nil
		}}
}

func newChain(t *testing.T, spec store.ChainSpec) (*store.Chain, *store.Store, ed25519.PublicKey) {
	t.Helper()
	st, _ := open(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := store.NewChain(st, spec, cose.Ed25519Signer{Kid: grant.BrokerID(pub), Priv: priv}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return c, st, pub
}

func appendN(t *testing.T, c *store.Chain, st *store.Store, n int) {
	t.Helper()
	for i := range n {
		err := st.Update(func(tx *store.Tx) error {
			_, err := c.Append(tx, func(seq uint64, prev []byte) ([]byte, error) {
				return dcbor.Marshal(testEntry{Seq: seq, Data: string(rune('a' + i%26)), Prev: prev})
			})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Maintain(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestChainDetectsTampering(t *testing.T) {
	cases := map[string]func(tx *store.Tx) error{
		"cut tail below the head checkpoint": func(tx *store.Tx) error { return store.CutTail(tx, store.ChangeLog, 7) },
		"edit an entry": func(tx *store.Tx) error {
			b, _ := dcbor.Marshal(testEntry{Seq: 3, Data: "x", Prev: make([]byte, 32)})
			return store.PutEntry(tx, store.ChangeLog, 3, b)
		},
		"drop the head": func(tx *store.Tx) error {
			_, err := tx.Truncate(store.ChangeLog, 2)
			return err
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c, st, pub := newChain(t, testSpec(1<<20, 2, 4))
			appendN(t, c, st, 10)
			if seq, _, err := c.Verify(pub); err != nil || seq != 10 {
				t.Fatalf("verify: %d %v", seq, err)
			}
			if err := st.Update(mut); err != nil {
				t.Fatal(err)
			}
			if _, _, err := c.Verify(pub); !errors.Is(err, store.ErrChainBroken) {
				t.Fatalf("tampered log: %v", err)
			}
		})
	}
}

func TestChainRotationKeepsAnchorPerSegment(t *testing.T) {
	ctx := context.Background()
	c, st, pub := newChain(t, testSpec(300, 2, 1000))
	appendN(t, c, st, 200)
	ex, err := c.Export(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(ex.Anchors) < 5 {
		t.Fatalf("%d anchors", len(ex.Anchors))
	}
	if seq, _, err := store.VerifyExport(testSpec(0, 0, 0), ex, pub); err != nil || seq != 200 {
		t.Fatalf("verify export: %d %v", seq, err)
	}
	if seq, _, err := c.Verify(pub); err != nil || seq != 200 {
		t.Fatalf("verify: %d %v", seq, err)
	}
	swapped := ex
	swapped.Anchors = append([][]byte(nil), ex.Anchors...)
	swapped.Anchors[0], swapped.Anchors[1] = swapped.Anchors[1], swapped.Anchors[0]
	if _, _, err := store.VerifyExport(testSpec(0, 0, 0), swapped, pub); err == nil {
		t.Fatal("anchors out of order verified")
	}
	other := testSpec(0, 0, 0)
	other.CheckpointType = "application/other+cbor"
	if _, _, err := store.VerifyExport(other, ex, pub); err == nil {
		t.Fatal("checkpoints of another log verified")
	}
	// A chain needs the identity signer.
	c2, err := store.NewChain(st, testSpec(300, 2, 1000), nil, nil)
	if err == nil || c2 != nil {
		t.Fatal("a chain without a signer was created")
	}
}
