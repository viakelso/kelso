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

// The log's size is known at the next start without reading the log, whatever was appended and rotated; only a log that
// an older broker wrote to is counted, once.
func TestChainKnowsItsSizeAtStart(t *testing.T) {
	spec := testSpec(300, 2, 1000)
	c, st, _ := newChain(t, spec)
	sizes := func() (stored int64, known bool, counted int64) {
		t.Helper()
		if err := st.View(func(tx *store.Tx) error {
			stored, known = tx.StoredLogSize(store.ChangeLog)
			_, counted = tx.LogSize(store.ChangeLog)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return stored, known, counted
	}
	reopen := func() int64 {
		t.Helper()
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		c, err := store.NewChain(st, spec, cose.Ed25519Signer{Kid: "k", Priv: priv}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		return c.Size()
	}
	for i := range 60 { // rotates several times
		appendN(t, c, st, 1)
		if stored, known, counted := sizes(); !known || stored != counted || c.Size() != counted {
			t.Fatalf("after %d entries: stored %d (%v), the chain has %d, the log %d", i+1, stored, known, c.Size(), counted)
		}
	}
	update := func(fn func(tx *store.Tx) error) {
		t.Helper()
		if err := st.Update(fn); err != nil {
			t.Fatal(err)
		}
	}
	// A longer entry in place of another shows whether a start reads the log.
	before, _, _ := sizes()
	update(func(tx *store.Tx) error { return store.PutEntry(tx, store.ChangeLog, 59, make([]byte, 500)) })
	if got := reopen(); got != before {
		t.Fatalf("the start counted the log: %d, stored %d", got, before)
	}
	for _, older := range []struct {
		name  string
		write func(tx *store.Tx) error
	}{
		{"appended", func(tx *store.Tx) error { return store.PutEntry(tx, store.ChangeLog, 61, make([]byte, 70)) }},
		{"cut", func(tx *store.Tx) error { return store.CutTail(tx, store.ChangeLog, 60) }},
	} {
		update(older.write)
		if _, known, _ := sizes(); known {
			t.Fatalf("%s: the stored size is taken for a log it wasn't counted for", older.name)
		}
		got := reopen()
		if stored, known, counted := sizes(); got != counted || !known || stored != counted {
			t.Fatalf("%s: a start took %d and stored %d (%v), the log has %d", older.name, got, stored, known, counted)
		}
	}
}
