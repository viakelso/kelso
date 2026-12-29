// Package brokerlogtest builds signed broker receipt logs and exports for tests of their readers.
package brokerlogtest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// Broker is a broker identity key and its receipt log.
type Broker struct {
	t       testing.TB
	ID      string
	Pub     ed25519.PublicKey
	signer  cose.Ed25519Signer
	entries [][]byte
	prev    []byte
	seq     uint64
	// ExportAt is the time (ms) of the head checkpoint an export is signed with; 0 means 1.
	ExportAt uint64
}

// New returns a broker with a fresh identity key and an empty log.
func New(t testing.TB) *Broker {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := grant.BrokerID(pub)
	return &Broker{t: t, ID: id, Pub: pub, signer: cose.Ed25519Signer{Kid: id, Priv: priv}, prev: make([]byte, 32)}
}

// Grant returns a fresh grant id.
func Grant() []byte {
	g := make([]byte, 16)
	_, _ = rand.Read(g)
	return g
}

// Receipt signs a receipt for gid on call "call_test" with outcome out ("refused" gets the code ceiling_denied),
// appends it at time at (ms) and returns the signed bytes.
func (b *Broker) Receipt(gid []byte, out string, at uint64) []byte {
	b.t.Helper()
	ref := ""
	if out == "refused" {
		ref = grant.RefusalCeilingDenied
	}
	return b.ReceiptFor(gid, "call_test", out, ref, at)
}

// ReceiptFor is Receipt with the call id and refusal code given.
func (b *Broker) ReceiptFor(gid []byte, call, out, ref string, at uint64) []byte {
	b.t.Helper()
	return b.sign(grant.Receipt{V: grant.ReceiptV1, Gid: gid, Call: call, Out: out, Ref: ref}, at)
}

// ReceiptOn is a receipt v2 of a successful execution of op on connection con.
func (b *Broker) ReceiptOn(gid []byte, call, op, con string, at uint64) []byte {
	b.t.Helper()
	return b.sign(grant.Receipt{V: grant.ReceiptV2, Gid: gid, Call: call, Out: "ok", Op: op, Con: con}, at)
}

func (b *Broker) sign(r grant.Receipt, at uint64) []byte {
	b.t.Helper()
	r.Brk, r.RH, r.RespD, r.T0, r.T1 = b.ID, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), at, at
	signed, err := grant.SignReceipt(context.Background(), b.signer, r)
	if err != nil {
		b.t.Fatal(err)
	}
	b.append(brokerlog.ReceiptEntry{At: at, Receipt: signed})
	return signed
}

// Tally appends a tally of n refusals with code at time at (ms).
func (b *Broker) Tally(code string, n, at uint64) {
	b.t.Helper()
	b.append(brokerlog.ReceiptEntry{At: at, Tally: &brokerlog.Tally{T0: at, T1: at, Counts: map[string]uint64{code: n},
		GD: bytes.Repeat([]byte{3}, 32)}})
}

func (b *Broker) append(e brokerlog.ReceiptEntry) {
	b.seq++
	e.Seq, e.Prev = b.seq, b.prev
	enc, err := dcbor.Marshal(e)
	if err != nil {
		b.t.Fatal(err)
	}
	h := brokerlog.HashEntry(brokerlog.ReceiptLogTag, enc)
	b.prev = h[:]
	b.entries = append(b.entries, enc)
}

// Export returns the whole log as an export with a signed head and the broker key.
func (b *Broker) Export() brokerlog.Export {
	b.t.Helper()
	ex := brokerlog.Export{Anchors: [][]byte{}, Entries: b.entries, Pub: b.Pub}
	if len(b.entries) > 0 {
		cp := brokerlog.Checkpoint{V: brokerlog.CheckpointVersion, Brk: b.ID, Seq: b.seq, Head: b.prev, At: max(b.ExportAt, 1)}
		payload, err := dcbor.Marshal(cp)
		if err != nil {
			b.t.Fatal(err)
		}
		if ex.Head, err = cose.Sign(context.Background(), b.signer, brokerlog.ReceiptCheckpointContentType, payload); err != nil {
			b.t.Fatal(err)
		}
	}
	return ex
}

// Bytes returns the export file of the whole log.
func (b *Broker) Bytes() []byte {
	b.t.Helper()
	out, err := dcbor.Marshal(b.Export())
	if err != nil {
		b.t.Fatal(err)
	}
	return out
}

// Hash is the SHA-256 of signed receipt bytes, as a gateway audit entry records it.
func Hash(signed []byte) []byte {
	h := sha256.Sum256(signed)
	return h[:]
}
