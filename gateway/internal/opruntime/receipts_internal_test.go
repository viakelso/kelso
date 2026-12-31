package opruntime

import (
	"bytes"
	"crypto/sha256"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// A run's receipts line up with its grants whatever order they arrive in, and a request whose answer never came (a
// timeout, a dropped tunnel) has none: the entry's receipt is then not an earlier request's.
func TestExecutionsAlignReceiptsWithGrants(t *testing.T) {
	c := &runCtx{rt: &Runtime{}}
	a, b, last := []byte{1}, []byte{2}, []byte{3}
	c.addGrant(a)
	c.addGrant(b)
	c.receipt(&brokerv1.ExecResult{Receipt: []byte("receipt b")}, b, nil) // answers of concurrent requests arrive in any order
	c.receipt(&brokerv1.ExecResult{Receipt: []byte("receipt a")}, a, nil)
	c.addGrant(last) // sent, never answered
	grants, receipts := c.executions()
	sum := func(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }
	if len(grants) != 3 || len(receipts) != 3 || !bytes.Equal(grants[2], last) {
		t.Fatalf("grants %x receipts %x", grants, receipts)
	}
	if !bytes.Equal(receipts[0], sum("receipt a")) || !bytes.Equal(receipts[1], sum("receipt b")) || receipts[2] != nil {
		t.Fatalf("receipts %x", receipts)
	}
	if g, r := (&runCtx{rt: &Runtime{}}).executions(); g != nil || r != nil {
		t.Fatalf("a run that sent nothing: %x %x", g, r)
	}
}
