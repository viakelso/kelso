package audit

// Receipt versions in reconciliation (docs/design/25-files.md#receipt-v3). Downloads get receipt v3 (v2 plus
// the hosts of every hop), which this verifier reads. A receipt of a version it doesn't know (a later format) no
// longer stops the comparison: its signature is still checked against the broker's key and the chain must hold,
// but the receipt is skipped, its grant is left out of the comparison on both sides, and the result says so
// (tlog.FindingReceiptVersionUnknown in the notes, status incomplete), so a newer broker never makes an older
// verifier report a hidden call or a broken chain.

import (
	"cmp"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/tlog"
)

// receiptSkip is a receipt of an unknown version: its grant id, read leniently after its signature verified.
type receiptSkip struct {
	Seq   uint64
	Grant []byte
}

// verifyKnownReceipts is brokerlog.VerifyReceipts with unknown versions skipped: the chain (every entry, its link
// and the signed head) must verify as before; a receipt entry whose signature verifies with pub but whose version
// grant doesn't know is returned in skipped instead of failing the export.
func verifyKnownReceipts(ex brokerlog.Export, pub ed25519.PublicKey) (brokerlog.Receipts, []receiptSkip, error) {
	link := func(b []byte, pub ed25519.PublicKey) (uint64, []byte, error) {
		e, err := brokerlog.DecodeReceiptEntry(b)
		if err != nil {
			return 0, nil, err
		}
		if e.Receipt != nil && e.Tally == nil {
			if _, err := grant.VerifyReceipt(e.Receipt, pub); errors.Is(err, grant.ErrUnknownReceiptVersion) {
				return e.Seq, e.Prev, nil
			}
		}
		return brokerlog.ReceiptSpec.Link(b, pub)
	}
	spec := brokerlog.ReceiptSpec
	spec.Link = link
	if _, _, err := brokerlog.VerifyExport(spec, ex, pub); err != nil {
		return brokerlog.Receipts{}, nil, err
	}
	out := brokerlog.Receipts{Broker: grant.BrokerID(pub), Complete: ex.From == 0 && len(ex.Anchors) == 0}
	var skipped []receiptSkip
	for i, b := range ex.Entries {
		e, err := brokerlog.DecodeReceiptEntry(b)
		if err != nil {
			return brokerlog.Receipts{}, nil, err
		}
		if i == 0 {
			out.First = e.At
		}
		out.Last = e.At
		if e.Tally != nil {
			for _, n := range e.Tally.Counts {
				out.Tallied += n
			}
			continue
		}
		r, err := grant.VerifyReceipt(e.Receipt, pub)
		switch {
		case errors.Is(err, grant.ErrUnknownReceiptVersion):
			skipped = append(skipped, receiptSkip{Seq: e.Seq, Grant: skippedGrant(e.Receipt)})
			continue
		case err != nil:
			return brokerlog.Receipts{}, nil, fmt.Errorf("%w: receipt at entry %d", brokerlog.ErrChainBroken, e.Seq)
		}
		out.Receipts = append(out.Receipts, brokerlog.Receipt{Seq: e.Seq, At: e.At, Signed: e.Receipt, Receipt: r})
	}
	return out, skipped, nil
}

// skippedGrant reads the gid of a receipt whose signature verified but whose version is unknown, ignoring every
// other key; nil when it has none.
func skippedGrant(signed []byte) []byte {
	m, err := cose.Parse(signed, grant.ReceiptContentType)
	if err != nil {
		return nil
	}
	var head struct {
		Gid []byte `cbor:"gid"`
	}
	if cbor.Unmarshal(m.Payload, &head) != nil || len(head.Gid) != 16 {
		return nil
	}
	return head.Gid
}

// dropSkipped leaves out of the comparison the gateway's executions whose grant has a skipped receipt: the
// verifier can't read what the broker said about them.
func dropSkipped(calls []tlog.GatewayCall, skipped []receiptSkip) []tlog.GatewayCall {
	if len(skipped) == 0 {
		return calls
	}
	skip := map[string]bool{}
	for _, s := range skipped {
		if s.Grant != nil {
			skip[string(s.Grant)] = true
		}
	}
	return slices.DeleteFunc(calls, func(c tlog.GatewayCall) bool { return !c.Unreadable && skip[string(c.Grant)] })
}

// noteSkipped raises the alert for skipped receipts in the result.
func noteSkipped(res *ReconcileResult, skipped []receiptSkip) {
	if len(skipped) == 0 {
		return
	}
	res.UnknownVersions = len(skipped)
	res.Notes = append(res.Notes, fmt.Sprintf("%s: %d receipt(s) have a version this kelso doesn't know and were not compared, with their gateway entries: upgrade kelso and run again", tlog.FindingReceiptVersionUnknown, len(skipped)))
}

// noteFiles lists the file steps that couldn't be compared, so that the reader sees each: those of calls whose gateway
// ended before the call did, and those whose receipt the entry doesn't name.
func noteFiles(res *ReconcileResult, calls []tlog.FileCall, rs []tlog.FileReceipt) {
	res.FilesUnfinished = tlog.UnfinishedFiles(calls, rs)
	if n := len(res.FilesUnfinished); n > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("file_unfinished: the broker ran %d upload step(s) of calls whose gateway ended before the call did; the gateway has nothing to compare: see files_unfinished", n))
	}
	res.FilesNotCompared = tlog.UncomparedFiles(calls, rs)
	if n := len(res.FilesNotCompared); n > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("file_not_compared: %d file step(s) are logged without the broker's receipt, so their hosts and bytes were not compared: see files_not_compared", n))
	}
}

// mergeFindings adds more to the findings, in the order Reconcile uses.
func mergeFindings(f, more []tlog.Finding) []tlog.Finding {
	if len(more) == 0 {
		return f
	}
	f = append(f, more...)
	slices.SortStableFunc(f, func(a, b tlog.Finding) int {
		if c := strings.Compare(a.Grant, b.Grant); c != 0 {
			return c
		}
		return cmp.Compare(a.Seq, b.Seq)
	})
	return f
}

// fileCalls returns the file step of each readable call entry: the grant that carries its receipt (the last one
// the entry lists), every grant it lists (an upload's steps) and its file object, for tlog.ReconcileFiles. calls
// are in log order, an entry's grants in the order sent.
func fileCalls(calls []tlog.GatewayCall, files map[uint64]*tlog.FileObject) []tlog.FileCall {
	last := map[uint64]int{}
	grants := map[uint64][][]byte{}
	for i, c := range calls {
		if !c.Unreadable {
			last[c.Seq] = i
			grants[c.Seq] = append(grants[c.Seq], c.Grant)
		}
	}
	var out []tlog.FileCall
	for i, c := range calls {
		if !c.Unreadable && last[c.Seq] == i {
			out = append(out, tlog.FileCall{Seq: c.Seq, Grant: c.Grant, Grants: grants[c.Seq], File: files[c.Seq]})
		}
	}
	return out
}

// fileReceipts returns the receipts of file steps: v3 ones as they are, v4 ones with what their opening says. One whose
// opening is a finding already (bad) is left out.
func fileReceipts(rs []brokerlog.Receipt, opened map[string]grant.ReceiptOpening, bad []tlog.Finding) []tlog.FileReceipt {
	skip := map[string]bool{}
	for _, f := range bad {
		skip[f.Grant] = true
	}
	var out []tlog.FileReceipt
	for _, r := range rs {
		switch {
		case r.V == grant.ReceiptV3:
			out = append(out, tlog.FileReceipt{Grant: r.Gid, Hosts: r.Hosts, RespD: r.RespD, Outcome: r.Out})
		case r.File && !skip[hex.EncodeToString(r.Gid)]:
			o, ok := opened[string(r.Gid)]
			out = append(out, tlog.FileReceipt{Grant: r.Gid, Hosts: o.Hosts, RespD: o.RespD, Outcome: r.Out, Unopened: !ok})
		}
	}
	return out
}
