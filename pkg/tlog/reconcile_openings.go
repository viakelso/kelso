package tlog

import (
	"crypto/subtle"
	"encoding/hex"

	"viakelso.com/kelso/pkg/grant"
)

// Reconciliation of receipts v4 (docs/design/12-audit-log.md#what-the-checks-say): the broker's receipt holds only a
// commitment, and the values it stands for lie in the content of the gateway's entry.

// Content finding kinds.
const (
	// FindingContentMissing: an entry names a receipt with a commitment, and has no opening for it. A gateway must not
	// avoid the comparison by leaving the content out.
	FindingContentMissing = "content_missing"
	// FindingContentMismatch: the opening an entry has for a receipt isn't the receipt's.
	FindingContentMismatch = "content_mismatch"
)

// EntryOpenings is what the content of one entry says about its receipts (ParseOpenings).
type EntryOpenings struct {
	Openings map[string]grant.ReceiptOpening
	Err      error // the openings don't parse
}

// ReconcileOpenings looks up the opening of every v4 receipt that the entry of its grant names, and returns those that
// open it, by grant id. It is a finding when the entry has none, or another one. A receipt its entry doesn't name, as
// when the answer was lost, has no opening and is no finding here: what Reconcile says of it stands, and a file step is
// listed as not compared (UncomparedFiles). calls are as Reconcile takes them, openings is by entry.
func ReconcileOpenings(calls []GatewayCall, receipts []BrokerReceipt, openings map[uint64]EntryOpenings) (map[string]grant.ReceiptOpening, []Finding) {
	byGrant := make(map[string]GatewayCall, len(calls))
	for _, c := range calls {
		if _, dup := byGrant[string(c.Grant)]; !dup && !c.Unreadable {
			byGrant[string(c.Grant)] = c
		}
	}
	opened := map[string]grant.ReceiptOpening{}
	var out []Finding
	for _, r := range receipts {
		c, ok := byGrant[string(r.Grant)]
		if !ok || r.V != grant.ReceiptV4 || subtle.ConstantTimeCompare(c.Receipt, r.Hash) != 1 && !listedReceipt(c.Listed, r.Hash) {
			continue
		}
		f := Finding{Grant: hex.EncodeToString(r.Grant), Seq: c.Seq}
		e := openings[c.Seq]
		o, ok := e.Openings[string(r.Hash)]
		switch {
		case e.Err != nil:
			f.Kind = FindingContentMismatch
		case !ok:
			f.Kind = FindingContentMissing
		case o.Opens(grant.Receipt{V: r.V, C: r.C, File: r.File}) != nil:
			f.Kind = FindingContentMismatch
		default:
			opened[string(r.Grant)] = o
			continue
		}
		out = append(out, f)
	}
	return opened, out
}
