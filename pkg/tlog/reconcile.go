package tlog

import (
	"cmp"
	"crypto/subtle"
	"encoding/hex"
	"slices"
)

// Reconciliation (12 Reconciliation) matches a broker's receipts to the gateway's call entries by grant id, and
// its poll receipts to the gateway's watch.batch and watch.polls entries (ReconcilePolls).

// Finding kinds.
const (
	FindingReceiptWithoutEntry = "receipt_without_entry" // the broker executed something the gateway didn't log
	FindingEntryWithoutReceipt = "entry_without_receipt" // the gateway claims a receipt the broker doesn't have
	FindingReceiptMismatch     = "receipt_mismatch"      // the entry's receipt hash isn't the broker's receipt, or it has none
	FindingOutcomeMismatch     = "outcome_mismatch"      // tampering or a bug
	FindingDuplicateGrant      = "duplicate_grant"       // one single-use grant id executed twice (Side says where)
	FindingEntryUnreadable     = "entry_unreadable"      // a call entry whose body is gone or doesn't parse
	// FindingCallMismatch: the entry that lists a grant is not the call the broker executed it for (the receipt's
	// call id differs): the gateway logged an execution under another call, e.g. a hidden write listed as an
	// earlier attempt of a harmless one.
	FindingCallMismatch = "call_mismatch"
	// FindingOpMismatch: a receipt v2 names another op than the entry that lists its grant: the gateway described
	// the execution as another op, e.g. a hidden write logged as a read. An entry
	// that names no op for a v2 receipt is a mismatch too.
	FindingOpMismatch = "op_mismatch"
	// FindingConMismatch: a receipt v2 names another connection than the entry that lists its grant, or the entry
	// names none.
	FindingConMismatch = "con_mismatch"
	// FindingConsumerMismatch: a receipt v4 names another consumer than the entry that lists its grant, or the entry names the
	// receipt and no consumer. A receipt without one is not compared: the grant named none. Nor is an entry that names neither
	// receipt nor consumer: a gateway that recovers a call after a restart doesn't know them.
	FindingConsumerMismatch = "consumer_mismatch"
	// The gateway redacts the entry of an execution or poll on a connection whose entries the reader may see (a shared
	// one, or their own): it withholds what it has no reason to.
	FindingRedactedNotPersonal = "redacted_not_personal"
)

// Sides of a duplicate_grant finding.
const (
	SideGateway = "gateway"
	SideBroker  = "broker"
)

// GatewayCall is what a gateway call entry says about one broker execution.
type GatewayCall struct {
	Seq     uint64
	Call    string // the entry's call id
	Grant   []byte // grant id (gid)
	Receipt []byte // SHA-256 of the signed receipt; nil when the gateway recorded none
	Outcome string // ok | refused | failed | unknown
	// Op and Con are what the entry says ran: the op in a receipt's vocabulary (EntryOp) and the connection. They
	// are compared with a receipt v2's op and con; empty means the entry names none.
	Op  string
	Con string
	// Consumer is for whom the entry says it ran, compared with a receipt v4's.
	Consumer string
	// HTTP is the service's answer the entry rests its outcome on: set only when the entry says the call failed
	// after the service answered (status "failed" with its http status, no broker code), which counts as "ok". The
	// receipt's own status must then be that one, so an entry can't call an answer the service accepted a refusal.
	HTTP int
	// Listed is the entry's receipts list for an earlier grant of a retried call (one that is not the entry's last):
	// the receipts the gateway received for the call, in grant order, with none for a request whose answer never
	// came. An earlier grant whose broker receipt is in the list is compared as one the entry names that receipt for.
	Listed [][]byte
	// Unreadable marks an entry whose body was pruned or erased or doesn't parse: it can't be matched, and a
	// receipt for its grant will show as receipt_without_entry.
	Unreadable bool
}

// BrokerReceipt is one receipt from the broker's receipt log, already verified against the broker's key.
type BrokerReceipt struct {
	Grant   []byte // gid
	Call    string // the call id the grant carried
	Hash    []byte // SHA-256 of the signed receipt bytes
	Outcome string
	// V is the receipt version; from 2 on, Op and Con name the op and connection the grant was for and are
	// compared with the entry's. A v1 receipt names neither, and its entry's description is not checked.
	V   uint
	Op  string
	Con string
	// Consumer is a v4 receipt's, "" for none.
	Consumer string
	// St is the upstream HTTP status the receipt records (0: none), compared with GatewayCall.HTTP.
	St uint
	// C and File are a v4 receipt's commitment and whether it is a file step's (ReconcileOpenings).
	C    []byte
	File bool
}

// Learned is an execution whose outcome the gateway's entry leaves "unknown" and names no receipt for (it never
// heard back, or an earlier attempt of a retried call whose receipt isn't in the entry's receipts) and the broker's
// receipt settles as executed ("ok" or "failed"). It is not a finding:
// the entry records the call. It is listed so that a human sees every execution the gateway's log doesn't state the
// outcome of.
type Learned struct {
	Grant   string `json:"grant"` // hex gid
	Seq     uint64 `json:"seq"`
	Call    string `json:"call"`
	Outcome string `json:"outcome"` // the broker's
}

// Finding is one reconciliation finding.
type Finding struct {
	Kind  string `json:"kind"`
	Grant string `json:"grant,omitempty"` // hex gid
	Seq   uint64 `json:"seq,omitempty"`
	Side  string `json:"side,omitempty"` // duplicate_grant: gateway or broker
	// Source and Receipt locate poll findings (ReconcilePolls): the source ("src_…") and a receipt's log position.
	// For a poll receipt, Grant is its poll id.
	Source  string `json:"source,omitempty"`
	Receipt uint64 `json:"receipt,omitempty"`
}

// Reconcile compares gateway call entries with broker receipts over the same window. Grants are single-use: a grant
// id on two entries or two receipts is a finding, and only the first of each is matched. A matched receipt must name
// the entry's call (call_mismatch otherwise), so a grant can't be accounted for by listing it on another call's
// entry; a matched receipt v2 must also name the entry's op and connection (op_mismatch, con_mismatch), so an
// execution can't be described as another op or connection. Executions the broker settled and the entry leaves
// unknown are returned as learned. An entry with no receipt hash whose grant the broker has a receipt for is
// receipt_mismatch, unless its outcome is "unknown" (the gateway never heard back; reconciliation is how it learns);
// entries with outcome "unknown" or "refused" and no receipt on either side are not findings (the gateway never
// learned the outcome, or the broker refused before signing). An entry's receipt that is the broker's receipt of
// another grant of the same entry (an older gateway's last receipt received, when the last request got none) counts
// as no receipt for its last grant. An earlier grant of a retried call whose broker receipt the entry's receipts
// list (GatewayCall.Listed) names is compared as one the entry names that receipt for: logged, not learned; one the
// list doesn't name compares as before, with no receipt. Findings are ordered by grant id, then sequence number.
//
// A matched pair gets the first finding that applies, in this order: call_mismatch, receipt_mismatch, then
// op_mismatch and con_mismatch (both when both differ), then consumer_mismatch, then outcome_mismatch (also when an entry whose outcome
// rests on the service's answer, GatewayCall.HTTP, names another status than the receipt's). Each is already a finding, so a pair
// with one never passes, but the report doesn't list the later checks it would also fail, and a pair with an op or
// connection finding isn't listed as learned.
func Reconcile(calls []GatewayCall, receipts []BrokerReceipt) ([]Finding, []Learned) {
	var out []Finding
	var learned []Learned
	byGrant := make(map[string]BrokerReceipt, len(receipts))
	for _, r := range receipts {
		g := string(r.Grant)
		if _, dup := byGrant[g]; dup {
			out = append(out, Finding{Kind: FindingDuplicateGrant, Grant: hex.EncodeToString(r.Grant), Side: SideBroker})
			continue
		}
		byGrant[g] = r
	}
	// The grants of each entry, to tell an earlier request's receipt in an entry's receipt member (earlierReceipt).
	entryGrants := make(map[uint64][][]byte)
	for _, c := range calls {
		if !c.Unreadable {
			entryGrants[c.Seq] = append(entryGrants[c.Seq], c.Grant)
		}
	}
	seen := make(map[string]bool, len(calls))
	for _, c := range calls {
		if c.Unreadable {
			out = append(out, Finding{Kind: FindingEntryUnreadable, Seq: c.Seq})
			continue
		}
		g := string(c.Grant)
		if seen[g] {
			out = append(out, Finding{Kind: FindingDuplicateGrant, Grant: hex.EncodeToString(c.Grant), Seq: c.Seq, Side: SideGateway})
			continue
		}
		seen[g] = true
		r, ok := byGrant[g]
		if c.Receipt != nil && (!ok || subtle.ConstantTimeCompare(c.Receipt, r.Hash) != 1) &&
			earlierReceipt(c.Receipt, g, entryGrants[c.Seq], byGrant) {
			// An older gateway logged the last receipt it received, an earlier request's when the last one
			// got none: the entry records no receipt for this grant, and is compared as one that names none.
			c.Receipt = nil
		}
		listed := c.Receipt == nil && ok && listedReceipt(c.Listed, r.Hash)
		if listed {
			// The gateway received this grant's receipt and logged it in the entry's receipts: the entry records the
			// execution as the receipt does. The receipt must still be the entry's call's, op's and connection's.
			c.Receipt = r.Hash
		}
		switch {
		case !ok && c.Receipt == nil:
			if c.Outcome != "unknown" && c.Outcome != "refused" && c.Outcome != "" {
				out = append(out, Finding{Kind: FindingEntryWithoutReceipt, Grant: hex.EncodeToString(c.Grant), Seq: c.Seq})
			}
		case !ok:
			out = append(out, Finding{Kind: FindingEntryWithoutReceipt, Grant: hex.EncodeToString(c.Grant), Seq: c.Seq})
		case c.Call != r.Call:
			out = append(out, Finding{Kind: FindingCallMismatch, Grant: hex.EncodeToString(c.Grant), Seq: c.Seq})
		case c.Receipt == nil && c.Outcome != "unknown", c.Receipt != nil && subtle.ConstantTimeCompare(c.Receipt, r.Hash) != 1:
			out = append(out, Finding{Kind: FindingReceiptMismatch, Grant: hex.EncodeToString(c.Grant), Seq: c.Seq})
		case r.V >= 2 && (c.Op == "" || c.Op != r.Op || c.Con == "" || c.Con != r.Con):
			if c.Op == "" || c.Op != r.Op {
				out = append(out, Finding{Kind: FindingOpMismatch, Grant: hex.EncodeToString(c.Grant), Seq: c.Seq})
			}
			if c.Con == "" || c.Con != r.Con {
				out = append(out, Finding{Kind: FindingConMismatch, Grant: hex.EncodeToString(c.Grant), Seq: c.Seq})
			}
		case r.Consumer != "" && c.Consumer != r.Consumer && (c.Consumer != "" || c.Receipt != nil):
			out = append(out, Finding{Kind: FindingConsumerMismatch, Grant: hex.EncodeToString(c.Grant), Seq: c.Seq})
		case c.Outcome != "unknown" && (c.Outcome != r.Outcome || c.HTTP != 0 && uint(c.HTTP) != r.St):
			out = append(out, Finding{Kind: FindingOutcomeMismatch, Grant: hex.EncodeToString(c.Grant), Seq: c.Seq})
		case c.Outcome == "unknown" && !listed && (r.Outcome == "ok" || r.Outcome == "failed"):
			learned = append(learned, Learned{Grant: hex.EncodeToString(c.Grant), Seq: c.Seq, Call: c.Call, Outcome: r.Outcome})
		}
	}
	for g, r := range byGrant {
		if !seen[g] {
			out = append(out, Finding{Kind: FindingReceiptWithoutEntry, Grant: hex.EncodeToString(r.Grant)})
		}
	}
	SortFindings(out)
	slices.SortFunc(learned, func(a, b Learned) int { return cmp.Compare(a.Seq, b.Seq) })
	return out, learned
}

// listedReceipt reports whether hash is in an entry's receipts list.
func listedReceipt(listed [][]byte, hash []byte) bool {
	for _, h := range listed {
		if subtle.ConstantTimeCompare(h, hash) == 1 {
			return true
		}
	}
	return false
}

// earlierReceipt reports whether hash is the broker's receipt for another grant of the same entry (grants): the
// receipt of one of the call's other requests, not a claim about grant g.
func earlierReceipt(hash []byte, g string, grants [][]byte, byGrant map[string]BrokerReceipt) bool {
	for _, other := range grants {
		if string(other) == g {
			continue
		}
		if r, ok := byGrant[string(other)]; ok && subtle.ConstantTimeCompare(hash, r.Hash) == 1 {
			return true
		}
	}
	return false
}
