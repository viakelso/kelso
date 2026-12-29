package tlog

import (
	"encoding/hex"
	"encoding/json"
)

// CallEntry is what reconciliation reads from a call or refusal entry body (12 What is logged): the broker it
// names, the call id every grant of it carries, the grant ids sent (the last one in "grant", every one in "grants" when the call was retried), the receipt
// hashes received ("receipt", "receipts"), the result status and a broker refusal code.
type CallEntry struct {
	Call     string   `json:"call"`
	Broker   string   `json:"broker"`
	Grant    string   `json:"grant"`
	Grants   []string `json:"grants"`
	Receipt  string   `json:"receipt"`
	Receipts []string `json:"receipts"`
	Result   struct {
		Status string `json:"status"`
		// HTTP is the status of the last answer the service gave (0: none came back through the broker).
		HTTP int `json:"http"`
		// Answered says the service answered the last request sent, whatever its status: a mail verb's answer has
		// an SMTP code, or none for IMAP (HTTP 0).
		Answered bool `json:"answered"`
		// Last is the outcome of the last request's grant when the service didn't answer it and the entry's status
		// doesn't say so: "refused", "failed" or "unknown" (a mail send that succeeded though the broker refused the
		// append of its sent copy, its last verb).
		Last string `json:"last"`
	} `json:"result"`
	Refusal struct {
		Code   string `json:"code"`   // the gateway's error code
		Broker string `json:"broker"` // the broker's own code, when the broker answered with one
	} `json:"refusal"`
}

// ParseCallEntry reads a call or refusal entry body. ok is false when the body doesn't parse; an entry that names
// no broker or no grant parses with Broker or Grant empty.
func ParseCallEntry(body []byte) (CallEntry, bool) {
	var e CallEntry
	if json.Unmarshal(body, &e) != nil {
		return CallEntry{}, false
	}
	return e, true
}

// Calls returns the executions an entry records at seq, in order: one per grant sent. The last grant carries the
// entry's receipt hash and outcome. Earlier grants (a retried call) carry outcome "unknown" and the entry's
// receipts list (Listed): the entry doesn't say which receipt is whose, nor how each attempt ended, so Reconcile
// takes the broker's receipt of an earlier grant as the entry's when the list names it. The gateway logs every
// failed execution with status "failed" (or "unknown"); one the broker refused carries the broker's code in
// refusal.broker under any gateway code but "transient" (the broker's FAILED, which carries a code too), and its
// outcome is "refused", as the broker's receipt says. A vendor tool's error (status "tool_error") is "ok", as the
// broker's receipt says: the call ran and the service answered. So is a call that failed after the service
// answered its last request (status "failed" with the answer's HTTP status and no broker code): the service
// refused it (a 400, a 413 for a file too large) or the gateway refused the answer, but the broker executed the
// request, which its receipt records as "ok"; so is one whose result says "answered" (a mail verb the server
// answered, an IMAP one without a status code). A result's "last" (refused, failed or unknown) is the last grant's
// outcome whatever the entry's status: a mail call can succeed past a last verb the server never answered. An entry whose grant ids don't decode is one Unreadable call.
func (e CallEntry) Calls(seq uint64) []GatewayCall {
	grants := e.Grants
	if len(grants) == 0 && e.Grant != "" {
		grants = []string{e.Grant}
	}
	outcome := e.Result.Status
	if outcome == "tool_error" {
		// A vendor MCP tool that ran and answered isError (31 Custom MCP servers): the broker executed the call and
		// the service answered, which its receipt records as "ok". The tool's failure is the answer, not the call's.
		outcome = "ok"
	}
	answered := 0
	switch {
	case outcome == "failed" && e.Refusal.Broker != "" && e.Refusal.Code != "transient":
		outcome = "refused"
	case outcome == "failed" && e.Refusal.Broker == "" && (e.Result.HTTP > 0 || e.Result.Answered):
		// The service answered (a refusal of its own, or an answer the gateway refused or op code failed on, as a
		// trash whose move the server answered NO after the imap.list that found the trash folder): executed,
		// as the broker's receipt says, with the status the entry names (Reconcile compares it with the receipt's;
		// an IMAP answer's is 0, compared by outcome only).
		outcome, answered = "ok", e.Result.HTTP
	}
	switch e.Result.Last {
	case "refused", "failed", "unknown":
		// The last grant ended as last says, whatever the call's status: op code went on after it (a send whose
		// sent copy the broker refused is sent, and its entry ok). Last never claims an execution.
		outcome, answered = e.Result.Last, 0
	}
	var listed [][]byte
	if len(grants) > 1 {
		for _, r := range e.Receipts {
			// A hash that doesn't decode names no receipt: the grant it was for reconciles as one with none listed.
			if h, err := hex.DecodeString(r); err == nil && len(h) > 0 {
				listed = append(listed, h)
			}
		}
	}
	out := make([]GatewayCall, 0, len(grants))
	for i, g := range grants {
		gid, err := hex.DecodeString(g)
		if err != nil || len(gid) == 0 {
			return []GatewayCall{{Seq: seq, Unreadable: true}}
		}
		c := GatewayCall{Seq: seq, Call: e.Call, Grant: gid, Outcome: "unknown", Listed: listed}
		if i == len(grants)-1 {
			c.Listed = nil
			c.Outcome, c.HTTP = outcome, answered
			if e.Receipt != "" {
				if c.Receipt, err = hex.DecodeString(e.Receipt); err != nil {
					c.Receipt = []byte{}
				}
			}
		}
		out = append(out, c)
	}
	return out
}
