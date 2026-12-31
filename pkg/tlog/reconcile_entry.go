package tlog

import "encoding/json"

// What an audit entry says ran, in the vocabulary of receipt v2 (api/cddl/receipt.cddl), so reconcile can compare
// it with the broker's receipt (FindingOpMismatch, FindingConMismatch).

// Ops a receipt v2 names for calls outside the op tier: the tier name (receipt.cddl; broker/internal/receipts.Op).
const (
	ReceiptOpHTTP    = "http"
	ReceiptOpGraphQL = "graphql"
	ReceiptOpMCP     = "mcp"
)

// kindContent is the kind of the content entries (12 Entries): withheld and released content.
const kindContent = "content"

// describe reads the members of an entry body that say what ran. A member that is absent or not a string reads as
// "": it describes nothing, and against a receipt v2 that is a mismatch, not an unreadable entry.
func describe(body []byte) (event, op, tier, con, consumer string) {
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) != nil {
		return "", "", "", "", ""
	}
	str := func(k string) string {
		var s string
		if json.Unmarshal(m[k], &s) != nil {
			return ""
		}
		return s
	}
	return str("event"), str("op"), str("tier"), str("connection"), str("consumer")
}

// credentialEvents maps the admin events of credential actions (12 What is logged) to the credential action's op,
// which is what their grant, and so their receipt, names.
var credentialEvents = map[string]string{
	"connection.credential_put":     "put",
	"connection.credential_rotate":  "rotate",
	"connection.credential_delete":  "delete",
	"connection.credential_disable": "disable",
	"connection.credential_destroy": "destroy",
	"connection.checked":            "check",
	"connection.oauth_begun":        "oauth.begin",
	"connection.oauth_completed":    "oauth.complete",
}

// RecordsExecutions reports whether an entry of this kind can record an execution (Executions). Approval and content
// entries name their call too, and record none. It goes by the kind alone: a list of the events that do would call an
// honest gateway's redacted entry tampering as soon as an event is missing from it.
func RecordsExecutions(kind string) bool {
	return kind != KindApproval && kind != kindContent
}

// EntryOp returns the op an entry describes, as a receipt v2 names it: the entry's op ("github.issue.get@1"); the
// tier name for a raw call ("http.raw" and tier "http" give "http", likewise "graphql"; an MCP tool call gives
// "mcp"); for the admin entry of a credential action, the action ("put", …, "oauth.complete") its event names.
// It returns "" when the entry names no op: against a receipt v2 that is op_mismatch, since the entry doesn't say
// what ran.
//
// The credential events for delete and disable are mapped ahead of the admin endpoints that will log them. Stream
// grants (start, stop) have no event mapping: their entries must carry an op member naming the
// action, or every one is op_mismatch.
func EntryOp(event, op, tier string) string {
	switch {
	case op == "http.raw", op == "" && tier == ReceiptOpHTTP:
		return ReceiptOpHTTP
	case op == "graphql.raw", op == "" && tier == ReceiptOpGraphQL:
		return ReceiptOpGraphQL
	case op == "mcp.tool", op == "mcp.raw", op == "" && tier == ReceiptOpMCP:
		return ReceiptOpMCP
	case op != "":
		return op
	}
	return credentialEvents[event]
}

// Executions parses a call, refusal or admin entry body (ParseCallEntry) and returns the executions it records at
// seq (CallEntry.Calls), each with the op and connection the entry describes (EntryOp). ok is false when the body
// doesn't parse.
func Executions(body []byte, seq uint64) (CallEntry, []GatewayCall, bool) {
	e, ok := ParseCallEntry(body)
	if !ok {
		return CallEntry{}, nil, false
	}
	event, op, tier, con, consumer := describe(body)
	calls := e.Calls(seq)
	op = EntryOp(event, op, tier)
	for i := range calls {
		calls[i].Op, calls[i].Con, calls[i].Consumer = op, con, consumer
	}
	return e, calls, true
}
