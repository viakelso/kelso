package receipts

import "viakelso.com/kelso/pkg/grant"

// Receipt v2 (api/cddl/receipt.cddl): a call's receipt names the op and the
// connection its grant was for, so reconciliation catches an audit entry that describes an execution as another op
// or connection (a hidden write logged as a read). A poll's receipt also names its source.

// Tier names a v2 receipt carries as its op for calls outside the op tier (api/cddl/receipt.cddl: "the tier name
// for raw and graphql calls").
const (
	OpTierHTTP    = "http"
	OpTierGraphQL = "graphql"
	OpTierMCP     = "mcp"
)

// Op returns the op a receipt v2 names for a grant's action: an op call's "<op>@<version>", the tier name for a raw
// HTTP or GraphQL request ("http", "graphql") and for an MCP tool call ("mcp"; one that carries out an op has the op's "<op>@<version>"), and the action's own op for a
// credential ("put", "rotate", …, "oauth.complete"), mail (its op's "<op>@<version>") or stream action ("start", "stop"). It returns "" for an
// action it doesn't know, and ForGrant then keeps the receipt at version 1.
func Op(a grant.Action) string {
	switch a.K {
	case grant.ActionHTTP:
		switch a.Op {
		case "http.raw":
			return OpTierHTTP
		case "graphql.raw":
			return OpTierGraphQL
		}
		return a.Op
	case grant.ActionMCP:
		if a.Op != "" {
			return a.Op
		}
		return OpTierMCP
	case grant.ActionCredential, grant.ActionStream, grant.ActionMail:
		return a.Op
	}
	return ""
}

// ForGrant returns r as the receipt v2 of an execution of grant g: v 2, op Op(g.Act) and con g.Con, and the grant's
// consumer, which only a receipt that is written as version 4 keeps. A grant whose op or connection is empty can't make
// a valid v2 receipt, and the broker must never lose a receipt over its version: r is then returned as version 1, which
// every verifier still accepts and reconcile compares without op and connection.
func ForGrant(r grant.Receipt, g grant.Grant) grant.Receipt {
	op := Op(g.Act)
	if op == "" || g.Con == "" {
		r.V, r.Op, r.Con, r.Src = grant.ReceiptV1, "", "", ""
		return r
	}
	r.V, r.Op, r.Con, r.Src, r.Consumer = grant.ReceiptV2, op, g.Con, "", g.Act.Consumer
	return r
}
