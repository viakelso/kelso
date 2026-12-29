package approvals

import (
	"context"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/view"
)

// maxAccountLine bounds the account line an approval summary gains.
const maxAccountLine = 120

// summaryWithAccount appends the account a held call runs on to its summary (24 Choosing the account: approvals
// name the account): "on github@work (octo-work)", the identity being the account at the service as its broker
// reported it; a person's account says so ("on slack@me as you (alex, Acme)"), since
// the approver is letting an agent speak as a human. The kind is the effective one the call is decided with: the
// descriptor's (the catalog's, where a manifest's constant kind wins over the stored probe: a Telegram bot is a bot
// whatever an old probe stored), and the stored probe's only when the descriptor has none. The approval statement is
// unchanged; it already binds the connection by id. A store failure only leaves the identity out: the summary is
// display text.
func summaryWithAccount(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, c core.ConnectionRef, summary string) string {
	if c.ID == "" || c.Connector == "" {
		return summary
	}
	ref := c.Connector + "@" + c.Label
	if c.Label == "" {
		ref = c.Connector + "@" + string(c.ID)
	}
	line := ref
	if rows, err := q.ConnectionGet(ctx, string(wsp), string(c.ID)); err == nil && len(rows) == 1 {
		r := rows[0]
		kind := c.AccountKind
		if kind == "" && r.AccountKind != nil {
			kind = *r.AccountKind
		}
		if kind == "person" {
			line += " as you"
		}
		if who := view.CleanText(routing.IdentityText(r.AccountLabel, r.AccountContext, r.AccountID), maxAccountLine); who != "" {
			line += " (" + who + ")"
		}
	}
	line = view.CleanText(line, maxAccountLine)
	if strings.HasSuffix(summary, line) {
		return summary
	}
	return summary + " · on " + line
}
