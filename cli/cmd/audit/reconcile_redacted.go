package audit

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/tlog"
)

// Receipts whose entries the gateway redacts for the reader (12 Reconciliation). The entry doesn't say which grant it
// records, and that it is redacted at all is the gateway's word. The receipt isn't: the broker signed the connection
// it used. So the withheld receipts are listed with what the broker says of them, and one on a connection whose
// entries the reader may see is a finding.

// Connection is what the gateway says of a connection now, for judging a withheld receipt.
type Connection struct {
	Label string
	Owner string // the owner of a personal connection
	// Readable: its entries aren't redacted for the reader (a shared connection, or the reader's own).
	Readable bool
}

// WithheldReceipt is a receipt that wasn't compared, because the gateway redacts the entries of its call, or of its
// connection's polls. All but Label and Owner is the broker's signed receipt.
type WithheldReceipt struct {
	Grant string `json:"grant"`          // hex; a poll's poll id
	Call  string `json:"call,omitempty"` // empty for a poll
	// Op and Connection are empty for a receipt of version 1, which names neither; Source is a poll's.
	Op         string `json:"op,omitempty"`
	Connection string `json:"connection,omitempty"`
	Source     string `json:"source,omitempty"`
	// Label and Owner are what the gateway says of the connection; empty when the reader can't see it.
	Label string `json:"label,omitempty"`
	Owner string `json:"owner,omitempty"`
}

// redactedEntries are what the log's redacted entries say they are about: the connections of each call's entries that
// can record an execution, and the connections of watch entries (which name no poll).
type redactedEntries struct {
	calls   map[string][]string
	watched map[string]bool
}

func newRedactedEntries() redactedEntries {
	return redactedEntries{calls: map[string][]string{}, watched: map[string]bool{}}
}

func (h redactedEntries) add(r tlog.Record) {
	con := tlog.EntryField(r.Entry, "connection")
	if _, _, ok := tlog.WatchEvent(r.Entry); ok {
		if con != "" {
			h.watched[con] = true
		}
		return
	}
	// Any other entry that names the call, such as its approval's, doesn't account for the execution.
	if call := tlog.EntryField(r.Entry, "call"); call != "" && tlog.RecordsExecutions(r.Kind) {
		h.calls[call] = append(h.calls[call], con)
	}
}

// holds reports whether a redacted entry can be the one of r: of its call and, when the receipt names one, on its
// connection.
func (h redactedEntries) holds(r tlog.BrokerReceipt) bool {
	cons, ok := h.calls[r.Call]
	return ok && (r.Con == "" || slices.Contains(cons, r.Con))
}

// judgeWithheld names the connections of the withheld receipts, and adds a finding for each on a connection the
// reader may see the entries of.
func judgeWithheld(ctx context.Context, res *ReconcileResult, connections func(context.Context) (map[string]Connection, error)) {
	res.Withheld = len(res.WithheldReceipts)
	if res.Withheld == 0 {
		return
	}
	var known map[string]Connection
	if connections != nil {
		var err error
		if known, err = connections(ctx); err != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("the connections could not be listed (%v), so whether a withheld receipt is on a shared connection or your own was not checked", err))
		}
	}
	for i := range res.WithheldReceipts {
		w := &res.WithheldReceipts[i]
		c := known[w.Connection]
		w.Label, w.Owner = c.Label, c.Owner
		if c.Readable {
			res.Findings = append(res.Findings, tlog.Finding{Kind: tlog.FindingRedactedNotPersonal, Grant: w.Grant, Source: w.Source})
		}
	}
	res.Notes = append(res.Notes, fmt.Sprintf("%d receipt(s) belong to calls or polls whose entries the gateway redacts for you and were not compared (withheld_receipts); by the broker's receipts they are on: %s",
		res.Withheld, strings.Join(withheldConnections(res.WithheldReceipts), ", ")))
}

// withheldConnections are the connections of ws, each once, with the label and owner the gateway gives.
func withheldConnections(ws []WithheldReceipt) []string {
	var out []string
	for _, w := range ws {
		s := cmp.Or(w.Connection, "a connection the receipt doesn't name (version 1)")
		switch {
		case w.Label != "" && w.Owner != "":
			s += fmt.Sprintf(" (%s, owner %s)", w.Label, w.Owner)
		case w.Label != "":
			s += " (" + w.Label + ")"
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}
