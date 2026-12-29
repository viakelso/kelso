package jira

import "viakelso.com/kelso/connectors/kit"

// Sizing setting (connection config, 1.10.0; 09 Connection settings): max_items, the most labels one labels update
// adds and the most it removes, and the most a new issue sets. A count from 1 up (kit.CountPattern) with a plain default, the manifest's default
// too; there is no upper bound, the owner chooses.
const (
	cfgMaxItems     = "max_items"
	defaultMaxItems = 20
)

// checkLabelCounts refuses a labels update that adds or removes more labels than the connection's max_items
// (kit.CheckCount).
func checkLabelCounts(ctx kit.Ctx, in IssueLabelsUpdateIn) error {
	c := ctx.Connection()
	if err := kit.CheckCount(c, cfgMaxItems, defaultMaxItems, "add", len(in.Add)); err != nil {
		return err
	}
	return kit.CheckCount(c, cfgMaxItems, defaultMaxItems, "remove", len(in.Remove))
}
