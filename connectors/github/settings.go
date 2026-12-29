package github

import "viakelso.com/kelso/connectors/kit"

// Sizing setting (connection config, 1.8.0; 09 Connection settings): max_items, the most labels one op names (an
// issue list's label filter, a new issue's labels, the labels one add sets). A count from 1 up (kit.CountPattern)
// with a plain default, the manifest's default too; there is no upper bound, the owner chooses. The assignees of one
// write stay at GitHub's own 10 (input schemas).
const (
	cfgMaxItems     = "max_items"
	defaultMaxItems = 20
)

// checkItems refuses a list of more than the connection's max_items (kit.CheckCount).
func checkItems(ctx kit.Ctx, field string, n int) error {
	return kit.CheckCount(ctx.Connection(), cfgMaxItems, defaultMaxItems, field, n)
}
