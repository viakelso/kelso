package gitlab

import "viakelso.com/kelso/connectors/kit"

// Sizing setting (connection config, 1.6.0; 09 Connection settings): max_items, the most labels or assignees one op
// names (an issue or merge request list's label filter, the labels one change adds and those it removes, the
// assignees one write sets). A count from 1 up (kit.CountPattern) with a plain default, the manifest's default too;
// there is no upper bound, the owner chooses. GitLab itself refuses more than 200 assignees.
const (
	cfgMaxItems     = "max_items"
	defaultMaxItems = 20
)

// checkItems refuses a list of more than the connection's max_items (kit.CheckCount).
func checkItems(ctx kit.Ctx, field string, n int) error {
	return kit.CheckCount(ctx.Connection(), cfgMaxItems, defaultMaxItems, field, n)
}
