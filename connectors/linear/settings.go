package linear

import "viakelso.com/kelso/connectors/kit"

// Sizing setting (connection config, 1.8.0; 09 Connection settings): max_items, the most labels one labels update
// adds and the most it removes. A count from 1 up (kit.CountPattern) with a plain default, the manifest's default
// too; there is no upper bound, the owner chooses.
const (
	cfgMaxItems     = "max_items"
	defaultMaxItems = 20
)

// checkItems refuses a list of more than the connection's max_items (kit.CheckCount).
func checkItems(ctx kit.Ctx, field string, n int) error {
	return kit.CheckCount(ctx.Connection(), cfgMaxItems, defaultMaxItems, field, n)
}
