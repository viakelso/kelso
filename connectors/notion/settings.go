package notion

// Sizing setting (connection config, 1.8.0; 09 Connection settings): max_items, the most blocks one
// notion.block.append sends. A count from 1 up (kit.CountPattern) with a plain default, the manifest's default too,
// and no upper bound of its own: Notion takes at most 100 blocks in one request, which the input schema keeps.
const (
	cfgMaxItems     = "max_items"
	defaultMaxItems = 50
)
