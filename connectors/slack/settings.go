package slack

// Sizing setting (connection config, 1.21.0; 09 Connection settings): max_items, the most users
// slack.reaction.list lists per reaction (count always says how many reacted). A count from 1 up (kit.CountPattern)
// with a plain default, the manifest's default too; there is no upper bound, the owner chooses.
const (
	cfgMaxItems     = "max_items"
	defaultMaxItems = 50
)
