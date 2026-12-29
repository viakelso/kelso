package mattermost

// Sizing setting (connection config, 1.11.0; 09 Connection settings): max_items, the most ids one
// mattermost.user.list names (its users are read in one request). A count from 1 up (kit.CountPattern) with a plain default, the
// manifest's default too; there is no upper bound, the owner chooses, and the request size bounds the body.
const (
	cfgMaxItems     = "max_items"
	defaultMaxItems = 100
)
