// Package migrations embeds the gateway's SQL migrations (goose format, forward-only). 0001_init.sql is
// the baseline, the whole schema of a fresh database; a schema change is a new file with a number above every existing
// one, applied in number order.
package migrations

import "embed"

// FS holds every migration file at its base name (0001_init.sql, …).
//
//go:embed *.sql
var FS embed.FS
