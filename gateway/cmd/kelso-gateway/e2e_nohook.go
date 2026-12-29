//go:build !kelso_e2e

package main

import (
	"log/slog"

	"viakelso.com/kelso/gateway/internal/audit"
)

// e2eAuditOptions does nothing in default and release builds; the end-to-end hook is in e2e_hook.go (build tag
// kelso_e2e).
func e2eAuditOptions(*audit.Config, *slog.Logger) error { return nil }
