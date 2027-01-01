//go:build !kelso_e2e

package main

import (
	"log/slog"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

// e2eAuditOptions and e2eHubOptions do nothing in default and release builds; the end-to-end hooks are in e2e_hook.go
// (build tag kelso_e2e).
func e2eAuditOptions(*audit.Config, *slog.Logger) error { return nil }

func e2eHubOptions(*tunnelhub.Config, *slog.Logger) error { return nil }

func e2eJobOptions([]jobs.Job, *slog.Logger) error { return nil }
