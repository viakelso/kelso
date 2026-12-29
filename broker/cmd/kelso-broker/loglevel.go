package main

import (
	"log/slog"
	"strings"
)

// logLevel parses KELSO_BROKER_LOG_LEVEL: debug, info (the default, also for ""), warn or error. At debug the
// broker logs every watch poll, the empty ones too (16 Operations, broker logs). It lives outside
// main.go because the host grammar test reads the case labels there as commands.
func logLevel(v string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, usagef("KELSO_BROKER_LOG_LEVEL is debug, info, warn or error")
}
