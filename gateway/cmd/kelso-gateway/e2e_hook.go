//go:build kelso_e2e

package main

import (
	"fmt"
	"log/slog"
	"os"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

// e2eCheckpointEnv names the variable of the end-to-end hook. This file is compiled only with the kelso_e2e build
// tag (conformance/testkit/stack builds the gateway with it); release and default builds don't contain it, which
// conformance/e2e checks on the default binary (TestReleaseBinariesHaveNoE2EHooks).
const e2eCheckpointEnv = "KELSO_E2E_AUDIT_CHECKPOINT_INTERVAL"

// The bounds of the hook's checkpoint interval: at most the default (the hook only shortens it), at least a second
// (the verifier's schedule grace is twice the interval).
const (
	e2eCheckpointMin = time.Second
	e2eCheckpointMax = audit.DefaultCheckpointInterval
)

// e2eAuditOptions shortens the audit log's checkpoint interval to KELSO_E2E_AUDIT_CHECKPOINT_INTERVAL (a Go
// duration, 1s to 60s). The end-to-end tests reconcile a broker's receipts against the log, which compares only
// what a checkpoint covers: with the default 60 s each reconciliation waits up to a minute for the next checkpoint.
// Everything else about the log, the schedule's CheckpointEvery included, stays as released.
func e2eAuditOptions(c *audit.Config, log *slog.Logger) error {
	raw := os.Getenv(e2eCheckpointEnv)
	if raw == "" {
		return nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < e2eCheckpointMin || d > e2eCheckpointMax {
		return fmt.Errorf("%s: want a duration from %s to %s, got %q", e2eCheckpointEnv, e2eCheckpointMin,
			e2eCheckpointMax, raw)
	}
	log.Warn("end-to-end test build: the audit log checkpoints every "+d.String()+" ("+e2eCheckpointEnv+
		"); never run this binary in production", "checkpoint_interval", d.String())
	c.CheckpointInterval = d
	return nil
}

// e2eCertLifeEnv names the variable that shortens the brokers' certificates.
const e2eCertLifeEnv = "KELSO_E2E_BROKER_CERT_LIFE"

// e2eHubOptions gives the brokers' certificates the life KELSO_E2E_BROKER_CERT_LIFE (a Go duration, 1s to 24h), so that a
// test can wait until one has expired. The broker's process has only the real clock.
func e2eHubOptions(c *tunnelhub.Config, log *slog.Logger) error {
	raw := os.Getenv(e2eCertLifeEnv)
	if raw == "" {
		return nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < time.Second || d > tunnelhub.CertLife {
		return fmt.Errorf("%s: want a duration from 1s to %s, got %q", e2eCertLifeEnv, tunnelhub.CertLife, raw)
	}
	log.Warn("end-to-end test build: broker certificates live "+d.String()+" ("+e2eCertLifeEnv+
		"); never run this binary in production", "cert_life", d.String())
	c.CertLife = d
	return nil
}
