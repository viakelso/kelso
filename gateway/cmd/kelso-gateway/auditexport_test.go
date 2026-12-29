package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/tlog"
)

// admin audit-export writes the log up to its latest checkpoint in the export format the open verifier reads
// (what `kelso audit verify-approval --export` takes), to a new 0600 file or standard output, and never overwrites.
func TestAdminAuditExport(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	initJSON(t, "--origin", "https://gw.test")
	out := filepath.Join(t.TempDir(), "audit.jsonl")

	// Before the first checkpoint: an empty export, said so.
	h, err := openHost(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.alog.Sequence(ctx, h.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if err := run(ctx, []string{"admin", "audit-export", "--out", "-"}, &stdout, io.Discard); err != nil || stdout.Len() != 0 {
		t.Fatalf("export before a checkpoint: %q %v", stdout.String(), err)
	}

	if _, err := h.alog.CheckpointNow(ctx, h.cfg.Workspace); err != nil {
		t.Fatal(err)
	}
	ks, err := h.alog.LogKeys(ctx, h.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	opts := tlog.VerifierOptions{Origin: h.alog.Origin(h.cfg.Workspace), Keys: ks, Workspace: string(h.cfg.Workspace)}
	h.close()

	msg := cli(t, "admin", "audit-export", "--out", out)
	if !strings.Contains(msg, "Exported the audit log through entry") {
		t.Fatalf("report: %q", msg)
	}
	fi, err := os.Stat(out)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("export file: %v %v", fi, err)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := tlog.VerifyExport(f, opts)
	_ = f.Close()
	if err != nil || !rep.OK() || rep.Entries == 0 || rep.Checkpoints != 1 {
		t.Fatalf("the export verifies: %+v %v", rep, err)
	}

	// Standard output carries the same export; the report goes to standard error.
	stdout.Reset()
	var stderr bytes.Buffer
	if err := run(ctx, []string{"admin", "audit-export", "--out", "-"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if want, _ := os.ReadFile(out); !bytes.Equal(stdout.Bytes(), want) || !strings.Contains(stderr.String(), "Exported") {
		t.Fatalf("stdout export differs from the file, or the report went to stdout: %q", stderr.String())
	}

	// An existing file is never overwritten; --out is required.
	if err := run(ctx, []string{"admin", "audit-export", "--out", out}, io.Discard, io.Discard); err == nil {
		t.Fatal("overwrote an existing export")
	}
	if err := run(ctx, []string{"admin", "audit-export"}, io.Discard, io.Discard); err == nil {
		t.Fatal("no --out")
	}
}
