package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

// `kelso-gateway admin audit-export` writes the workspace's audit log in the export format of pkg/tlog (12 Export):
// every entry from --from up to the latest checkpoint, each checkpoint after the entry it covers. It is what
// `kelso audit verify-approval --export FILE` verifies offline, the one way to verify a decision confirmed through
// the upstream provider (ADR-0027). The serving gateway signs checkpoints on its schedule; entries after the latest
// one are left out, so an approval decided a moment ago may need a later export.
func cmdAuditExport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin audit-export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	out := fs.String("out", "", "the file to write (0600, never overwritten); - writes to standard output")
	from := fs.Uint64("from", 0, "the first sequence number to export (default the first entry); the export then starts at that entry's chain and frontier")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || fs.NArg() > 0 {
		return errors.New("admin audit-export needs --out FILE (or --out - for standard output)")
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	w, report := stdout, stderr
	var f *os.File
	if *out != "-" {
		f, err = os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		w, report = f, stdout
	}
	last, err := h.alog.Export(ctx, h.cfg.Workspace, w, *from)
	if f != nil {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			if os.Remove(*out) != nil {
				return fmt.Errorf("%w (remove the incomplete %s)", err, *out)
			}
			return err
		}
	}
	if err != nil {
		return err
	}
	if last == 0 {
		fmt.Fprintf(report, "No checkpoint covers an entry from %d yet: the export is empty. The gateway signs one within its checkpoint interval.\n", max(*from, 1))
		return nil
	}
	fmt.Fprintf(report, "Exported the audit log through entry %d, the latest checkpoint. Verify an approval with: kelso audit verify-approval apr_… --export FILE\n", last)
	return nil
}
