package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// Log exports (12 Broker receipt log, Reconciliation): `receipts export` and `state log --export` write the
// receipt log or the change log as a signed log-export (api/cddl/receipt.cddl) that anyone can verify offline with
// the broker id alone: it carries the broker identity key, whose broker id the reader compares with the one it
// knows (`kelso audit reconcile --broker brk_… --receipts FILE`).

type logExportArgs struct {
	From uint64 `json:"from,omitempty"`
	// Since keeps only entries appended at or after this time (ms); 0 keeps all.
	Since uint64 `json:"since,omitempty"`
}

type logExportJSON struct {
	Broker  string `json:"broker"`
	From    uint64 `json:"from"`
	Entries int    `json:"entries"`
	Export  []byte `json:"export"` // dCBOR log-export
}

func receiptsExport(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	return exportLog(ctx, a, raw, a.rl.Export, func(b []byte) (uint64, error) {
		e, err := brokerlog.DecodeReceiptEntry(b)
		return e.At, err
	})
}

func stateExport(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	return exportLog(ctx, a, raw, a.state.ExportChangeLog, func(b []byte) (uint64, error) {
		var e brokerlocal.ChangeLogEntry
		err := dcbor.Unmarshal(b, &e)
		return e.At, err
	})
}

// exportLog exports a log from in.From on and, with in.Since, drops the leading entries appended before it (the
// export stays a contiguous chain ending at its signed head; its from is then its first entry). The last entry is
// always kept so the head checkpoint has an entry to name.
func exportLog(ctx context.Context, a *app, raw json.RawMessage, export func(context.Context, uint64) (store.ChainExport, error),
	at func([]byte) (uint64, error)) (any, error) {
	var in logExportArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	ex, err := export(ctx, in.From)
	if err != nil {
		return nil, err
	}
	if in.Since > 0 {
		drop := 0
		for drop < len(ex.Entries)-1 {
			t, err := at(ex.Entries[drop])
			if err != nil {
				return nil, err
			}
			if t >= in.Since {
				break
			}
			drop++
		}
		if drop > 0 {
			ex.Entries = ex.Entries[drop:]
			first, err := entrySeq(ex.Entries[0])
			if err != nil {
				return nil, err
			}
			ex.From = first
		}
	}
	ex.Pub = a.id.Public()
	b, err := dcbor.Marshal(ex)
	if err != nil {
		return nil, err
	}
	return logExportJSON{Broker: a.cfg.BrokerID, From: ex.From, Entries: len(ex.Entries), Export: b}, nil
}

// entrySeq reads the seq of an encoded log entry (receipt or change log: both start with it).
func entrySeq(b []byte) (uint64, error) {
	if e, err := brokerlog.DecodeReceiptEntry(b); err == nil {
		return e.Seq, nil
	}
	var c brokerlocal.ChangeLogEntry
	if err := dcbor.Unmarshal(b, &c); err != nil {
		return 0, errors.New("export: an entry does not decode")
	}
	return c.Seq, nil
}

// writeExport runs an export command and writes the export to out ("-" for stdout; a file must not exist yet). A
// summary goes to stdout unless the export itself does.
func (e *env) writeExport(ctx context.Context, dir, cmd string, args logExportArgs, out string) error {
	if out == "" {
		return usagef("%s: --out FILE is required ('-' for stdout)", cmd)
	}
	resp, err := execute(ctx, dir, e.opts, cmd, args)
	if err == nil && !resp.OK {
		err = refusedError(resp)
	}
	if err != nil {
		return err
	}
	var res logExportJSON
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		return fmt.Errorf("export: %w", err)
	}
	w := e.stdout
	preOpened := e.exportOut != nil && out == e.exportOutPath
	switch {
	case out == "-":
	case preOpened:
		w = e.exportOut
	default:
		f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator names the file
		if err != nil {
			return fmt.Errorf("export: %w (the file must not exist)", err)
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	if _, err := w.Write(res.Export); err != nil {
		return err
	}
	if preOpened {
		// Root's pre-opened file: done with it, and an error closing it fails the export (discardExportOut).
		if err := e.exportOut.Close(); err != nil {
			return err
		}
		e.exportOut = nil
	}
	if out == "-" {
		return nil
	}
	s, _ := json.MarshalIndent(map[string]any{"broker": res.Broker, "from": res.From, "entries": res.Entries, "file": out}, "", "  ")
	_, _ = fmt.Fprintln(e.stdout, string(s))
	return nil
}

// sinceMs converts a --since value (a duration back from now, or an RFC 3339 time) to ms; "" is 0.
func sinceMs(s string, now time.Time) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return uint64(now.Add(-d).UnixMilli()), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil && t.Unix() > 0 {
		return uint64(t.UnixMilli()), nil
	}
	return 0, usagef("--since takes a duration (24h) or an RFC 3339 time")
}

// exportFlagValues are an export command's flags: receipts export --out, state log --export, and their --from
// and --since.
type exportFlagValues struct {
	out, since string
	from       uint64
}

// exportFlags defines the flags of "receipts export" or "state log" on fs: the command itself and exportOutArg parse
// the same flags the same way, so root opens the file the command will write, or none.
func exportFlags(name string, fs *flag.FlagSet) *exportFlagValues {
	v := &exportFlagValues{}
	switch name {
	case "receipts export":
		fs.StringVar(&v.out, "out", "", "the export file ('-' for stdout); it must not exist")
		fs.Uint64Var(&v.from, "from", 0, "first sequence number (the running broker builds the export in memory: on a small host, export a long log in parts)")
		fs.StringVar(&v.since, "since", "", "only receipts since this duration ago (24h) or RFC 3339 time")
	case "state log":
		fs.Uint64Var(&v.from, "from", 0, "first sequence number")
		fs.StringVar(&v.out, "export", "", "write a signed, offline-verifiable export of the change log to this file ('-' for stdout)")
		fs.StringVar(&v.since, "since", "", "with --export: only entries since this duration ago (24h) or RFC 3339 time")
	}
	return v
}

// exportOutArg is the file an export command writes (receipts export --out, state log --export), or "" when there
// is none or the command line wouldn't parse (the command then fails on its usage before touching any file).
func exportOutArg(args []string) string {
	if len(args) < 2 {
		return ""
	}
	name := args[0] + " " + args[1]
	if name != "receipts export" && name != "state log" {
		return ""
	}
	fs := flag.NewFlagSet("kelso-broker "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	v := exportFlags(name, fs)
	if _, err := parse(fs, args[2:], false); err != nil {
		return ""
	}
	if _, err := sinceMs(v.since, time.Now()); err != nil {
		return ""
	}
	return v.out
}

// openExportOut creates an export command's file (0600, it must not exist) as the invoking user, before root acts
// as the broker's user: an operator's `kelso-broker receipts export --out receipts.cbor` writes to root's own
// directory, where the broker's user can't create files.
func (e *env) openExportOut(args []string) error {
	out := exportOutArg(args)
	if out == "" || out == "-" {
		return nil
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the operator names the file
	if err != nil {
		return fmt.Errorf("export: %w (the file must not exist)", err)
	}
	e.exportOut, e.exportOutPath = f, out
	return nil
}

// discardExportOut is for a command that failed after root opened its export file: the file is removed, which works
// while this process may still write root's directory (it didn't become the broker's user, or failed to). Otherwise
// the error says the file is left behind, so the retry's "the file must not exist" is no surprise.
func (e *env) discardExportOut(err error) error {
	if e.exportOut == nil {
		return err
	}
	_ = e.exportOut.Close()
	e.exportOut = nil
	if rmErr := os.Remove(e.exportOutPath); rmErr == nil || errors.Is(rmErr, os.ErrNotExist) {
		return err
	}
	return fmt.Errorf("%w (%s was left behind, empty or incomplete: remove it before trying again)", err, e.exportOutPath)
}
