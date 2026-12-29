package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/user"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/pkg/termout"
)

// `kelso-gateway admin audit-outbox` (16 Operations, Audit outbox): the identity side's audit entries not yet in
// their workspace's log, with how often their delivery failed and why; --deliver tries them now, --drop removes
// one that can never be delivered (its drop is audited as audit_outbox.dropped).
func cmdAuditOutbox(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin audit-outbox", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	asJSON := fs.Bool("json", false, "print the entries as JSON")
	deliver := fs.Bool("deliver", false, "deliver the pending entries now, then list what is left")
	drop := fs.String("drop", "", "remove the pending entry with this id: it never reaches its workspace's log")
	yes := fs.Bool("yes", false, "with --drop, don't ask")
	if err := fs.Parse(args); err != nil {
		return err
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	idn, err := identityFromEnv(ctx, h.db)
	if err != nil {
		return err
	}
	defer idn.Close()
	an, err := authn.New(authn.Config{Workspace: h.cfg.Workspace, Store: h.db, Identity: idn, Audit: h.alog, Keys: h.km,
		AllowUnboundSessions: true})
	if err != nil {
		return err
	}
	if *drop != "" {
		return dropOutbox(ctx, an, *drop, *yes, isTerminal(stdin), stdin, stdout)
	}
	if *deliver {
		// Failures are listed below, with their last error.
		_ = an.DeliverAudit(ctx)
	}
	entries, total, err := an.PendingOutbox(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(stdout, map[string]any{"entries": entries, "total": total})
	}
	return printOutbox(stdout, entries, total)
}

// printOutbox lists pending entries, oldest first, and how many more wait past them.
func printOutbox(w io.Writer, entries []authn.OutboxEntry, total int64) error {
	p := termout.New(w)
	p.Section("Audit outbox")
	if len(entries) == 0 {
		p.Line("Every entry is in its workspace's log.")
		return p.Err()
	}
	for _, e := range entries {
		state := "pending"
		if e.Stuck {
			state = "STUCK"
		}
		p.Line("%d  %s  %s  %s  attempts %d  since %s", e.ID, state, e.Workspace, safeText(e.Event), e.Attempts,
			e.CreatedAt.UTC().Format(time.RFC3339))
		if e.LastError != "" {
			p.Line("    last error: %s", safeText(e.LastError))
		}
	}
	if more := total - int64(len(entries)); more > 0 {
		p.Line("… and %d more", more)
	}
	p.Note("A stuck entry can't reach its workspace's log. Fix the cause and run --deliver, or remove an entry that can never be delivered with --drop ID (docs/design/16-operations.md, Audit outbox).")
	return p.Err()
}

// dropOutbox removes one pending entry after saying what it is and, on a terminal, asking.
func dropOutbox(ctx context.Context, an *authn.Service, arg string, yes, interactive bool, stdin io.Reader, out io.Writer) error {
	id, err := strconv.ParseInt(arg, 10, 64)
	if err != nil || id <= 0 {
		return fmt.Errorf("audit-outbox: --drop takes an entry id, got %q", arg)
	}
	entries, _, err := an.PendingOutbox(ctx)
	if err != nil {
		return err
	}
	var target *authn.OutboxEntry
	for i := range entries {
		if entries[i].ID == id {
			target = &entries[i]
		}
	}
	if target == nil {
		fmt.Fprintf(out, "Entry %d isn't among the oldest pending entries listed; dropping it if it is pending.\n", id)
	} else {
		fmt.Fprintf(out, "Entry %d: %s for %s, %d failed deliveries.\n", id, safeText(target.Event), target.Workspace, target.Attempts)
		if target.Event == authn.EventPasskeyRegistered {
			fmt.Fprintln(out, "Dropping it lets the passkey be used without its registration in the log: approvals it decides can't be verified offline. Prefer removing that passkey.")
		}
	}
	if !yes {
		if !interactive {
			return errors.New("audit-outbox: dropping an entry loses it from the workspace's log; pass --yes")
		}
		fmt.Fprint(out, "Type yes to drop it: ")
		sc := bufio.NewScanner(io.LimitReader(stdin, 4096))
		if !sc.Scan() || strings.TrimSpace(sc.Text()) != "yes" {
			fmt.Fprintln(out)
			return errors.New("audit-outbox: not confirmed; nothing dropped")
		}
	}
	e, err := an.DropOutbox(ctx, id, dropper())
	if err != nil {
		return fmt.Errorf("audit-outbox: drop %d: %w", id, err)
	}
	fmt.Fprintf(out, "Dropped entry %d (%s for %s); recorded as %s.\n", e.ID, safeText(e.Event), e.Workspace, authn.EventOutboxDropped)
	return nil
}

// dropper names who drops an outbox entry, for its audit record: the host and the OS user running the command.
func dropper() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return "host:" + u.Username
	}
	return "host"
}
