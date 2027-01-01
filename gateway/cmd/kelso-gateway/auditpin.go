package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/store"
)

// cmdAuditPin says whether a workspace's audit log can still be signed, and takes the operator's decision if it can't: the log
// counts as it is, or the workspace's deletion goes on without it (11 Deletion and crypto-shredding). Both stay in the record
// with their name.
func cmdAuditPin(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin audit-pin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	id := fs.String("workspace", "", "the workspace (wsp_…; default: the gateway's own)")
	adopt := fs.Bool("adopt", false, "take the log as it is now for the true one, after verifying it by itself")
	without := fs.Bool("go-on-without", false, "let the workspace's deletion go on although nobody can verify its log afterwards")
	by := fs.String("by", "", "your name, for the record; needed to decide")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("admin audit-pin: unexpected argument %q", fs.Arg(0))
	}
	if *adopt && *without {
		return errors.New("admin audit-pin: give --adopt or --go-on-without, not both")
	}
	name := strings.TrimSpace(*by)
	if decides := *adopt || *without; decides && name == "" {
		return errors.New("admin audit-pin: say who decides, with --by NAME: it stays in the record")
	} else if !decides && name != "" {
		return errors.New("admin audit-pin: --by goes with --adopt or --go-on-without")
	}
	if len(name) > 200 || strings.ContainsFunc(name, unicode.IsControl) {
		return errors.New("admin audit-pin: --by has at most 200 bytes and no control characters")
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	wsp := h.cfg.Workspace
	if *id != "" {
		wsp = core.WorkspaceID(*id)
	}
	switch {
	case *adopt:
		return h.adoptLog(ctx, wsp, name, stdout)
	case *without:
		idn, err := identityFromEnv(ctx, h.db)
		if err != nil {
			return err
		}
		defer idn.Close()
		problem, err := removal.GoOnWithoutLog(ctx, h.cfg.Workspace, idn, h.alog, wsp, name)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "The deletion of %s goes on without a signed log (%v).\nIts record says so, with your name. The running gateway goes on by itself within minutes.\n", wsp, problem)
		return err
	}
	problem, err := h.alog.Problem(ctx, wsp)
	if err != nil {
		return err
	}
	if problem == nil {
		_, err := fmt.Fprintf(stdout, "The audit log of %s can be signed: there is nothing to decide.\n", wsp)
		return err
	}
	_, err = fmt.Fprintf(stdout, `The audit log of %[1]s can't be signed: %[2]v

If the database or the state directory came from a backup, restore both from the same time. Otherwise somebody may have
changed the log, so find out first. Then, if you can't repair it:
  --adopt --by NAME          take the log as it is now for the true one. It is verified by itself before, but what was
                             signed earlier and is missing now can't be proven any more.
  --go-on-without --by NAME  only for a workspace that is being deleted: the deletion goes on, and nobody can verify
                             its log afterwards.
`, wsp, problem)
	return err
}

// adoptLog has the log of wsp count as it is. That is said in this log, whose readers it concerns, and in the gateway's own.
func (h *host) adoptLog(ctx context.Context, wsp core.WorkspaceID, by string, stdout io.Writer) error {
	var was audit.Adoption
	if _, err := h.alog.AdoptPin(ctx, wsp, func(a audit.Adoption) error {
		was = a
		in := []core.WorkspaceID{wsp}
		if wsp != h.cfg.Workspace {
			in = append(in, h.cfg.Workspace)
		}
		for _, to := range in {
			err := h.db.WithWorkspace(ctx, to, func(q *store.Queries) error {
				return h.alog.Append(ctx, q, core.AuditEntry{Workspace: to, Kind: core.AuditAdmin, Event: audit.EventPinAdopted, Time: time.Now(), Fields: a.Fields(wsp, by)})
			})
			// Nothing is added any more to the log of a workspace that is sealed. The gateway's own has it then.
			if err != nil && (to == h.cfg.Workspace || !store.IsDeleting(err)) {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	_, err := fmt.Fprintf(stdout, "The audit log of %s, with %d entries, counts as it is (it was: %v).\nThe record has it, with your name. The running gateway signs it again by itself.\n", wsp, was.Size, was.Problem)
	return err
}
