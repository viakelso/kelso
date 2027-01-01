package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"viakelso.com/kelso/gateway/internal/browsers"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

// cmdBrowserGone lists the browsers at providers and kelso's own workers that keep a workspace from being deleted, or takes the
// operator's word that a browser is gone or a worker doesn't come back (38 Ending). Nobody of the workspace may
// be left to say so. It counts only while the workspace is being deleted.
func cmdBrowserGone(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin browser-gone", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	wsp := fs.String("workspace", "", "the workspace (wsp_…; default: the gateway's own)")
	id := fs.String("run", "", "the browser that is gone (brr_…), after a look at the provider's own page; without it the open ones are listed")
	worker := fs.String("worker", "", "the worker of kelso's own that doesn't come back (brh_…); final: its key is never let in again")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("admin browser-gone: unexpected argument %q", fs.Arg(0))
	}
	if *id != "" && *worker != "" {
		return errors.New("admin browser-gone: give --run or --worker, not both")
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	if *wsp == "" {
		*wsp = string(h.cfg.Workspace)
	}
	o := browsers.ForOperator(core.WorkspaceID(*wsp), h.db.WithWorkspace, h.alog, core.SystemClock{})
	if *id != "" {
		if err := o.SayGone(ctx, *id); err != nil {
			return err
		}
		_, err := fmt.Fprintf(stdout, "%s counts as gone, and the audit log has it as the operator's word. If the provider lists it again, it is ended.\n", safeText(*id))
		return err
	}
	if *worker != "" {
		if err := tunnelhub.OperatorGivesUpHost(ctx, core.WorkspaceID(*wsp), *worker, h.db.WithWorkspace, h.alog, core.SystemClock{}); err != nil {
			return err
		}
		_, err := fmt.Fprintf(stdout, "%s counts as gone for good, and the audit log has it as the operator's word. The data of its profiles may still be on that machine.\n", safeText(*worker))
		return err
	}
	left, err := o.Left(ctx)
	if err != nil {
		return err
	}
	workers, err := o.WorkersLeft(ctx)
	if err != nil {
		return err
	}
	if len(left) == 0 && len(workers) == 0 {
		_, err := fmt.Fprintln(stdout, "No browser of this workspace runs at a provider, and no worker has profiles of it.")
		return err
	}
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	if len(workers) > 0 {
		_, _ = fmt.Fprintln(w, "WORKER\tSTATE\tNAME\tPROFILES\tMAY HAVE A BROWSER")
		for _, h := range workers {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", h.ID, h.Status, safeText(h.Name), safeText(h.Profiles), safeText(cmp.Or(h.Open, "none")))
		}
	}
	if len(left) > 0 {
		_, _ = fmt.Fprintln(w, "RUN\tSTATE\tSINCE\tPROVIDER\tPROFILE\tBROWSER THERE")
	}
	for _, b := range left {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", b.ID, b.State, b.SentAt.UTC().Format(time.RFC3339), safeText(b.Provider),
			safeText(b.Profile), safeText(b.Browser))
	}
	return w.Flush()
}
