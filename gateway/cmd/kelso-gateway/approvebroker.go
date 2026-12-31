package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// cmdApproveBroker approves one waiting broker on the host, for whoever started it there: the installer hands over the
// id and the SAS its own `kelso-broker join --register-only` printed, so nobody types the code (16 Install, step 4).
// Host access is the root of trust, as for join tokens. It approves the named broker only, in the group host join
// tokens are for, with every check of the admin page (admin.ApprovePending); it never picks a broker that waits. A broker
// approved already, with the same SAS, is no error: somebody can have approved it on the page meanwhile.
func cmdApproveBroker(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin approve-broker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	id := fs.String("broker", "", "the broker's id (brk_…), as kelso-broker join printed it on its host")
	code := fs.String("sas", "", "the SAS it printed there")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" || *code == "" || fs.NArg() > 0 {
		return errors.New("admin approve-broker needs --broker and --sas, both as kelso-broker join printed them on the broker's host")
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	by, now := core.PrincipalID(h.cfg.Owner), time.Now()
	already := false
	err = h.db.WithWorkspace(ctx, h.cfg.Workspace, func(q *store.Queries) error {
		var err error
		if already, err = admin.ApprovedWith(ctx, q, h.cfg.Workspace, *id, *code, defaultBrokerGroup); err != nil || already {
			return err
		}
		b, err := admin.ApprovePending(ctx, q, h.cfg.Workspace, *id, *code, defaultBrokerGroup, by, now)
		if err != nil {
			return err
		}
		return h.alog.Append(ctx, q, core.AuditEntry{Workspace: h.cfg.Workspace, Kind: core.AuditAdmin, Event: "broker.approved",
			Time: now, Fields: map[string]any{"actor": string(by), "broker": b.ID, "broker_group": b.GroupID, "via": "host"}})
	})
	if err != nil {
		return fmt.Errorf("broker %s isn't approved: %w", *id, err)
	}
	if already {
		_, err = fmt.Fprintf(stdout, "Broker %s was approved already.\n", *id)
		return err
	}
	_, err = fmt.Fprintf(stdout, "Approved broker %s in group %s.\n", *id, defaultBrokerGroup)
	return err
}
