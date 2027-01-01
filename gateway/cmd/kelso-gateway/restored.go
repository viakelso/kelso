package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
)

func cmdRestored(ctx context.Context, args []string, now func() time.Time, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin restored", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory; stop every gateway before restoring and running this command")
	earlier := fs.Bool("earlier-time-was-wrong", false, "allow an earlier cutoff only if the recorded time was wrong; previously refused signatures may work after apps start")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("admin restored: no positional arguments")
	}
	dsn, err := secretEnv("KELSO_MIGRATE_DATABASE_URL")
	if err != nil {
		return err
	}
	if dsn == "" {
		return errors.New("admin restored needs KELSO_MIGRATE_DATABASE_URL or KELSO_MIGRATE_DATABASE_URL_FILE (the owner's role)")
	}
	workspaceDSN, err := secretEnv("KELSO_DATABASE_URL")
	if err != nil {
		return err
	}
	if workspaceDSN == "" {
		return errors.New("admin restored needs KELSO_DATABASE_URL or KELSO_DATABASE_URL_FILE (the kelso_app role)")
	}
	identityDSN, err := secretEnv("KELSO_IDENTITY_DATABASE_URL")
	if err != nil {
		return err
	}
	if identityDSN == "" {
		return errors.New(identityDSNHelp)
	}
	if err := dropToOwner(*dir, stderr); err != nil {
		return err
	}
	cfg, ok, err := (state{dir: *dir}).loadConfig()
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("admin restored: no gateway state; use the installation's state directory")
	}
	opts, err := dbOptions()
	if err != nil {
		return err
	}
	st, idn, err := openPools(ctx, workspaceDSN, identityDSN)
	if err != nil {
		return err
	}
	defer st.Close()
	defer idn.Close()
	if err := checkInstance(ctx, idn, cfg); err != nil {
		return err
	}
	endSessions := func(ctx context.Context, workspaces []ids.WorkspaceID) error {
		count, err := managed.EndConnectSessionsForRestore(ctx, st, workspaces)
		if err != nil {
			return fmt.Errorf("admin restored: ended %d open connect sessions before cleanup failed: %w", count, err)
		}
		_, err = fmt.Fprintf(stdout, "Open connect sessions ended: %d; cleanup committed before the managed reset.\n", count)
		return err
	}
	out, err := store.RestoreManagedDSN(ctx, dsn, opts, cfg.Workspace, now, *earlier, endSessions)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Managed restore complete: history %s, cutoff %s; %d token families revoked, %d approvals ended, %d managing apps stopped.\nReview each app's keys, ceiling and stops before starting it; products must reconcile before serving customers.\n",
		out.History, out.At.Format(time.RFC3339Nano), out.Families, out.Approvals, out.Apps)
	return err
}
