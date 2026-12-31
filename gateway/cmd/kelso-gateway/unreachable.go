package main

import (
	"context"
	"flag"
	"io"
	"time"

	"viakelso.com/kelso/gateway/internal/accounts"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/termout"
)

const unreachableListed = 500

// waitingAccount is an account that nobody seems to reach, with the earliest time it is removed: a gateway that is off makes it later.
type waitingAccount struct {
	store.Unreachable
	NotBefore time.Time `json:"removed_not_before"`
}

// `kelso-gateway admin unreachable-accounts` (29 Accounts nobody can reach): how many accounts may be removed, which, and
// when. They are candidates: the workspaces are asked only before a removal.
func cmdUnreachableAccounts(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin unreachable-accounts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	asJSON := fs.Bool("json", false, "print the accounts as JSON")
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
	found, total, err := idn.ListUnreachable(ctx, unreachableListed)
	if err != nil {
		return err
	}
	list := make([]waitingAccount, len(found))
	for n, a := range found {
		list[n] = waitingAccount{Unreachable: a, NotBefore: time.Now().Add(max(0, accounts.Wait-a.Waited)).UTC().Truncate(time.Second)}
	}
	if *asJSON {
		return printJSON(stdout, map[string]any{"accounts": list, "total": total})
	}
	return printUnreachable(stdout, list, total)
}

// printUnreachable lists the accounts, the next to go first, and how many more there are.
func printUnreachable(w io.Writer, list []waitingAccount, total int64) error {
	p := termout.New(w)
	p.Section("Accounts that may be removed")
	if len(list) == 0 {
		p.Line("None.")
		return p.Err()
	}
	p.Line("%d candidates, the first removed not before %s", total, list[0].NotBefore.Format(time.RFC3339))
	for _, a := range list {
		last := "never signed in"
		if a.LastSignIn != nil {
			last = "last sign-in " + a.LastSignIn.UTC().Format(time.RFC3339)
		}
		p.Line("%s  not before %s  unreachable since %s  %s", a.Account, a.NotBefore.Format(time.RFC3339), a.Since.UTC().Format(time.RFC3339), last)
	}
	if more := total - int64(len(list)); more > 0 {
		p.Line("… and %d more", more)
	}
	p.Note("As far as the list of memberships says, they belong to no workspace, and they have no passkey and no web session left. Before one is removed every workspace is asked, and a member stays, whatever becomes of the workspace's sign-in provider (docs/design/29-workspaces-and-teams.md, Accounts nobody can reach).")
	return p.Err()
}
