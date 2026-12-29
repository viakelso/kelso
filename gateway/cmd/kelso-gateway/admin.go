package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/termout"
)

// cmdEnrolCode is the self-hosted recovery path (29 Recovery, 05 Human authentication): it prints a single-use
// 10-minute enrol code for an account, named by its member's handle or an e-mail address, whose holder lost their
// passkeys or missed the code init printed. The code registers a new account passkey; an account that had passkeys
// loses them and its sessions (account.recovered in every workspace it is a member of). Host access is the root of
// trust; the code's creation is an audit entry, and earlier codes of the member are retired. It names the account
// first and, when spending the code removes passkeys or ends sessions, says how many and asks before issuing it
// (--yes answers for scripts; without a terminal and without --yes it refuses).
func cmdEnrolCode(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin enrol-code", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	account := fs.String("account", "", "the account: its member's handle or an e-mail address (default: the owner init bootstrapped)")
	asJSON := fs.Bool("json", false, "print the code as one line of JSON for scripts")
	yes := fs.Bool("yes", false, "issue the code without asking, even when spending it removes the account's passkeys and sessions")
	check := fs.Bool("check", false, "issue nothing: say whether the account has a way in (a passkey or a link at the identity provider); fails when it has none")
	if err := fs.Parse(args); err != nil {
		return err
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	cfg, db := h.cfg, h.db
	idn, err := identityFromEnv(ctx, db)
	if err != nil {
		return err
	}
	defer idn.Close()
	an, err := authn.New(authn.Config{Workspace: cfg.Workspace, Store: db, Identity: idn, Audit: h.alog, Keys: h.km, AllowUnboundSessions: true})
	if err != nil {
		return err
	}
	user := cfg.Owner
	if *account != "" {
		if user, err = an.ResolveAccount(ctx, *account); err != nil {
			return fmt.Errorf("account %q: %w", *account, err)
		}
	}
	target, err := an.RecoveryTarget(ctx, user)
	if err != nil {
		return err
	}
	if *check {
		return checkWayIn(ctx, h, target, stdout)
	}
	// With --json, stdout is the one JSON line: the account and the question go to stderr.
	info := stdout
	if *asJSON {
		info = stderr
	}
	if err := confirmRecovery(target, *yes, isTerminal(stdin), stdin, info); err != nil {
		return err
	}
	code, exp, err := an.NewEnrolCode(ctx, user)
	if err != nil {
		return err
	}
	u := strings.TrimSuffix(cfg.Origin, "/") + "/enrol"
	if *asJSON {
		return printJSON(stdout, map[string]string{"enrol_url": u, "enrol_code": code, "enrol_expires_at": exp.UTC().Format(time.RFC3339),
			"account": target.Account, "user": string(target.User), "handle": target.Handle})
	}
	p := termout.New(stdout)
	p.Section("Enrol a passkey")
	p.Copy("Open:", u)
	p.Copy("Enrol code (single use, valid until "+exp.UTC().Format("15:04 MST")+"):", code)
	return p.Err()
}

// confirmRecovery names the account an enrol code is for and, when spending the code removes passkeys and ends web
// sessions (in every workspace the account is a member of), says how many and asks for "yes" on a terminal; without
// one, only --yes issues the code.
func confirmRecovery(t authn.RecoveryTarget, yes, interactive bool, stdin io.Reader, out io.Writer) error {
	if t.Name != "" {
		fmt.Fprintf(out, "Enrol code for %s (@%s, account %s)\n", safeText(t.Name), safeText(t.Handle), t.Account)
	} else {
		fmt.Fprintf(out, "Enrol code for @%s (account %s)\n", safeText(t.Handle), t.Account)
	}
	if t.Passkeys == 0 { // a first enrolment: nothing is removed or ended
		return nil
	}
	fmt.Fprintf(out, "Spending it removes %s and ends %s of this account, in %s.\n",
		plural(t.Passkeys, "passkey"), plural(t.Sessions, "web session"), plural(int64(t.Workspaces), "workspace"))
	if yes {
		return nil
	}
	if !interactive {
		return errors.New("enrol-code: this recovery removes the account's passkeys and sessions; pass --yes to issue the code")
	}
	fmt.Fprint(out, "Type yes to issue the code: ")
	sc := bufio.NewScanner(io.LimitReader(stdin, 4096))
	if sc.Scan() && strings.TrimSpace(sc.Text()) == "yes" {
		return nil
	}
	fmt.Fprintln(out)
	return errors.New("enrol-code: not confirmed; no code issued")
}

// plural writes n and noun, with an s unless n is 1.
func plural(n int64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// errNoWayIn is admin enrol-code --check's answer for an account with neither a passkey nor a link.
var errNoWayIn = errors.New("enrol-code --check: the account has no way in yet (no passkey, no link at the identity provider)")

// checkWayIn says whether target's account has a way in: a passkey, or a link at the workspace's identity provider.
// The installer asks it before telling the operator what is left to do in the browser.
func checkWayIn(ctx context.Context, h *host, target authn.RecoveryTarget, out io.Writer) error {
	var links int
	err := h.db.WithWorkspace(ctx, h.cfg.Workspace, func(q *store.Queries) error {
		rows, err := q.UpstreamLinksForUser(ctx, string(h.cfg.Workspace), string(target.User))
		links = len(rows)
		return err
	})
	if err != nil {
		return err
	}
	if target.Passkeys == 0 && links == 0 {
		return errNoWayIn
	}
	_, err = fmt.Fprintf(out, "%s has a way in: %s, %s.\n", safeText(target.Handle), plural(target.Passkeys, "passkey"), plural(int64(links), "link"))
	return err
}
