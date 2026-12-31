package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// kelso-gateway admin apps add|list|show|disable: registered app clients from the host (ADR-0031). Host access is
// the root of trust, so these act as the bootstrapped owner without a passkey step-up and say "via": "host" in the
// audit log. A registration needs --automation, the admin's attestation, and granting agents:mint needs
// --mint-taint-floor, or an answer at the prompt when stdin is a terminal.

const appsUsage = `usage: kelso-gateway admin apps <command> [flags]

  add      register an app (--name, --redirect-uri, --jwks-file or --jwks-url, --scope, --grant, --automation, see add -h)
  list     list registered apps
  show     show one app (--app)
  disable  disable an app: every token family of it ends (--app); its watches and subscriptions are ended by a
           disable through the running gateway`

// automationHelp says what the attestation means for taint (23 Taint: who read what), shown before a registration.
const automationHelp = `automation is your attestation about the app, recorded with your name:
  interactive  no model reads content under the app's own token; people click, and its agents get their own tokens.
               Everything the app's own token reads taints a separate reader session, so writes under the app's
               own token never meet the taint of what that token read. If a model does read content under it,
               those writes are not gated by taint.
  automated    a model may read content under the app's own token: its reads taint the session it writes under,
               and its writes meet the taint gate as after any read.`

// floorHelp says what mint_taint_floor does, shown when agents:mint is granted.
const floorHelp = `mint_taint_floor is the lowest taint an agent this app mints starts at (none, base or high). An agent starts at
the highest of its parent's taint, this floor and the taint of the events and items the app names when minting it;
the floor narrows what an app that hands an agent content without naming it can leave untainted.`

// cmdApps opens the host and runs an apps subcommand.
func cmdApps(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stderr, appsUsage)
		if len(args) == 0 {
			return errors.New("admin apps: a command is required")
		}
		return nil
	}
	fs := flag.NewFlagSet("admin apps", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	_ = fs.Parse(stateDirArgs(args[1:]))
	readFile := os.ReadFile
	if args[0] == "add" {
		// add reads --jwks-file as the caller (opensFilesFirst): a root operator's file may be where only root reads
		// it. Then a root caller becomes the state's owner, before the host opens.
		if name := flagValue(args[1:], "jwks-file"); name != "" {
			b, err := os.ReadFile(name) // #nosec G304 G703 -- the operator names the file
			if err != nil {
				return fmt.Errorf("--jwks-file: %w", err)
			}
			readFile = func(n string) ([]byte, error) {
				if n != name {
					return nil, fmt.Errorf("%s was not read before dropping privileges", n)
				}
				return b, nil
			}
		}
		if err := dropToOwner(*dir, stderr); err != nil {
			return err
		}
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	reg, err := apps.New(apps.Config{Tx: h.db.WithWorkspace, Audit: h.alog, Issuer: h.cfg.Origin})
	if err != nil {
		return err
	}
	owner := core.Principal{Workspace: h.cfg.Workspace, ID: core.PrincipalID(h.cfg.Owner), Kind: ids.KindUser,
		Level: core.LevelStandard, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(h.cfg.Owner)}}}
	return runApps(apps.WithHost(ctx), reg, owner, args, stdin, isTerminal(stdin), readFile, stdout, stderr)
}

// flagValue is the value of the flag name in args (-name or --name, followed by the value or by =value), or "". A
// value after "--" is not a flag.
func flagValue(args []string, name string) string {
	for i, a := range args {
		if a == "--" {
			break
		}
		for _, f := range []string{"-" + name, "--" + name} {
			if v, ok := strings.CutPrefix(a, f+"="); ok {
				return v
			}
			if a == f && i+1 < len(args) {
				return args[i+1]
			}
		}
	}
	return ""
}

// stateDirArgs keeps only --state-dir from a subcommand's flags, so the host opens before the subcommand parses.
func stateDirArgs(args []string) []string {
	for i, a := range args {
		switch {
		case strings.HasPrefix(a, "--state-dir=") || strings.HasPrefix(a, "-state-dir="):
			return []string{a}
		case (a == "--state-dir" || a == "-state-dir") && i+1 < len(args):
			return []string{a, args[i+1]}
		}
	}
	return nil
}

func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// runApps runs a subcommand against reg as p. interactive says whether it may prompt on stdin; readFile reads the
// files the operator names.
func runApps(ctx context.Context, reg core.AppRegistry, p core.Principal, args []string, stdin io.Reader, interactive bool,
	readFile func(string) ([]byte, error), stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin apps "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.String("state-dir", "", "state directory")
	switch args[0] {
	case "add":
		return appsAdd(ctx, reg, p, fs, args[1:], stdin, interactive, readFile, stdout)
	case "list":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return appsList(ctx, reg, p, stdout)
	case "show", "disable":
		app := fs.String("app", "", "the app's id (app_…)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if ids.Check(ids.PrefixApp, *app) != nil {
			return errors.New("--app must be an app id (app_…)")
		}
		if args[0] == "disable" {
			if err := reg.Disable(ctx, p, core.AppID(*app)); err != nil {
				return err
			}
			if c, ok := reg.(interface{ CleansChains() bool }); ok && !c.CleansChains() {
				fmt.Fprintf(stdout, "disabled %s: every token family of it ended, with the agents it minted.\n"+
					"Its watches and subscriptions were NOT cleaned up: the host command has no event pipeline. Disable it\n"+
					"again through the running gateway (DELETE /v1/admin/apps/%s), which deletes them.\n", *app, *app)
				return nil
			}
			fmt.Fprintf(stdout, "disabled %s: its token families ended, and its watches and subscriptions were deleted\n", *app)
			return nil
		}
		a, err := reg.Get(ctx, p, core.AppID(*app))
		if err != nil {
			return err
		}
		printApp(stdout, a)
		return nil
	}
	fmt.Fprintln(stderr, appsUsage)
	return fmt.Errorf("admin apps: unknown command %q", args[0])
}

func appsAdd(ctx context.Context, reg core.AppRegistry, p core.Principal, fs *flag.FlagSet, args []string, stdin io.Reader,
	interactive bool, readFile func(string) ([]byte, error), stdout io.Writer) error {
	name := fs.String("name", "", "the app's name, as users see it on the consent page")
	var redirects, scopes, grants stringList
	fs.Var(&redirects, "redirect-uri", "an exact https redirect URI (repeatable)")
	jwksFile := fs.String("jwks-file", "", "a file holding the app's public JWKS")
	jwksURL := fs.String("jwks-url", "", "an https URL serving the app's public JWKS, fetched through the SSRF guard: a private, loopback or "+
		"link-local host is refused, so an app on your own network gives --jwks-file instead")
	fs.Var(&scopes, "scope", "a scope the app may ask for (repeatable): catalog:read, ops:read, ops:write, "+
		"approvals:read, approvals:wait, events:read, events:watch, agents:mint, approvals:decide and approvals:read_all (with --signed-approval-decisions)")
	fs.Var(&grants, "grant", "a grant the app may use (repeatable; default authorization_code, refresh_token and token "+
		"exchange): authorization_code, refresh_token, token-exchange")
	automation := fs.String("automation", "", "required: interactive or automated (see below)")
	floor := fs.String("mint-taint-floor", "", "with agents:mint: none, base or high")
	level := fs.String("level", string(core.LevelStandard), "the app's ceiling: standard, the only one open to apps")
	signed := fs.Bool("signed-approval-decisions", false, "the app may approve and reject held calls of the person it acts for "+
		"with a decision signed by its registered key (docs/design/35-client-approvals.md); with it, --scope approvals:decide")
	maxAge := fs.Duration("approval-max-age", 0, "how old a signed decision and its step-up may be (default 5m)")
	withoutAgent := fs.Bool("without-agent", false, "you state that no AI agent or model is behind the app, so a service that lets "+
		"agents in by another way treats it as an ordinary program; needs --automation interactive")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: kelso-gateway admin apps add [flags]")
		fs.PrintDefaults()
		fmt.Fprintln(fs.Output(), "\n"+automationHelp+"\n\n"+floorHelp)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *automation != string(core.AutomationInteractive) && *automation != string(core.AutomationAutomated) {
		fmt.Fprintln(stdout, automationHelp)
		return errors.New("--automation is required: interactive or automated")
	}
	r := core.AppRegistration{Name: *name, RedirectURIs: redirects, JWKSURL: *jwksURL, Scopes: scopes,
		Automation: core.AppAutomation(*automation), MintTaintFloor: core.Taint(*floor), Level: core.Level(*level),
		SignedApprovalDecisions: *signed, ApprovalMaxAge: *maxAge, WithoutAgent: *withoutAgent}
	for _, g := range grants {
		switch g {
		case "token-exchange":
			g = tokens.GrantTokenExchange
		}
		r.Grants = append(r.Grants, g)
	}
	if len(r.Grants) == 0 {
		r.Grants = []string{tokens.GrantAuthorizationCode, tokens.GrantRefreshToken, tokens.GrantTokenExchange}
	}
	if *jwksFile != "" {
		b, err := readFile(*jwksFile)
		if err != nil {
			return fmt.Errorf("--jwks-file: %w", err)
		}
		r.JWKS = b
	}
	fmt.Fprintln(stdout, automationHelp)
	if slices.Contains(r.Scopes, core.ScopeAgentsMint) {
		fmt.Fprintln(stdout, "\n"+floorHelp)
		if r.MintTaintFloor == "" {
			if !interactive {
				return errors.New("agents:mint is granted: --mint-taint-floor (none, base or high) is required")
			}
			t, err := promptFloor(stdin, stdout)
			if err != nil {
				return err
			}
			r.MintTaintFloor = t
		}
		fmt.Fprintf(stdout, "mint_taint_floor: %s\n", r.MintTaintFloor)
	}
	a, err := reg.Register(ctx, p, r, nil)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout)
	printApp(stdout, a)
	return nil
}

// promptFloor asks for mint_taint_floor until it gets none, base or high.
func promptFloor(stdin io.Reader, stdout io.Writer) (core.Taint, error) {
	sc := bufio.NewScanner(io.LimitReader(stdin, 4096))
	for range 3 {
		fmt.Fprint(stdout, "mint_taint_floor for the agents this app mints [none/base/high]: ")
		if !sc.Scan() {
			break
		}
		switch t := core.Taint(strings.TrimSpace(sc.Text())); t {
		case core.TaintNone, core.TaintBase, core.TaintHigh:
			return t, nil
		}
	}
	return "", errors.New("no mint_taint_floor given")
}

// printApp prints an app; the name is escaped so a terminal shows it as typed, never as control sequences.
func printApp(w io.Writer, a core.App) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "id\t%s\n", a.App)
	fmt.Fprintf(tw, "name\t%s\n", safeText(a.Name))
	fmt.Fprintf(tw, "status\t%s\n", a.Status)
	fmt.Fprintf(tw, "automation\t%s\n", a.Automation)
	fmt.Fprintf(tw, "mint_taint_floor\t%s\n", a.MintTaintFloor)
	fmt.Fprintf(tw, "signed_approval_decisions\t%t\n", a.SignedApprovalDecisions)
	fmt.Fprintf(tw, "approval_max_age\t%s\n", a.MaxAge())
	fmt.Fprintf(tw, "without_agent\t%t\n", a.WithoutAgent)
	fmt.Fprintf(tw, "scopes\t%s\n", strings.Join(a.Scopes, " "))
	fmt.Fprintf(tw, "grants\t%s\n", strings.Join(a.Grants, " "))
	fmt.Fprintf(tw, "redirect_uris\t%s\n", strings.Join(a.RedirectURIs, " "))
	if a.JWKSURL != "" {
		fmt.Fprintf(tw, "jwks_url\t%s\n", a.JWKSURL)
	}
	fmt.Fprintf(tw, "changed_by\t%s\n", a.ChangedBy)
	_ = tw.Flush()
}

func appsList(ctx context.Context, reg core.AppRegistry, p core.Principal, stdout io.Writer) error {
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tAUTOMATION\tFLOOR\tSCOPES")
	cursor := ""
	for {
		page, err := reg.List(ctx, p, 200, cursor)
		if err != nil {
			return err
		}
		for _, a := range page.Items {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", a.App, safeText(a.Name), a.Status, a.Automation, a.MintTaintFloor,
				strings.Join(a.Scopes, " "))
		}
		if page.Complete || page.Next == "" {
			break
		}
		cursor = page.Next
	}
	return tw.Flush()
}

// safeText escapes control and format characters as \u{…}.
func safeText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069) || r == 0xfeff {
			fmt.Fprintf(&b, `\u{%04X}`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
