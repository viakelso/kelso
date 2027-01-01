package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// kelso-gateway admin managing-apps: the apps that may run workspaces of their own (37 Managed workspaces). Host access
// is the root of trust, so there is no step-up, and there is no other way to change them.

const managingAppsUsage = `usage: kelso-gateway admin managing-apps <command> [flags]

  add         allow an app to run workspaces (--name, --automation, --mint-taint-floor, --users-per-hour,
              --destructions-per-hour, --manage-jwks-file, --act-jwks-file, and its ceiling; see add -h)
  list        list the managing apps
  show        show one with its ceiling and keys (--app)
  change      change its ceiling (--app and the flags to change; a list replaces the list)
  stop        end all of its access from the next check on (--app). A call signed just before may still run until its
              grant ends, at most 90 seconds; its outcome is recorded. Drafts scheduled at a service are kept: kelso
              goes on moving them on, and says how many there are.
  start       let it act again (--app). Its tokens work again; what waited when it was stopped doesn't run.
  add-key     add a public key to a set (--app, --set manage|act, --jwks-file); a set holds two during a rotation
  retire-key  end a key for good (--app, --kid)
  connect-settings  read, or replace with --file, the product branding, HTTPS return addresses and offered connectors (--app)`

// cmdManagingApps opens the host and runs a managing-apps subcommand.
func cmdManagingApps(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stderr, managingAppsUsage)
		if len(args) == 0 {
			return errors.New("admin managing-apps: a command is required")
		}
		return nil
	}
	c, err := parseManagingApps(args, os.ReadFile, stderr)
	if err != nil {
		return err
	}
	if takesKeyFiles(args[0]) {
		if err := dropToOwner(c.dir, stderr); err != nil { // the files were read as the caller (opensFilesFirst)
			return err
		}
	}
	h, err := openHost(ctx, c.dir)
	if err != nil {
		return err
	}
	defer h.close()
	idn, err := identityFromEnv(ctx, h.db)
	if err != nil {
		return err
	}
	defer idn.Close()
	_, _, srcs, err := registry()
	if err != nil {
		return err
	}
	reg, err := managed.New(managed.Config{Identity: idn, Home: h.cfg.Workspace, Connectors: connectorIDs(srcs),
		Log: slog.New(slog.NewTextHandler(stderr, nil))})
	if err != nil {
		return err
	}
	if err := c.run(ctx, reg, stdout); err != nil {
		return err
	}
	if c.stopped != "" {
		if n, err := keptDrafts(ctx, h.db, reg, c.stopped); err != nil {
			fmt.Fprintln(stderr, "kelso-gateway: note: the app is stopped, but its scheduled drafts couldn't be counted")
		} else if n > 0 {
			fmt.Fprintf(stdout, "\n%d scheduled drafts are kept: kelso goes on moving them on, so that they don't post by themselves.\n", n)
		}
	}
	return deliverAudit(ctx, h, idn, stderr)
}

func connectorIDs(srcs []catalog.Source) (out []string) {
	for _, s := range srcs {
		out = append(out, s.Connector.ID)
	}
	return out
}

// deliverAudit writes what a command recorded on the identity side into the audit log.
func deliverAudit(ctx context.Context, h *host, idn *store.Identity, stderr io.Writer) error {
	an, err := authn.New(authn.Config{Workspace: h.cfg.Workspace, Store: h.db, Identity: idn, Audit: h.alog, Keys: h.km,
		AllowUnboundSessions: true})
	if err != nil {
		return err
	}
	if err := an.DeliverAudit(ctx); err != nil {
		fmt.Fprintln(stderr, "kelso-gateway: note: the entry isn't in the audit log yet; the running gateway delivers it")
	}
	return nil
}

// keptDrafts counts the drafts that kelso moves on in an app's workspaces.
func keptDrafts(ctx context.Context, db *store.Store, reg *managed.Registry, app core.AppID) (total int64, err error) {
	wsps, err := reg.Workspaces(ctx, app)
	for _, wsp := range wsps {
		if err = db.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			n, err := q.KeptCount(ctx, string(wsp))
			total += n
			return err
		}); err != nil {
			break
		}
	}
	return total, err
}

func takesKeyFiles(command string) bool {
	return command == "add" || command == "add-key" || command == "connect-settings"
}

type managingAppsCommand struct {
	dir     string
	stopped core.AppID // the app that run stops
	run     func(ctx context.Context, reg *managed.Registry, stdout io.Writer) error
}

// parseManagingApps parses a subcommand and reads its key files, before anything is opened.
func parseManagingApps(args []string, readFile func(string) ([]byte, error), stderr io.Writer) (managingAppsCommand, error) {
	var c managingAppsCommand
	fs := flag.NewFlagSet("admin managing-apps "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.dir, "state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	var app *string
	if args[0] != "add" && args[0] != "list" {
		app = fs.String("app", "", "the managing app's id (app_…)")
	}
	parse := func() error {
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected argument %q", fs.Arg(0))
		}
		if app != nil && ids.Check(ids.PrefixApp, *app) != nil {
			return errors.New("--app must be an app id (app_…)")
		}
		return nil
	}
	keysFrom := func(name, file string) (tokens.ClientKeys, error) {
		if file == "" {
			return tokens.ClientKeys{}, nil
		}
		b, err := readFile(file)
		if err != nil {
			return tokens.ClientKeys{}, fmt.Errorf("--%s: %w", name, err)
		}
		k, err := tokens.ParseClientJWKS(b)
		if err != nil {
			return tokens.ClientKeys{}, fmt.Errorf("--%s: a JWKS of public Ed25519 or P-256 keys, each with a kid: %w", name, err)
		}
		return k, nil
	}
	// one runs a change of one app and shows the result.
	one := func(fn func(ctx context.Context, reg *managed.Registry, id core.AppID) (managed.App, error)) {
		c.run = func(ctx context.Context, reg *managed.Registry, stdout io.Writer) error {
			a, err := fn(ctx, reg, core.AppID(*app))
			if err == nil {
				printManagingApp(stdout, a)
			}
			return err
		}
	}
	switch args[0] {
	case "add":
		name := fs.String("name", "", "the app's name")
		manageFile := fs.String("manage-jwks-file", "", "its public keys for managing workspaces, one or two, as a JWKS")
		actFile := fs.String("act-jwks-file", "", "its public keys for acting as its users, one or two, as a JWKS")
		cl := ceilingFlags(fs)
		if err := parse(); err != nil {
			return c, err
		}
		for _, f := range []string{"automation", "mint-taint-floor", "users-per-hour", "destructions-per-hour"} {
			if !given(fs)[f] {
				return c, fmt.Errorf("--%s must be stated (see add -h)", f)
			}
		}
		manage, err := keysFrom("manage-jwks-file", *manageFile)
		if err != nil {
			return c, err
		}
		act, err := keysFrom("act-jwks-file", *actFile)
		if err != nil {
			return c, err
		}
		c.run = func(ctx context.Context, reg *managed.Registry, stdout io.Writer) error {
			ceiling := managed.Ceiling{Steering: "ask", Loosest: managed.Loosest{Read: core.OutcomeAllow, Write: core.OutcomeAllow,
				Outward: core.OutcomeAsk, HighRisk: core.OutcomeAsk}}
			cl(&ceiling)
			a, err := reg.Add(ctx, *name, ceiling, map[managed.Set]tokens.ClientKeys{managed.SetManage: manage, managed.SetAct: act})
			if err == nil {
				printManagingApp(stdout, a)
			}
			return err
		}
		return c, nil
	case "change":
		cl := ceilingFlags(fs)
		one(func(ctx context.Context, reg *managed.Registry, id core.AppID) (managed.App, error) {
			return reg.SetCeiling(ctx, id, cl)
		})
	case "connect-settings":
		file := fs.String("file", "", "replace settings with this JSON file; without it, show current settings")
		if err := parse(); err != nil {
			return c, err
		}
		var settings *managed.ConnectSettings
		if *file != "" {
			raw, err := readFile(*file)
			if err != nil {
				return c, err
			}
			if len(raw) > 4<<20 {
				return c, errors.New("connect settings file is too large")
			}
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.DisallowUnknownFields()
			if err = dec.Decode(&settings); err != nil {
				return c, errors.New("invalid connect settings JSON")
			}
			if settings == nil {
				return c, errors.New("one connect settings object required")
			}
			if err = dec.Decode(new(any)); !errors.Is(err, io.EOF) {
				return c, errors.New("one connect settings object required")
			}
		}
		c.run = func(ctx context.Context, reg *managed.Registry, stdout io.Writer) error {
			if _, err := reg.Get(ctx, core.AppID(*app)); err != nil {
				return err
			}
			if settings != nil {
				if err := reg.SetConnectSettings(ctx, core.AppID(*app), *settings); err != nil {
					return err
				}
			}
			got, err := reg.ConnectSettings(ctx, core.AppID(*app))
			if err != nil {
				return err
			}
			return json.NewEncoder(stdout).Encode(got)
		}
		return c, nil
	case "show":
		one(func(ctx context.Context, reg *managed.Registry, id core.AppID) (managed.App, error) {
			return reg.Get(ctx, id)
		})
	case "stop":
		one(func(ctx context.Context, reg *managed.Registry, id core.AppID) (managed.App, error) {
			return reg.Stop(ctx, id)
		})
		if err := parse(); err != nil {
			return c, err
		}
		c.stopped = core.AppID(*app)
		return c, nil
	case "start":
		one(func(ctx context.Context, reg *managed.Registry, id core.AppID) (managed.App, error) {
			return reg.Start(ctx, id)
		})
	case "add-key":
		set := fs.String("set", "", "manage or act")
		file := fs.String("jwks-file", "", "the public key, as a JWKS of one")
		if err := parse(); err != nil {
			return c, err
		}
		if *file == "" {
			return c, errors.New("--jwks-file is required")
		}
		k, err := keysFrom("jwks-file", *file)
		if err != nil {
			return c, err
		}
		one(func(ctx context.Context, reg *managed.Registry, id core.AppID) (managed.App, error) {
			return reg.AddKey(ctx, id, managed.Set(*set), k)
		})
		return c, nil
	case "retire-key":
		kid := fs.String("kid", "", "the key's kid")
		one(func(ctx context.Context, reg *managed.Registry, id core.AppID) (managed.App, error) {
			return reg.RetireKey(ctx, id, *kid)
		})
	case "list":
		c.run = listManagingApps
	default:
		fmt.Fprintln(stderr, managingAppsUsage)
		return c, fmt.Errorf("admin managing-apps: unknown command %q", args[0])
	}
	return c, parse()
}

func given(fs *flag.FlagSet) map[string]bool {
	out := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { out[f.Name] = true })
	return out
}

// hourly is an hourly limit: a number from 1, or none.
type hourly int

func (h *hourly) String() string {
	if *h == managed.Unlimited {
		return "none"
	}
	return strconv.Itoa(int(*h))
}

func (h *hourly) Set(s string) error {
	if s == "none" {
		*h = managed.Unlimited
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil || n < 1 {
		return errors.New("a number from 1, or none")
	}
	*h = hourly(n)
	return nil
}

// ceilingFlags defines the ceiling's flags and returns what applies those given to a ceiling.
func ceilingFlags(fs *flag.FlagSet) func(*managed.Ceiling) {
	automation := fs.String("automation", "", "interactive: no model reads what the users' own tokens read; automated: one may")
	floor := fs.String("mint-taint-floor", "", "the lowest taint an agent of its users starts at: none, base or high")
	steering := fs.String("steering", "", "protection against steering for derived tokens: ask (the default) or off")
	var scopes, connectors, operations stringList
	fs.Var(&scopes, "scope", "a scope its users' tokens may carry (repeatable): "+strings.Join(managed.Scopes, ", "))
	fs.Var(&connectors, "connector", "a connector it may offer, such as github (repeatable)")
	fs.Var(&operations, "operation", "an operation it may call, or a pattern such as github.issue.* (repeatable); none given allows none")
	rawHTTP := fs.Bool("raw-http", false, "allow raw HTTP requests")
	graphQL := fs.Bool("raw-graphql", false, "allow raw GraphQL requests")
	mcp := fs.Bool("mcp-tools", false, "allow a service's own MCP tools")
	loosest := map[string]*string{}
	for name, def := range map[string]string{"read": "allow", "write": "allow", "outward": "ask", "high-risk": "ask"} {
		loosest[name] = fs.String("loosest-"+name, "", "the loosest permission of its own calls: allow, ask or deny (default "+def+")")
	}
	var users, destructions hourly
	fs.Var(&users, "users-per-hour", "how many users may have access within an hour, or none. It has to cover every user "+
		"with a connected account if the app watches them")
	fs.Var(&destructions, "destructions-per-hour", "in how many workspaces it may destroy something within an hour, or none")
	noGrace := fs.Bool("without-grace", false, "it may delete a workspace without the grace period")
	return func(c *managed.Ceiling) {
		for name := range given(fs) {
			switch name {
			case "automation":
				c.Automation = core.AppAutomation(*automation)
			case "mint-taint-floor":
				c.MintTaintFloor = core.Taint(*floor)
			case "steering":
				c.Steering = *steering
			case "scope":
				c.Scopes = scopes
			case "connector":
				c.Connectors = connectors
			case "operation":
				c.Operations = operations
			case "raw-http":
				c.RawHTTP = *rawHTTP
			case "raw-graphql":
				c.RawGraphQL = *graphQL
			case "mcp-tools":
				c.MCPTools = *mcp
			case "loosest-read":
				c.Loosest.Read = core.Outcome(*loosest["read"])
			case "loosest-write":
				c.Loosest.Write = core.Outcome(*loosest["write"])
			case "loosest-outward":
				c.Loosest.Outward = core.Outcome(*loosest["outward"])
			case "loosest-high-risk":
				c.Loosest.HighRisk = core.Outcome(*loosest["high-risk"])
			case "users-per-hour":
				c.UsersPerHour = int(users)
			case "destructions-per-hour":
				c.DestructionsPerHour = int(destructions)
			case "without-grace":
				c.WithoutGrace = *noGrace
			}
		}
	}
}

func managingAppStatus(a managed.App) string {
	if a.Stopped {
		return "stopped"
	}
	return "active"
}

func listManagingApps(ctx context.Context, reg *managed.Registry, stdout io.Writer) error {
	apps, err := reg.List(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tCONNECTORS")
	for _, a := range apps {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.ID, safeText(a.Name), managingAppStatus(a), strings.Join(a.Ceiling.Connectors, " "))
	}
	return tw.Flush()
}

func printManagingApp(w io.Writer, a managed.App) {
	c := a.Ceiling
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	users, destructions := hourly(c.UsersPerHour), hourly(c.DestructionsPerHour)
	for _, l := range [][2]string{{"id", string(a.ID)}, {"name", safeText(a.Name)}, {"status", managingAppStatus(a)},
		{"automation", string(c.Automation)}, {"mint_taint_floor", string(c.MintTaintFloor)}, {"steering", c.Steering},
		{"scopes", strings.Join(c.Scopes, " ")}, {"connectors", strings.Join(c.Connectors, " ")},
		{"operations", strings.Join(c.Operations, " ")},
		{"raw", fmt.Sprintf("http %t, graphql %t, mcp tools %t", c.RawHTTP, c.RawGraphQL, c.MCPTools)},
		{"loosest", fmt.Sprintf("read %s, write %s, outward %s, high_risk %s", c.Loosest.Read, c.Loosest.Write, c.Loosest.Outward, c.Loosest.HighRisk)},
		{"users_per_hour", users.String()}, {"destructions_per_hour", destructions.String()},
		{"without_grace", strconv.FormatBool(c.WithoutGrace)}} {
		fmt.Fprintf(tw, "%s\t%s\n", l[0], l[1])
	}
	for _, set := range []managed.Set{managed.SetManage, managed.SetAct} {
		if !slices.ContainsFunc(a.Keys, func(k managed.Key) bool { return k.Set == set && k.Retired == nil }) {
			fmt.Fprintf(tw, "%s key\tnone: add one with add-key --set %s\n", set, set)
		}
	}
	for _, k := range a.Keys {
		state := "since " + k.Added.UTC().Format(time.RFC3339)
		if k.Retired != nil {
			state = "retired " + k.Retired.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s key\t%s  %s\n", k.Set, safeText(k.Kid), state)
	}
	_ = tw.Flush()
}
