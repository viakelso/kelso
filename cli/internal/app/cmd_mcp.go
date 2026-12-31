package app

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/mcpshim"
	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/cli/internal/resolve"
	kelso "viakelso.com/kelso/sdk/go"
)

// mcpProfile resolves the profile `kelso mcp` serves, with its view, and opens its session (24 Profiles in MCP);
// tests replace it.
var mcpProfile = resolveMCP

// resolveMCP resolves like every other command (inv.resolution: the profile resolver, the folder entry, the view),
// with --services narrowing the view, then opens the profile's session.
func resolveMCP(ctx context.Context, inv *invocation, args resolve.Args) (resolve.Resolved, *session, error) {
	inv.services = args.Services
	r, err := inv.resolution(ctx)
	if err != nil {
		return resolve.Resolved{}, nil, err
	}
	s, err := inv.openResolved(*r)
	return *r, s, err
}

func init() {
	register(&command{
		name:    "mcp",
		summary: "Run a stdio MCP server that forwards to the gateway's /mcp with your DPoP-bound token: one profile, or all of the folder's together",
		examples: []string{
			"kelso mcp",
			`claude mcp add kelso -- kelso mcp`,
			"kelso mcp --services github,jira",
			"kelso mcp --folder ~/work/acme",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "services", Kind: argv.String, Help: "comma-separated services (connector ids) this server serves: " +
				"narrows the profile's focus, for one server per service"},
		}},
		run: runMCP,
	})
}

func runMCP(ctx context.Context, inv *invocation) error {
	services := splitList(inv.str("services"))
	served, entry, err := inv.mcpFolderProfiles(ctx)
	if err != nil {
		return err
	}
	switch {
	case entry != nil && len(entry.Folder.Removed) > 0:
		e := profile.Unconfirmed(entry.Folder)
		return mcpshim.ServeAmbiguous(ctx, inv.env.Stdin, inv.env.Stdout, mcpshim.Ambiguity{Code: string(e.Code), Message: e.Message,
			Next: e.Next, Dir: entry.Dir, Version: Version,
			Fix: "The user runs `kelso folder confirm " + shellPath(entry.Folder.Path) + "` on a terminal, then restarts this server."})
	case len(served) > 1:
		return inv.runMCPProfiles(ctx, served, entry, services)
	case len(served) == 1 && served[0] != entry.Folder.Default:
		// A login profile and its child: the child, whatever the folder's default (or none) says, since the
		// parent's power is the person's.
		shim, s, err := inv.mcpProfileShim(ctx, served[0], services, resolve.RuleFolderChild)
		if err != nil {
			return err
		}
		defer inv.keepLogin(s)()
		shim.In, shim.Out = inv.env.Stdin, inv.env.Stdout
		return shim.Run(ctx)
	}
	r, s, err := mcpProfile(ctx, inv, resolve.Args{Services: services})
	if a, ok := ambiguity(err); ok {
		// Several profiles could apply and nothing chose one: a local server that says so, never a guess at a
		// gateway.
		a.Dir, a.Version = mcpDir(r, inv), Version
		return mcpshim.ServeAmbiguous(ctx, inv.env.Stdin, inv.env.Stdout, a)
	}
	if err != nil {
		return err
	}
	shim, err := inv.mcpShim(r, s)
	if err != nil {
		return err
	}
	defer inv.keepLogin(s)()
	shim.In, shim.Out = inv.env.Stdin, inv.env.Stdout
	return shim.Run(ctx)
}

// keepLogin renews the sign-in itself while a server runs that uses only its exchanged token. The caller calls stop at
// the server's end.
func (inv *invocation) keepLogin(s *session) (stop func()) {
	return s.client.KeepLogin(func(error) {
		inv.note("This sign-in couldn't be renewed. `kelso mcp` goes on. " +
			"For every other command, sign in again with `kelso login`; for a profile, name it with `--profile`.")
	})
}

// mcpShim is the relay of one resolved profile, without its stdio.
func (inv *invocation) mcpShim(r resolve.Resolved, s *session) (*mcpshim.Shim, error) {
	local := &mcpshim.Local{Profile: r.Profile.Name, Rule: string(r.Rule), Dir: mcpDir(r, inv)}
	if r.Folder != nil {
		local.Folder = r.Folder.Path
	}
	view, err := r.View.Encode()
	if err != nil {
		return nil, err
	}
	return &mcpshim.Shim{
		HTTP:     s.client.HTTPClient(kelso.ResourceMCP),
		Endpoint: s.client.ResourceURI(kelso.ResourceMCP),
		Log:      inv.env.Stderr,
		Files:    inv.mcpFiles(s),
		View:     view,
		Local:    local,
		// The aliases are applied once the connections are listed; until then (the listing failed) the server runs
		// with the gateway's references, never refusing to start over it.
		LoadAccounts: mcpAccounts(r),
	}, nil
}

// mcpFolderProfiles returns the profiles `kelso mcp` serves together (34 Which profiles a server serves): those of
// the folder entry that applies, when it allows several and nothing on the command line or in the environment named
// one; nil otherwise (one profile, resolved as every command resolves it). An entry that waits for a person comes without
// profiles.
func (inv *invocation) mcpFolderProfiles(ctx context.Context) ([]string, *profile.Entry, error) {
	pr, ok := inv.resolverFor(false).(*profile.Resolver)
	if !ok || inv.preGlobal("--profile") != "" || inv.env.Getenv("KELSO_PROFILE") != "" || inv.env.Getenv("KELSO_CONFIG_DIR") != "" {
		return nil, nil, nil
	}
	entry, cfg, err := pr.FolderEntry(ctx, inv.resolveInputs())
	if err != nil {
		var re *resolve.Error
		if errors.As(err, &re) && re.Code == problem.FolderAmbiguous {
			return nil, nil, nil // the single-profile path serves its explanation
		}
		return nil, nil, resolveErr(err)
	}
	if entry != nil && len(entry.Folder.Removed) > 0 {
		return nil, entry, nil
	}
	if entry == nil || len(entry.Folder.Profiles) < 2 {
		return nil, nil, nil
	}
	return servedProfiles(cfg.File, entry.Folder.Profiles), entry, nil
}

// servedProfiles are the allowed profiles but a login profile whose child is also allowed: the child exists to
// limit its parent for agents, so the parent stays the person's, reached with --profile.
func servedProfiles(f *profile.File, allowed []string) []string {
	var out []string
	for _, name := range allowed {
		superseded := false
		for _, other := range allowed {
			if p := f.Profile[other]; p != nil && p.IsChild() && p.Parent == name {
				superseded = true
			}
		}
		if !superseded {
			out = append(out, name)
		}
	}
	return out
}

// agentsGet says in one sentence what agents get in a folder that allows these profiles.
func agentsGet(f *profile.File, allowed []string) string {
	served := servedProfiles(f, allowed)
	s := "Agents here get " + joinAnd(served) + " through `kelso mcp`"
	var parents []string
	for _, n := range allowed {
		if !slices.Contains(served, n) {
			parents = append(parents, n)
		}
	}
	if len(parents) > 0 {
		s += ", not " + strings.Join(parents, " or ")
	}
	return s + "."
}

func joinAnd(l []string) string {
	if len(l) < 2 {
		return strings.Join(l, "")
	}
	return strings.Join(l[:len(l)-1], ", ") + " and " + l[len(l)-1]
}

// runMCPProfiles serves several profiles as one MCP server (mcpshim.Mux): each profile resolved in the folder as if
// --profile named it, with its own session, view and relay; a profile that can't start is named in the instructions.
func (inv *invocation) runMCPProfiles(ctx context.Context, names []string, entry *profile.Entry, services []string) error {
	var profiles []mcpshim.MuxProfile
	for _, name := range names {
		mp := mcpshim.MuxProfile{Name: name}
		shim, s, err := inv.mcpProfileShim(ctx, name, services, resolve.RuleFolderProfiles)
		if err != nil {
			e := clierr.From(err)
			mp.Err, mp.Fix = errors.New(e.Message), e.Hint
			if len(e.Next) > 0 {
				mp.Fix = clierr.ShellQuote(e.Next[0])
			}
		} else {
			mp.Serve = func(ctx context.Context, in io.Reader, out io.Writer) error {
				defer inv.keepLogin(s)()
				shim.In, shim.Out = in, out
				return shim.Run(ctx)
			}
		}
		profiles = append(profiles, mp)
	}
	mux := &mcpshim.Mux{Profiles: profiles, Folder: entry.Folder.Path, Version: Version,
		In: inv.env.Stdin, Out: inv.env.Stdout, Log: inv.env.Stderr}
	return mux.Run(ctx)
}

// mcpProfileShim resolves one of the folder's profiles (its view from the folder's settings for it) and builds its
// relay on an invocation of its own, so each profile keeps its session, catalog and connections apart.
func (inv *invocation) mcpProfileShim(ctx context.Context, name string, services []string, rule resolve.Rule) (*mcpshim.Shim, *session, error) {
	pi := *inv
	pi.resolved, pi.local, pi.sess, pi.cache, pi.conns = nil, nil, nil, nil, nil
	pi.services = services
	in := pi.resolveInputs()
	in.Args.Profile = name
	rv := pi.resolverFor(true)
	if pr, ok := rv.(*profile.Resolver); ok {
		pr.Notice = func(string) {} // the folder's default is not overridden: every profile is served
	}
	r, err := rv.Resolve(ctx, in)
	if err != nil {
		return nil, nil, resolveErr(err)
	}
	r.Rule, r.OverridesDefault = rule, ""
	if r.Accounts.Source == nil {
		r.Accounts.Source = pi.catalogCache(&r)
	}
	pi.resolved, pi.local = &r, &r
	s, err := pi.openResolved(r)
	if err != nil {
		return nil, nil, err
	}
	pi.sess = s
	shim, err := pi.mcpShim(r, s)
	return shim, s, err
}

// ambiguity is the local server's account of a resolution that found several profiles and nothing to choose one,
// whether the resolver's error or the CLI's error made of it.
func ambiguity(err error) (mcpshim.Ambiguity, bool) {
	var (
		code, msg string
		choices   []kelso.Choice
		next      [][]string
		re        *resolve.Error
		ce        *clierr.Error
	)
	switch {
	case errors.As(err, &re):
		code, msg, choices, next = string(re.Code), re.Message, re.Choices, re.Next
	case errors.As(err, &ce):
		code, msg, choices, next = ce.Code, ce.Message, ce.Choices, ce.Next
	default:
		return mcpshim.Ambiguity{}, false
	}
	if code != string(problem.ProfileAmbiguous) && code != string(problem.FolderAmbiguous) {
		return mcpshim.Ambiguity{}, false
	}
	a := mcpshim.Ambiguity{Code: code, Message: msg, Next: next}
	for _, c := range choices {
		a.Choices = append(a.Choices, c.Ref)
	}
	return a, true
}

// mcpDir is the server's directory as the resolution saw it: the resolved working directory, else --folder, else
// the process's.
func mcpDir(r resolve.Resolved, inv *invocation) string {
	if r.WorkDir != "" {
		return r.WorkDir
	}
	if d := inv.preGlobal("--folder"); d != "" {
		return d
	}
	d, _ := inv.getwd()
	return d
}

// mcpAccounts loads the translation between the gateway's account references and the profile's aliases (24
// Accounts in MCP): nil when the profile has no alias, so nothing is listed for it.
func mcpAccounts(r resolve.Resolved) func(context.Context) (*mcpshim.Accounts, error) {
	if len(r.Accounts.Aliases) == 0 || r.Accounts.Source == nil {
		return nil
	}
	return func(ctx context.Context) (*mcpshim.Accounts, error) {
		conns, err := r.Accounts.Source.Connections(ctx)
		if err != nil {
			return nil, err
		}
		list := make([]mcpshim.Account, 0, len(conns))
		for _, c := range conns {
			gw := c.Service + "@" + c.ID
			if c.Label != "" {
				gw = c.Service + "@" + c.Label
			}
			list = append(list, mcpshim.Account{ID: c.ID, GatewayRef: gw, LocalRef: r.Accounts.Ref(c)})
		}
		return mcpshim.NewAccounts(list), nil
	}
}
