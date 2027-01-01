package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/cli/internal/resolve"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// `kelso init` (34 kelso init): sets a folder up from what each gateway lists: the profiles it may use, the accounts
// each sees, the default account per service, aliases, an optional child profile and a note. Every question is a
// flag too; without a terminal (or with --yes) the flags and the preselections answer them. Nothing is written
// before the summary is confirmed, and config.toml is checked whole before it is replaced.

func init() {
	register(&command{
		name:    "init",
		summary: "Set up this folder: the profiles it may use, the accounts each sees, defaults, aliases, a child profile and a note",
		examples: []string{
			"kelso init",
			"kelso init ~/work/acme --profile acme,home --accounts acme=github@work,jira-acme --default acme --yes",
			"kelso init --profile acme --child acme-ro --child-ops read --dry-run",
			"kelso init --default-account acme=github@work --alias acme:github@con_7h2k=work",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "path"}}, Flags: []argv.Flag{
			{Name: "accounts", Kind: argv.Each, Help: "<profile>=<account>,<account>…: the accounts a profile sees here, or <profile>=all; repeat per profile"},
			{Name: "default-account", Kind: argv.Each, Help: "<profile>=<service>@<account>: the account a service's calls use here when they name none; repeat"},
			{Name: "alias", Kind: argv.Each, Help: "<profile>:<service>@<account>=<alias>: a local name for an account in that profile; repeat"},
			{Name: "default", Kind: argv.String, Help: "the folder's default profile, or none (every command names its profile)"},
			{Name: "note", Kind: argv.String, Help: "a note for agents working here (one paragraph, at most 500 characters)"},
			{Name: "child", Kind: argv.String, Help: "make or update a child profile with hard limits for agents, allowed here"},
			{Name: "child-parent", Kind: argv.String, Help: "the child's parent (default: the only login profile chosen)"},
			{Name: "child-ops", Kind: argv.String, Help: "what the child may run: read (default), all, or op globs, comma-separated"},
			{Name: "child-ttl", Kind: argv.String, Help: "lend the child a part of its parent's sign-in, with tokens that live this long and renew by themselves, e.g. 8h (default: a login of its own, which you confirm in the browser)"},
			{Name: "dry-run", Kind: argv.Bool, Help: "show what would be written and write nothing"},
			{Name: "yes", Kind: argv.Bool, Help: "ask nothing: the flags and the preselections answer (also without a terminal). On a terminal a child's new login still waits for you to confirm it in the browser"},
			{Name: "no-test", Kind: argv.Bool, Help: "skip the test read after writing"},
		}},
		run: runInit,
	})
}

// initPlan is what kelso init will write.
type initPlan struct {
	dir    string          // the folder, resolved
	path   string          // as config.toml has it (~/…)
	old    *profile.Folder // the entry for exactly this folder, nil when new
	before string          // what applied here before
	entry  *profile.Folder
	child  *initChild
	// listed are the login profiles whose accounts were listed, by name.
	listed  map[string]*initProfile
	aliases []initAlias
}

type initProfile struct {
	name    string
	conns   []resolve.Connection // sorted by service, then reference
	aliases map[string]map[string]string
	chosen  []string          // connection ids this folder sees
	all     bool              // every account: no focus on accounts
	deflt   map[string]string // service → connection id
}

type initChild struct {
	Name        string   `json:"name"`
	Parent      string   `json:"parent"`
	Connections []string `json:"connections"`
	Ops         []string `json:"ops"`
	TTL         string   `json:"ttl,omitempty"` // of a lent one
	Exists      bool     `json:"exists"`
	// Change is what this run does to an existing child's limits: new, unchanged, narrowed or widened.
	Change string `json:"change"`
	// Minted: the child holds tokens with the limits written here (or, unchanged, the ones it had).
	Minted bool `json:"minted"`
	// PreviousRevoked: the tokens minted with the previous limits were revoked at the gateway.
	PreviousRevoked bool             `json:"previous_revoked,omitempty"`
	session         bool             // the child has a work session: a person minted it, and it renews without one
	own             *config.OwnLogin // the login of its own that it has
}

type initAlias struct {
	Profile string `json:"profile"`
	Service string `json:"service"`
	Alias   string `json:"alias"`
	ID      string `json:"id"`
}

// maxChildOps is what the config schema allows in a child's ops (cli-config.v1.json).
const maxChildOps = 64

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func runInit(ctx context.Context, inv *invocation) error {
	cfg, paths, err := inv.userConfig(ctx)
	if err != nil {
		return err
	}
	if len(cfg.File.Profile) == 0 {
		return clierr.New("unauthenticated", clierr.ExitDenied, "no profile yet", "sign in first: `kelso login --gateway https://…`")
	}
	ask := inv.prompterFor(ctx, inv.flag("yes"))
	plan, err := inv.initFolder(cfg, paths)
	if err != nil {
		return err
	}
	if plan.old != nil && len(plan.old.Removed) > 0 && !inv.interactive() && !inv.flag("dry_run") {
		return terminalRequired("kelso init in a folder whose child profile was removed")
	}
	inv.note("kelso init · %s · %s (until now: %s)", plan.path, map[bool]string{true: "new folder entry", false: "editing its entry"}[plan.old == nil], plan.before)

	profiles, err := inv.initProfiles(ctx, cfg, plan, ask)
	if err != nil {
		return err
	}
	var logins []string
	for _, name := range profiles {
		if !cfg.File.Profile[name].IsChild() {
			logins = append(logins, name)
		}
	}
	if err := inv.checkProfileFlags(logins); err != nil {
		return err
	}
	plan.listed = map[string]*initProfile{}
	for _, name := range logins {
		ip, err := inv.initAccounts(ctx, cfg, plan, name, ask)
		if err != nil {
			return err
		}
		if ip != nil {
			plan.listed[name] = ip
		}
	}
	if err := inv.initAliases(ctx, plan, profiles, ask); err != nil {
		return err
	}
	if plan.child, err = inv.initChildProfile(ctx, cfg, plan, profiles, ask); err != nil {
		return err
	}
	if plan.child != nil && !slices.Contains(profiles, plan.child.Name) {
		profiles = append([]string{plan.child.Name}, profiles...)
	}
	deflt, err := initDefault(plan, profiles, ask, inv)
	if err != nil {
		return err
	}
	note, err := initNote(plan, ask, inv)
	if err != nil {
		return err
	}
	plan.entry = buildEntry(plan, profiles, deflt, note)

	out := initOutput(plan)
	inv.initSummary(plan)
	after := &profile.File{Profile: maps.Clone(cfg.File.Profile)}
	if c := plan.child; c != nil {
		after.Profile[c.Name] = &profile.Profile{Kind: config.KindChild, Parent: c.Parent}
	}
	inv.note("%s", output.Clean(agentsGet(after, profiles)))
	if inv.flag("dry_run") {
		out["written"] = false
		return inv.print(out, nil)
	}
	if ask != nil {
		ok, err := ask.yes("Write this to "+tildePath(paths.Config, paths.Home)+"?", true)
		if err != nil {
			return err
		}
		if !ok {
			return errCancelled
		}
	}
	if err := inv.writeInit(ctx, paths, plan); err != nil {
		return err
	}
	out["written"] = true
	inv.note("Saved %s.", tildePath(paths.Config, paths.Home))
	if c := plan.child; c != nil {
		inv.initMintChild(ctx, c, ask != nil)
		out["child"] = c
	}
	if !inv.flag("no_test") {
		out["test"] = inv.initTestRead(ctx, plan)
	}
	inv.note("Next: add kelso to your agent's MCP servers, e.g. `claude mcp add kelso -- kelso mcp --folder %s`.", shellPath(plan.path))
	return inv.print(out, nil)
}

// initFolder finds the folder and the entry for exactly that directory.
func (inv *invocation) initFolder(cfg *profile.Config, paths profile.Paths) (*initPlan, error) {
	cwd, _ := inv.getwd()
	p := inv.str("path")
	if p == "" {
		p = cwd
	}
	p = expandTilde(p, paths.Home)
	if !filepath.IsAbs(p) {
		p = filepath.Join(cwd, p)
	}
	if fi, err := os.Stat(p); err != nil || !fi.IsDir() {
		return nil, clierr.Usage(p + " is not a directory")
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return nil, clierr.Usage(p + ": " + err.Error())
	}
	plan := &initPlan{dir: real, path: tildePath(filepath.Clean(p), paths.Home)}
	if i := folderIndex(cfg, real); i >= 0 {
		plan.old = cfg.File.Folder[i]
		plan.path = plan.old.Path
	}
	// What a command run here resolves to now.
	in := inv.resolveInputs()
	in.Args = resolve.Args{Folder: real}
	r, err := inv.resolverFor(false).Resolve(inv.runCtx(), in)
	switch {
	case err == nil && r.Folder != nil:
		plan.before = fmt.Sprintf("folder %s, profile %s", r.Folder.Path, r.Profile.Name)
	case err == nil:
		plan.before = fmt.Sprintf("no folder entry; profile %s (%s)", r.Profile.Name, r.Rule)
	default:
		plan.before = clierr.From(resolveErr(err)).Message
	}
	return plan, nil
}

// initPreselect is the profile a command run here would use now, if one.
func (inv *invocation) initPreselect(plan *initPlan) string {
	in := inv.resolveInputs()
	in.Args = resolve.Args{Folder: plan.dir}
	r, err := inv.resolverFor(false).Resolve(inv.runCtx(), in)
	if err != nil || r.Rule == resolve.RuleConfigDir {
		return ""
	}
	return r.Profile.Name
}

func (inv *invocation) initProfiles(ctx context.Context, cfg *profile.Config, plan *initPlan, ask prompter) ([]string, error) {
	names := cfg.File.Names()
	chosen := splitList(inv.str("_profile"))
	if len(chosen) == 0 {
		switch {
		case plan.old != nil:
			chosen = slices.Clone(plan.old.Profiles)
		default:
			if pre := inv.initPreselect(plan); pre != "" {
				chosen = []string{pre}
			}
		}
		if ask != nil {
			opts := make([]choice, len(names))
			var sel []int
			for i, n := range names {
				opts[i] = choice{label: n, detail: profileDetail(cfg, n)}
				if slices.Contains(chosen, n) {
					sel = append(sel, i)
				}
			}
			for {
				got, err := ask.multi("Profiles this folder may use", opts, sel)
				if err != nil {
					return nil, err
				}
				if len(got) > 0 {
					chosen = nil
					for _, i := range got {
						chosen = append(chosen, names[i])
					}
					break
				}
				inv.note("Choose at least one profile.")
			}
		}
	}
	if len(chosen) == 0 {
		return nil, clierr.Usage("--profile names the profiles this folder may use (comma-separated); nothing resolves here to preselect one")
	}
	for _, n := range chosen {
		if cfg.File.Profile[n] == nil {
			return nil, clierr.Usage("no profile " + n + " in config.toml; `kelso profile list` lists them")
		}
	}
	return slices.Compact(chosen), nil
}

// profileDetail describes a profile in the list to choose from.
func profileDetail(cfg *profile.Config, name string) string {
	p := cfg.File.Profile[name]
	if p.IsChild() {
		return "child of " + p.Parent
	}
	host := p.Gateway
	if u, err := url.Parse(p.Gateway); err == nil && u.Host != "" {
		host = u.Host
	}
	return host
}

// profileResolved is a profile as --profile would resolve it, without a folder (init lists its accounts wherever
// the folder rules would allow it).
func (inv *invocation) profileResolved(cfg *profile.Config, paths profile.Paths, name string) resolve.Resolved {
	p := cfg.File.Profile[name]
	r := resolve.Resolved{Profile: resolve.Profile{Name: name, Kind: resolve.KindLogin, Gateway: p.Gateway}, Rule: resolve.RuleFlag,
		Client: resolve.Client{Dir: config.ProfileDir(paths.UserDir, name)}}
	if p.IsChild() {
		r.Profile.Kind, r.Profile.Parent = resolve.KindChild, p.Parent
	}
	return r
}

// shellPath quotes a path for a shell, keeping a leading ~/ outside the quotes so the shell expands it.
func shellPath(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		return "~/" + shellJoin([]string{rest})
	}
	return shellJoin([]string{p})
}

// checkProfileFlags refuses a per-profile flag that names no login profile chosen here (a child's accounts are its
// own, set with --child).
func (inv *invocation) checkProfileFlags(profiles []string) error {
	for _, field := range []string{"accounts", "default_account", "alias"} {
		vals, _ := inv.res.Values[field].([]string)
		sep := "="
		if field == "alias" {
			sep = ":"
		}
		for _, v := range vals {
			name, _, ok := strings.Cut(v, sep)
			if !ok || !slices.Contains(profiles, name) {
				return clierr.Usage(fmt.Sprintf("--%s %s: begin it with one of this folder's login profiles (%s), then %s",
					strings.ReplaceAll(field, "_", "-"), v, strings.Join(profiles, ", "), sep))
			}
		}
	}
	return nil
}

// initFlags reads the repeated <profile>=… flags of one profile.
func (inv *invocation) initFlags(field, name string) []string {
	var out []string
	vals, _ := inv.res.Values[field].([]string)
	for _, v := range vals {
		if p, rest, ok := strings.Cut(v, "="); ok && p == name {
			out = append(out, rest)
		}
	}
	return out
}

// initAccounts chooses the accounts a login profile sees here and its default per service. It returns nil when the
// profile's accounts can't be listed (its settings here stay as they are).
func (inv *invocation) initAccounts(ctx context.Context, cfg *profile.Config, plan *initPlan, name string, ask prompter) (*initProfile, error) {
	_, paths, _ := inv.userConfig(ctx)
	s, err := inv.openResolved(inv.profileResolved(cfg, paths, name))
	var conns []resolve.Connection
	if err == nil {
		conns, err = s.listConnections(ctx, false)
	}
	if err != nil {
		if len(inv.initFlags("accounts", name)) > 0 || len(inv.initFlags("default_account", name)) > 0 {
			return nil, clierr.New(clierr.From(err).Code, clierr.From(err).Exit, "profile "+name+": its accounts can't be listed: "+clierr.From(err).Message, "")
		}
		inv.note("warning: profile %s: its accounts can't be listed (%s); its settings here stay as they are", name, clierr.From(err).Message)
		return nil, nil
	}
	ip := &initProfile{name: name, aliases: cfg.File.Profile[name].Aliases(), deflt: map[string]string{}}
	acc := resolve.Accounts{Aliases: ip.aliases}
	sort.Slice(conns, func(i, j int) bool {
		if conns[i].Service != conns[j].Service {
			return conns[i].Service < conns[j].Service
		}
		return acc.Ref(conns[i]) < acc.Ref(conns[j])
	})
	ip.conns = conns
	ids := make([]string, len(conns))
	for i, c := range conns {
		ids[i] = c.ID
	}
	// What the folder shows this profile now.
	current := ids
	if plan.old != nil {
		if f := plan.old.FocusFor(name); f != nil && f.Accounts != nil {
			current = nil
			for _, ref := range f.Accounts {
				if c, err := anyAccount(conns, ip.aliases, ref); err == nil {
					current = append(current, c.ID)
				}
			}
		}
	}
	if refs := inv.initFlags("accounts", name); len(refs) > 0 {
		current = nil
		for _, list := range refs {
			for _, ref := range splitList(list) {
				if ref == "all" {
					current = slices.Clone(ids)
					continue
				}
				c, err := anyAccount(conns, ip.aliases, ref)
				if err != nil {
					return nil, resolveErr(err)
				}
				current = append(current, c.ID)
			}
		}
	} else if ask != nil && len(conns) > 0 {
		opts := make([]choice, len(conns))
		var sel []int
		for i, c := range conns {
			opts[i] = choice{label: acc.Ref(c), detail: accountDetail(c)}
			if slices.Contains(current, c.ID) {
				sel = append(sel, i)
			}
		}
		got, err := ask.multi(name+": accounts this project sees", opts, sel)
		if err != nil {
			return nil, err
		}
		current = nil
		for _, i := range got {
			current = append(current, conns[i].ID)
		}
	}
	slices.Sort(current)
	ip.chosen = slices.Compact(current)
	ip.all = len(ip.chosen) == len(ids)

	// The default account of each service with two or more accounts here.
	var existing map[string]string
	if plan.old != nil {
		existing = plan.old.AccountsFor(name)
	}
	flagDefaults := map[string]string{}
	for _, ref := range inv.initFlags("default_account", name) {
		svc, _, ok := strings.Cut(ref, "@")
		if !ok {
			return nil, clierr.Usage("--default-account " + name + "=" + ref + ": name the account as <service>@<account>")
		}
		id, err := resolve.Accounts{Aliases: ip.aliases, Source: resolve.StaticConnections(conns)}.Resolve(ctx, svc, ref)
		if err != nil {
			return nil, resolveErr(err)
		}
		if !slices.Contains(ip.chosen, id) {
			return nil, clierr.Usage("--default-account " + name + "=" + ref + ": that account is not one this folder sees")
		}
		flagDefaults[svc] = id
	}
	for _, svc := range servicesOf(conns) {
		var here []resolve.Connection
		for _, c := range conns {
			if c.Service == svc && slices.Contains(ip.chosen, c.ID) {
				here = append(here, c)
			}
		}
		if id, ok := flagDefaults[svc]; ok {
			ip.deflt[svc] = id
			continue
		}
		if len(here) < 2 {
			continue
		}
		cur := -1
		if ref := existing[svc]; ref != "" {
			if c, err := anyAccount(here, ip.aliases, strings.TrimPrefix(ref, svc+"@")); err == nil {
				cur = slices.IndexFunc(here, func(k resolve.Connection) bool { return k.ID == c.ID })
			}
		}
		if ask != nil {
			opts := make([]choice, 0, len(here)+1)
			for _, c := range here {
				opts = append(opts, choice{label: acc.Ref(c), detail: accountDetail(c)})
			}
			opts = append(opts, choice{label: "none", detail: "name the account on every call"})
			sel := cur
			if sel < 0 {
				sel = len(here)
			}
			got, err := ask.one(name+": the "+svc+" account used here when a call names none", opts, sel)
			if err != nil {
				return nil, err
			}
			cur = got
			if got == len(here) {
				cur = -1
			}
		}
		if cur >= 0 {
			ip.deflt[svc] = here[cur].ID
		}
	}
	return ip, nil
}

func servicesOf(conns []resolve.Connection) []string {
	var out []string
	for _, c := range conns {
		if !slices.Contains(out, c.Service) {
			out = append(out, c.Service)
		}
	}
	return out
}

func accountDetail(c resolve.Connection) string {
	var parts []string
	if c.Identity != "" {
		parts = append(parts, c.Identity)
	}
	extra := []string{c.Label}
	if c.Scope != "" {
		extra = append(extra, c.Scope)
	}
	parts = append(parts, "("+strings.Join(extra, ", ")+")")
	return strings.Join(parts, " ")
}

// anyAccount resolves a reference to one of conns: service@ref, or a bare alias, label or id of any service. More
// than one match is account_ambiguous, none account_unknown.
func anyAccount(conns []resolve.Connection, aliases map[string]map[string]string, ref string) (resolve.Connection, error) {
	svc, name, prefixed := strings.Cut(ref, "@")
	if !prefixed {
		name = ref
	}
	var found []resolve.Connection
	for _, c := range conns {
		if prefixed && c.Service != svc {
			continue
		}
		if c.ID == name || c.Label == name || aliases[c.Service][name] == c.ID {
			if !slices.ContainsFunc(found, func(k resolve.Connection) bool { return k.ID == c.ID }) {
				found = append(found, c)
			}
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return resolve.Connection{}, &resolve.Error{Code: problem.AccountUnknown, Message: ref + " names no account of this profile"}
	}
	return resolve.Connection{}, &resolve.Error{Code: problem.AccountAmbiguous, Message: ref + " names more than one account; prefix the service or use the connection id"}
}

// initAliases sets the aliases the flags name, and on a terminal offers one for each account of a service with two
// or more accounts here that has none.
func (inv *invocation) initAliases(ctx context.Context, plan *initPlan, profiles []string, ask prompter) error {
	vals, _ := inv.res.Values["alias"].([]string)
	for _, v := range vals {
		left, alias, ok := strings.Cut(v, "=")
		name, ref, ok2 := strings.Cut(left, ":")
		svc, _, ok3 := strings.Cut(ref, "@")
		if !ok || !ok2 || !ok3 {
			return clierr.Usage("--alias " + v + ": write <profile>:<service>@<account>=<alias>")
		}
		ip := plan.listed[name]
		if ip == nil {
			return clierr.Usage("--alias " + v + ": profile " + name + " is not one of this folder's login profiles whose accounts were listed")
		}
		id, err := resolve.Accounts{Aliases: ip.aliases, Source: resolve.StaticConnections(ip.conns)}.Resolve(ctx, svc, ref)
		if err != nil {
			return resolveErr(err)
		}
		if err := checkAlias(ip, svc, id, alias); err != nil {
			return err
		}
		plan.addAlias(ip, svc, alias, id)
	}
	if ask == nil || len(vals) > 0 {
		return nil
	}
	for _, name := range profiles {
		ip := plan.listed[name]
		if ip == nil {
			continue
		}
		acc := resolve.Accounts{Aliases: ip.aliases}
		for _, svc := range servicesOf(ip.conns) {
			var here []resolve.Connection
			for _, c := range ip.conns {
				if c.Service == svc && slices.Contains(ip.chosen, c.ID) {
					here = append(here, c)
				}
			}
			if len(here) < 2 {
				continue
			}
			for _, c := range here {
				if hasAlias(ip.aliases, c) {
					continue
				}
				a, err := ask.text(fmt.Sprintf("%s: alias for %s %s, enter for none", name, acc.Ref(c), accountDetail(c)), "",
					func(s string) error {
						if s == "" {
							return nil
						}
						return checkAlias(ip, svc, c.ID, s)
					})
				if err != nil {
					return err
				}
				if a != "" {
					plan.addAlias(ip, svc, a, c.ID)
				}
			}
		}
	}
	return nil
}

func hasAlias(aliases map[string]map[string]string, c resolve.Connection) bool {
	for _, id := range aliases[c.Service] {
		if id == c.ID {
			return true
		}
	}
	return false
}

func (plan *initPlan) addAlias(ip *initProfile, svc, alias, id string) {
	if ip.aliases[svc] == nil {
		ip.aliases[svc] = map[string]string{}
	}
	ip.aliases[svc][alias] = id
	plan.aliases = append(plan.aliases, initAlias{Profile: ip.name, Service: svc, Alias: alias, ID: id})
}

// checkAlias applies the alias rules of `kelso account alias`.
func checkAlias(ip *initProfile, svc, id, alias string) error {
	if !namePattern.MatchString(alias) {
		return clierr.Usage("alias " + alias + ": lower-case letters, digits, - and _, starting with a letter or digit")
	}
	if alias == "default" {
		return clierr.Usage("`default` is reserved for the default account; choose another alias")
	}
	if _, ok := resolve.ReservedKind(alias); ok {
		return clierr.Usage("`" + alias + "` is reserved: " + svc + "@" + alias + " names an account by its kind")
	}
	for _, k := range ip.conns {
		if k.Service == svc && k.ID != id && (k.Label == alias || k.ID == alias) {
			return clierr.Usage("alias " + alias + " is the label of another " + svc + " account; references to it would be ambiguous")
		}
	}
	if other, ok := ip.aliases[svc][alias]; ok && other != id {
		return clierr.Usage("alias " + alias + " already names " + other)
	}
	return nil
}

// initChildProfile makes or updates the child profile the flags or the person ask for.
func (inv *invocation) initChildProfile(ctx context.Context, cfg *profile.Config, plan *initPlan, profiles []string, ask prompter) (*initChild, error) {
	var logins []string
	for _, n := range profiles {
		if !cfg.File.Profile[n].IsChild() {
			logins = append(logins, n)
		}
	}
	name := inv.str("child")
	if name == "" && ask == nil {
		return nil, nil
	}
	if name == "" {
		if len(logins) == 0 {
			return nil, nil
		}
		ok, err := ask.yes("Make a child profile with hard limits for agents?", false)
		if err != nil || !ok {
			return nil, err
		}
	}
	c := &initChild{Parent: inv.str("child_parent"), TTL: inv.str("child_ttl")}
	existing := cfg.File.Profile[name]
	if existing != nil {
		if !existing.IsChild() {
			return nil, clierr.Usage("profile " + name + " is a login profile, not a child; choose another name for the child")
		}
		c.Exists = true
		if c.Parent == "" {
			c.Parent = existing.Parent
		}
		if c.TTL == "" {
			c.TTL = existing.TTL
		}
	}
	switch {
	case c.Parent != "":
	case len(logins) == 1:
		c.Parent = logins[0]
	case ask != nil && len(logins) > 1:
		opts := make([]choice, len(logins))
		for i, n := range logins {
			opts[i] = choice{label: n}
		}
		i, err := ask.one("The child's parent", opts, 0)
		if err != nil {
			return nil, err
		}
		c.Parent = logins[i]
	default:
		return nil, clierr.Usage("the child needs a parent: give --child-parent: one of " + strings.Join(logins, ", "))
	}
	if existing != nil && existing.Parent != c.Parent {
		return nil, clierr.Usage("child profile " + name + " has parent " + existing.Parent + ", not " + c.Parent)
	}
	ip := plan.listed[c.Parent]
	if ip == nil {
		return nil, clierr.Usage("the child's parent " + c.Parent + " must be one of this folder's profiles whose accounts can be listed")
	}
	if name == "" {
		def := c.Parent + "-" + profileSlug(filepath.Base(plan.dir))
		var err error
		name, err = ask.text("Child profile name", def, func(s string) error {
			if !namePattern.MatchString(s) {
				return errors.New("lower-case letters, digits, - and _, at most 64")
			}
			if p := cfg.File.Profile[s]; p != nil && (!p.IsChild() || p.Parent != c.Parent) {
				return errors.New("profile " + s + " exists and is not a child of " + c.Parent)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if cfg.File.Profile[name] != nil {
			c.Exists = true
		}
	}
	if !namePattern.MatchString(name) {
		return nil, clierr.Usage("--child " + name + ": lower-case letters, digits, - and _, at most 64")
	}
	c.Name = name
	c.Connections = slices.Clone(ip.chosen)
	if len(c.Connections) == 0 {
		return nil, clierr.Usage("the child would have no account: choose at least one account of " + c.Parent)
	}

	// What it may run.
	ops := inv.str("child_ops")
	if ops == "" && existing != nil && len(existing.Ops) > 0 && ask == nil {
		c.Ops = existing.Ops
	}
	if c.Ops == nil {
		reads, err := inv.readOps(ctx, cfg, c.Parent, c.Connections)
		if err != nil {
			return nil, err
		}
		if ops == "" && ask != nil {
			opts := []choice{{label: "read only", detail: fmt.Sprintf("%d op globs and ids from the catalog", len(reads))},
				{label: "everything", detail: "every op of its accounts (*)"}, {label: "op globs", detail: "e.g. *.get,*.list"}}
			i, err := ask.one("Ops the child may run", opts, 0)
			if err != nil {
				return nil, err
			}
			ops = []string{"read", "all", ""}[i]
			if ops == "" {
				if ops, err = ask.text("Op globs, comma-separated", strings.Join(existingOps(existing), ","), checkGlobs); err != nil {
					return nil, err
				}
			}
		}
		switch ops {
		case "", "read":
			if len(reads) == 0 {
				return nil, clierr.Usage("the catalog of " + c.Parent + " has no read op on the child's accounts; give --child-ops")
			}
			if len(reads) > maxChildOps {
				return nil, clierr.Usage(fmt.Sprintf("read only takes %d op globs and ids, more than a child's %d; give --child-ops", len(reads), maxChildOps))
			}
			c.Ops = reads
		case "all":
			c.Ops = []string{"*"}
		default:
			if err := checkGlobs(ops); err != nil {
				return nil, clierr.Usage("--child-ops: " + err.Error())
			}
			c.Ops = splitList(ops)
		}
	}
	if c.TTL != "" {
		if err := checkTTL(c.TTL); err != nil {
			return nil, clierr.Usage("--child-ttl: " + err.Error())
		}
	}
	c.Change = "new"
	if existing != nil {
		if err := inv.childChange(ctx, c, existing, ip, ask); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// childChange compares an existing child's limits with the new ones. A child with a work session renews by itself
// from config.toml, so a wider limit is a person's act: on a terminal, confirmed; without one, refused. A narrower
// one is applied at once after writing (runInit revokes and mints again).
func (inv *invocation) childChange(ctx context.Context, c *initChild, old *profile.Profile, ip *initProfile, ask prompter) error {
	_, paths, err := inv.userConfig(ctx)
	if err != nil {
		return err
	}
	meta, _ := config.Store{Dir: config.ProfileDir(paths.UserDir, c.Name)}.LoadMeta()
	c.session = meta != nil && meta.Child != nil && meta.Child.Session != nil
	if c.session {
		c.own = meta.Child.Own
	}
	var oldIDs []string
	for _, ref := range old.Connections {
		switch {
		case meta != nil && meta.Child != nil && meta.Child.Connections[ref] != "":
			oldIDs = append(oldIDs, meta.Child.Connections[ref])
		default:
			if k, err := anyAccount(ip.conns, ip.aliases, ref); err == nil {
				oldIDs = append(oldIDs, k.ID)
			} else {
				oldIDs = append(oldIDs, ref)
			}
		}
	}
	oldTTL := old.TTL
	if c.own != nil {
		oldTTL, c.TTL = "", "" // it says nothing about a login of its own
		if inv.str("child_ttl") != "" {
			inv.note("Child profile %s has a login of its own, which --child-ttl doesn't change; `kelso profile init %s --lent` lends it one instead.", c.Name, c.Name)
		}
	}
	wider := widerLimits(oldIDs, old.Ops, oldTTL, c)
	switch {
	case len(wider) > 0:
		c.Change = "widened"
	case sameSet(oldIDs, c.Connections) && sameSet(opLimit(old.Ops), opLimit(c.Ops)) && ttlOf(oldTTL) == ttlOf(c.TTL):
		c.Change = "unchanged"
	default:
		c.Change = "narrowed"
	}
	if c.Change != "widened" || !c.session || inv.flag("dry_run") {
		return nil // a child never minted gets its limits from the person who mints it (kelso profile init)
	}
	what := "widen child profile " + c.Name + "'s limits (" + strings.Join(wider, "; ") + ")"
	if !inv.interactive() {
		return clierr.New("terminal_required", clierr.ExitDenied, "to "+what+" needs a person at an interactive terminal: it renews by itself with what config.toml says",
			"ask the user to run kelso init on a terminal; a narrower limit needs none")
	}
	if ask == nil {
		return nil // --yes, typed at the terminal
	}
	ok, err := ask.yes(strings.ToUpper(what[:1])+what[1:]+"? It is minted again at once.", false)
	if err != nil {
		return err
	}
	if !ok {
		return errCancelled
	}
	return nil
}

// widerLimits names what the new limits allow that the old ones didn't: an account, an op glob no old glob covers, a
// longer lifetime. A child with no connections or ops in config.toml has every one, so a list there only narrows it.
func widerLimits(oldIDs, oldOps []string, oldTTL string, c *initChild) []string {
	var out []string
	var accounts, ops []string
	for _, id := range c.Connections {
		if len(oldIDs) > 0 && !slices.Contains(oldIDs, id) { // none: every connection of the parent
			accounts = append(accounts, id)
		}
	}
	for _, g := range c.Ops {
		if len(oldOps) > 0 && !slices.ContainsFunc(oldOps, func(o string) bool { return opGlobMatch(o, g) }) { // none: every op
			ops = append(ops, g)
		}
	}
	if len(accounts) > 0 {
		out = append(out, "accounts "+strings.Join(accounts, ", "))
	}
	if len(ops) > 0 {
		out = append(out, "ops "+strings.Join(ops, ", "))
	}
	if ttlOf(c.TTL) > ttlOf(oldTTL) {
		out = append(out, "lifetime "+cmp.Or(oldTTL, childTTL)+" → "+cmp.Or(c.TTL, childTTL))
	}
	return out
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

// ttlOf is a lifetime as checkTTL accepts it, in minutes, childTTL when there is none; anything else counts as longer than every lifetime.
func ttlOf(s string) int {
	s = cmp.Or(s, childTTL)
	if checkTTL(s) != nil {
		return math.MaxInt
	}
	n, _ := strconv.Atoi(s[:len(s)-1])
	return n * map[byte]int{'m': 1, 'h': 60, 'd': 24 * 60}[s[len(s)-1]]
}

func existingOps(p *profile.Profile) []string {
	if p == nil {
		return nil
	}
	return p.Ops
}

var ttlPattern = regexp.MustCompile(`^[1-9][0-9]{0,4}(m|h|d)$`)

func checkTTL(s string) error {
	if !ttlPattern.MatchString(s) {
		return errors.New("a lifetime is a number and m, h or d (8h)")
	}
	return nil
}

var globPattern = regexp.MustCompile(`^[a-z0-9._@*-]+$`)

func checkGlobs(s string) error {
	l := splitList(s)
	if len(l) == 0 {
		return errors.New("give at least one op glob")
	}
	if len(l) > maxChildOps {
		return fmt.Errorf("at most %d op globs", maxChildOps)
	}
	for _, g := range l {
		if !globPattern.MatchString(g) || strings.Contains(g, "**") {
			return errors.New(g + " is not an op glob (letters, digits, . _ @ - and single *)")
		}
	}
	return nil
}

// profileSlug turns a directory name into the end of a profile name.
func profileSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-_")
}

// readOps are the read ops of the parent's catalog on the child's accounts (34 Read-only children): a glob
// <service>.*.<verb> where every op of that service the glob matches is a read, the op's id otherwise.
func (inv *invocation) readOps(ctx context.Context, cfg *profile.Config, parent string, conns []string) ([]string, error) {
	_, paths, _ := inv.userConfig(ctx)
	s, err := inv.openResolved(inv.profileResolved(cfg, paths, parent))
	if err != nil {
		return nil, err
	}
	r, err := s.api().GetCatalogWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return nil, err
	}
	return readGlobs(r.JSON200, conns), nil
}

func readGlobs(cat *api.Catalog, conns []string) []string {
	onConns := func(op api.CatalogOp) bool {
		for _, c := range op.Connections {
			if slices.Contains(conns, c.Connection) {
				return true
			}
		}
		return false
	}
	var out []string
	for _, op := range cat.Ops {
		if op.Kind != api.CatalogOpKindRead || !onConns(op) {
			continue
		}
		svc, _, _ := strings.Cut(op.Id, ".")
		verb := op.Id[strings.LastIndex(op.Id, ".")+1:]
		glob := svc + ".*." + verb
		ok := opGlobMatch(glob, op.Id)
		for _, other := range cat.Ops {
			if opGlobMatch(glob, other.Id) && other.Kind != api.CatalogOpKindRead {
				ok = false
			}
		}
		if !ok {
			glob = op.Id
		}
		if !slices.Contains(out, glob) {
			out = append(out, glob)
		}
	}
	slices.Sort(out)
	return out
}

// opGlobMatch matches an op glob as the gateway's token constraints do: * is any run of characters.
func opGlobMatch(glob, id string) bool {
	prefix, suffix, ok := strings.Cut(glob, "*")
	if !ok {
		return glob == id
	}
	if !strings.HasPrefix(id, prefix) {
		return false
	}
	rest := id[len(prefix):]
	if !strings.Contains(suffix, "*") {
		return strings.HasSuffix(rest, suffix)
	}
	for i := 0; i <= len(rest); i++ {
		if opGlobMatch(suffix, rest[i:]) {
			return true
		}
	}
	return false
}

// initMintChild brings the child's tokens in line with what was written, and says where it stands.
func (inv *invocation) initMintChild(ctx context.Context, c *initChild, prompting bool) {
	mint := func(what string) {
		opt := mintOptions{confirm: prompting, own: c.own}
		if !c.session && inv.str("child_ttl") == "" {
			opt.own = &config.OwnLogin{}
		}
		if opt.own != nil && !inv.interactive() { // nobody to confirm it
			inv.note("Child profile %s needs you to confirm its login%s: run `%s` on a terminal.", c.Name, what, strings.Join(profileInit(c.Name, opt.own), " "))
			return
		}
		if _, _, err := inv.mintChildNow(ctx, c.Name, opt); err != nil {
			e := clierr.From(err)
			inv.note("warning: child profile %s was not minted%s: %s; run `%s` on a terminal.", c.Name, what, e.Message, strings.Join(profileInit(c.Name, opt.own), " "))
			return
		}
		c.Minted = true
		inv.note("Child profile %s is minted%s.", c.Name, what)
	}
	ch, err := inv.childOf(ctx, c.Name)
	if err != nil {
		inv.note("warning: %s", clierr.From(err).Message)
		return
	}
	toks, _ := ch.store.Tokens().Load(ctx)
	switch {
	case c.session && c.Change == "unchanged":
		c.Minted = toks != nil
		if c.Minted {
			inv.note("Child profile %s is minted; its limits are unchanged.", c.Name)
		} else if c.own != nil {
			inv.note("Child profile %s's limits are unchanged, but it isn't signed in: run `%s` on a terminal.", c.Name, strings.Join(profileInit(c.Name, c.own), " "))
		} else {
			inv.note("Child profile %s's limits are unchanged; it renews from %s at its next use.", c.Name, c.Parent)
		}
	case c.session:
		// The tokens of the previous limits stop now, not when their family ends.
		if toks != nil {
			if s, err := inv.openStoreWith(ch.store, nil, nil); err == nil && s.client.Revoke(ctx) == nil {
				c.PreviousRevoked = true
			} else {
				_ = ch.store.Tokens().Update(ctx, func(*kelso.Tokens) (*kelso.Tokens, error) { return nil, nil })
				inv.note("warning: the gateway did not confirm revoking child profile %s's previous tokens; they are deleted here and end with their family.", c.Name)
			}
		}
		mint(" with its new limits")
	case prompting || inv.interactive():
		mint("")
	default:
		inv.note("Child profile %s is not minted yet: run `kelso profile init %s` on a terminal.", c.Name, c.Name)
	}
}

// initDefault chooses the folder's default profile.
func initDefault(plan *initPlan, profiles []string, ask prompter, inv *invocation) (string, error) {
	if d := inv.str("default"); d != "" {
		if d == "none" {
			return "", nil
		}
		if !slices.Contains(profiles, d) {
			return "", clierr.Usage("--default " + d + " is not one of this folder's profiles: " + strings.Join(profiles, ", "))
		}
		return d, nil
	}
	if len(profiles) < 2 {
		return "", nil
	}
	pre := profiles[0]
	switch {
	case plan.child != nil:
		pre = plan.child.Name
	case plan.old != nil && slices.Contains(profiles, plan.old.Default):
		pre = plan.old.Default
	case plan.old != nil && plan.old.Default == "" && len(plan.old.Profiles) > 1:
		pre = ""
	}
	if ask == nil {
		return pre, nil
	}
	opts := make([]choice, 0, len(profiles)+1)
	sel := len(profiles)
	for i, n := range profiles {
		opts = append(opts, choice{label: n})
		if n == pre {
			sel = i
		}
	}
	opts = append(opts, choice{label: "none", detail: "every command names its profile"})
	i, err := ask.one("Default profile here", opts, sel)
	if err != nil || i == len(profiles) {
		return "", err
	}
	return profiles[i], nil
}

// maxNote is the longest note (cli-config.v1.json).
const maxNote = 500

func checkNote(s string) error {
	if utf8.RuneCountInString(s) > maxNote {
		return fmt.Errorf("a note is at most %d characters", maxNote)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return errors.New("a note is one paragraph without control characters")
		}
	}
	return nil
}

func initNote(plan *initPlan, ask prompter, inv *invocation) (string, error) {
	note := ""
	if plan.old != nil {
		note = plan.old.Note
	}
	switch {
	case inv.res.Set["note"]:
		note = inv.str("note")
	case ask != nil:
		var err error
		if note, err = ask.text("Note for agents working here (optional)", note, checkNote); err != nil {
			return "", err
		}
	}
	if err := checkNote(note); err != nil {
		return "", clierr.Usage("--note: " + err.Error())
	}
	return note, nil
}

// ref is how config.toml names an account of a profile: its alias when it has one, else its id.
func (ip *initProfile) ref(id string) string {
	svc := ""
	for _, c := range ip.conns {
		if c.ID == id {
			svc = c.Service
		}
	}
	var names []string
	for a, v := range ip.aliases[svc] {
		if v == id {
			names = append(names, a)
		}
	}
	if len(names) == 0 {
		return id
	}
	slices.Sort(names)
	return names[0]
}

// buildEntry is the folder entry as kelso init writes it: each profile's settings in its own table.
func buildEntry(plan *initPlan, profiles []string, deflt, note string) *profile.Folder {
	e := &profile.Folder{Path: plan.path, Profiles: profiles, Default: deflt, Note: note}
	if old := plan.old; old != nil {
		e.Pin, e.Budget, e.ReadRoots = old.Pin, old.Budget, old.ReadRoots
	}
	for _, name := range profiles {
		fp := &profile.FolderProfile{}
		if ip := plan.listed[name]; ip != nil {
			var focus profile.Focus
			if plan.old != nil {
				if old := plan.old.FocusFor(name); old != nil {
					focus = profile.Focus{Services: old.Services, Ops: old.Ops}
				}
			}
			if !ip.all {
				focus.Accounts = []string{}
				for _, id := range ip.chosen {
					focus.Accounts = append(focus.Accounts, ip.ref(id))
				}
			}
			if focus.Services != nil || focus.Accounts != nil || focus.Ops != nil {
				fp.Focus = &focus
			}
			for svc, id := range ip.deflt {
				if fp.Accounts == nil {
					fp.Accounts = map[string]string{}
				}
				fp.Accounts[svc] = ip.ref(id)
			}
		} else if plan.old != nil && slices.Contains(plan.old.Profiles, name) {
			fp.Focus, fp.Accounts = plan.old.FocusFor(name), plan.old.AccountsFor(name)
		}
		if fp.Focus != nil || len(fp.Accounts) > 0 {
			if e.PerProfile == nil {
				e.PerProfile = map[string]*profile.FolderProfile{}
			}
			e.PerProfile[name] = fp
		}
	}
	return e
}

func entryJSON(e *profile.Folder) map[string]any {
	out := map[string]any{"path": e.Path, "profiles": e.Profiles}
	if e.Default != "" {
		out["default"] = e.Default
	}
	if e.Note != "" {
		out["note"] = e.Note
	}
	if len(e.PerProfile) > 0 {
		per := map[string]any{}
		for name, fp := range e.PerProfile {
			m := map[string]any{}
			if fp.Focus != nil {
				m["focus"] = map[string]any{"services": fp.Focus.Services, "accounts": fp.Focus.Accounts, "ops": fp.Focus.Ops}
			}
			if len(fp.Accounts) > 0 {
				m["accounts"] = fp.Accounts
			}
			per[name] = m
		}
		out["profile"] = per
	}
	return out
}

func initOutput(plan *initPlan) map[string]any {
	out := map[string]any{"folder": plan.path, "dir": plan.dir, "new": plan.old == nil, "before": plan.before,
		"entry": entryJSON(plan.entry), "toml": profile.RenderFolder(plan.entry), "aliases": plan.aliases}
	if plan.aliases == nil {
		out["aliases"] = []initAlias{}
	}
	if plan.child != nil {
		out["child"] = plan.child
	}
	return out
}

// initSummary prints what will be written, on standard error.
func (inv *invocation) initSummary(plan *initPlan) {
	var b strings.Builder
	e := plan.entry
	b.WriteString("\nSummary\n")
	state := "new"
	if plan.old != nil {
		state = "edited"
	}
	profiles := slices.Clone(e.Profiles)
	for i, n := range profiles {
		if n == e.Default {
			profiles[i] += " (default)"
		}
	}
	rows := [][]string{{"folder", output.Clean(e.Path) + " (" + state + ")"}, {"profiles", strings.Join(profiles, ", ")}}
	for _, name := range e.Profiles {
		ip := plan.listed[name]
		if ip == nil {
			continue
		}
		acc := resolve.Accounts{Aliases: ip.aliases}
		var sees []string
		for _, c := range ip.conns {
			if slices.Contains(ip.chosen, c.ID) {
				sees = append(sees, acc.Ref(c))
			}
		}
		line := "sees " + strings.Join(sees, ", ")
		if ip.all {
			line = "sees all its accounts (" + strings.Join(sees, ", ") + ")"
		}
		for _, svc := range slices.Sorted(maps.Keys(ip.deflt)) {
			for _, c := range ip.conns {
				if c.ID == ip.deflt[svc] {
					line += "; " + svc + " defaults to " + acc.Ref(c)
				}
			}
		}
		rows = append(rows, []string{name, output.Clean(line)})
	}
	if c := plan.child; c != nil {
		row := fmt.Sprintf("%s: parent %s, %d accounts, ops %s", c.Name, c.Parent, len(c.Connections), strings.Join(c.Ops, ","))
		if c.TTL != "" {
			row += ", lifetime " + c.TTL
		}
		rows = append(rows, []string{"child", row})
	}
	for _, a := range plan.aliases {
		rows = append(rows, []string{"alias", fmt.Sprintf("%s@%s names %s in profile %s", a.Service, a.Alias, a.ID, a.Profile)})
	}
	writeAligned(&b, "  ", rows)
	b.WriteString("\n")
	for _, l := range strings.Split(profile.RenderFolder(e), "\n") {
		b.WriteString("  " + output.Clean(l) + "\n")
	}
	_, _ = fmt.Fprint(inv.env.Stderr, b.String())
}

// writeInit changes config.toml under its lock, from the file as it is now: the folder entry, the child profile and
// the aliases, checked whole before the file is replaced.
func (inv *invocation) writeInit(ctx context.Context, paths profile.Paths, plan *initPlan) error {
	return inv.writeConfig(ctx, paths, func(cfg *profile.Config) ([]byte, func(*profile.File) bool, error) {
		src := cfg.Src
		if c := plan.child; c != nil {
			if p := cfg.File.Profile[c.Name]; p != nil {
				src = profile.SetProfileList(src, c.Name, "connections", c.Connections)
				src = profile.SetProfileList(src, c.Name, "ops", c.Ops)
				if c.TTL != "" {
					src = profile.SetProfileKey(src, c.Name, "ttl", c.TTL)
				}
			} else {
				var err error
				if src, err = profile.AddProfile(src, c.Name, &profile.Profile{Kind: config.KindChild, Parent: c.Parent,
					Connections: c.Connections, Ops: c.Ops, TTL: c.TTL}); err != nil {
					return nil, nil, err
				}
			}
		}
		for _, a := range plan.aliases {
			src = profile.SetAlias(src, a.Profile, a.Service, a.Alias, a.ID)
		}
		// The child's table and the aliases change no folder line, so the entry's index still holds.
		if i := folderIndex(cfg, plan.dir); i >= 0 {
			var err error
			if src, err = profile.ReplaceFolder(src, cfg.File, i, plan.entry); err != nil {
				return nil, nil, clierr.New("config", clierr.ExitUsage, err.Error(), "")
			}
		} else {
			src = profile.AddFolder(src, plan.entry)
		}
		return src, func(f *profile.File) bool {
			for _, fe := range f.Folder {
				if fe.Path == plan.entry.Path && slices.Equal(fe.Profiles, plan.entry.Profiles) {
					return true
				}
			}
			return false
		}, nil
	})
}

// initTestRead reads through each profile as a command run in the folder would: its accounts in the folder's view
// and its catalog's ops.
func (inv *invocation) initTestRead(ctx context.Context, plan *initPlan) []map[string]any {
	var rows []map[string]any
	var lines [][]string
	for _, name := range plan.entry.Profiles {
		row := map[string]any{"profile": name, "ok": false}
		accounts, ops, err := inv.testReadProfile(ctx, plan.dir, name)
		if err != nil {
			e := clierr.From(err)
			row["error"] = e.Message
			msg := e.Message
			if fix := e.Hint; len(e.Next) > 0 || fix != "" {
				if len(e.Next) > 0 {
					fix = clierr.ShellQuote(e.Next[0])
				}
				row["fix"] = fix
				msg += " (fix: " + fix + ")"
			}
			lines = append(lines, []string{name, "failed", output.Clean(msg)})
		} else {
			row["ok"], row["accounts"], row["ops"] = true, accounts, ops
			lines = append(lines, []string{name, "ok", fmt.Sprintf("%d accounts, %d ops", accounts, ops)})
		}
		rows = append(rows, row)
	}
	var b strings.Builder
	b.WriteString("Test read\n")
	writeAligned(&b, "  ", lines)
	_, _ = fmt.Fprint(inv.env.Stderr, b.String())
	return rows
}

func (inv *invocation) testReadProfile(ctx context.Context, dir, name string) (int, int, error) {
	pi := *inv
	pi.resolved, pi.local, pi.sess, pi.cache, pi.conns = nil, nil, nil, nil, nil
	in := pi.resolveInputs()
	in.Args = resolve.Args{Profile: name, Folder: dir}
	rv := pi.resolverFor(true)
	if pr, ok := rv.(*profile.Resolver); ok {
		pr.Notice = func(string) {}
	}
	r, err := rv.Resolve(ctx, in)
	if err != nil {
		return 0, 0, resolveErr(err)
	}
	pi.resolved, pi.local = &r, &r
	s, err := pi.openResolved(r)
	if err != nil {
		return 0, 0, err
	}
	pi.sess = s
	conns, err := listedConnections{inv: &pi, r: r}.Connections(ctx)
	if err != nil {
		return 0, 0, err
	}
	n := 0
	for _, c := range conns {
		if r.View.AllowsService(c.Service) && r.View.AllowsAccount(c.ID) {
			n++
		}
	}
	cat, err := pi.catalogCache(&r).Catalog(ctx)
	if err != nil {
		return n, 0, err
	}
	return n, len(latestOps(cat)), nil
}
